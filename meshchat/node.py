"""Узел mesh-сети: peer discovery, TCP-обмен, шифрование, flooding-маршрутизация."""
from __future__ import annotations

import json
import logging
import os
import socket
import threading
import time

from . import protocol
from .crypto_utils import ChannelCrypto, derive_key
from .discovery import PeerTable
from .history import HistoryStore, format_ts

BEACON_INTERVAL = 3.0   # период рассылки маячков, сек
PEER_TTL = 12.0         # узел удаляется, если маячки не поступали 12 сек
SEEN_TTL = 60.0         # время жизни записи в таблице дедупликации
MAX_HOPS = 5            # максимальный TTL пересылки


class MeshNode:
    def __init__(self, node_id: str, tcp_port: int, key_secret: str,
                 beacon_ports: list[int], db_path: str, log: logging.Logger) -> None:
        self.id = node_id
        self.tcp_port = tcp_port
        self.beacon_ports = beacon_ports
        self.log = log
        self.crypto = ChannelCrypto(derive_key(key_secret))
        self.peers = PeerTable(PEER_TTL)
        self.history = HistoryStore(db_path)

        self._seen: dict[str, float] = {}
        self._seen_lock = threading.Lock()
        self._stop = threading.Event()
        self._udp_sockets: list[socket.socket] = []
        self._tcp_server: socket.socket | None = None
        self._threads: list[threading.Thread] = []

    # ---------------- запуск / остановка ----------------

    def start(self) -> None:
        self._tcp_server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._tcp_server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._tcp_server.bind(("0.0.0.0", self.tcp_port))
        self._tcp_server.listen(16)

        for port in self.beacon_ports:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.bind(("0.0.0.0", port))
            self._udp_sockets.append(s)

        self._start_thread(self._tcp_accept_loop, "tcp-accept")
        self._start_thread(self._beacon_loop, "beacon")
        self._start_thread(self._housekeeping_loop, "housekeeping")
        for s in self._udp_sockets:
            self._start_thread(self._udp_recv_loop, "udp-recv", args=(s,))
        self.log.info("УЗЕЛ запущен: id=%s tcp=%d discovery=%s",
                      self.id, self.tcp_port, self.beacon_ports)

    def _start_thread(self, target, name, args=()) -> None:
        t = threading.Thread(target=target, args=args, name=name, daemon=True)
        t.start()
        self._threads.append(t)

    def stop(self) -> None:
        self._stop.set()
        for s in self._udp_sockets:
            try:
                s.close()
            except OSError:
                pass
        if self._tcp_server:
            try:
                self._tcp_server.close()
            except OSError:
                pass
        self.history.close()
        self.log.info("УЗЕЛ остановлен")

    # ---------------- peer discovery (UDP-маячки) ----------------

    def _beacon_loop(self) -> None:
        while not self._stop.is_set():
            payload = protocol.make_beacon(self.id, self.tcp_port, time.time())
            for sock, port in zip(self._udp_sockets, self.beacon_ports):
                try:
                    sock.sendto(payload, ("255.255.255.255", port))
                except OSError as exc:
                    self.log.warning("Beacon: %s", exc)
            self._stop.wait(BEACON_INTERVAL)

    def _udp_recv_loop(self, sock: socket.socket) -> None:
        while not self._stop.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except OSError:
                return
            try:
                payload = protocol.parse_beacon(data)
            except (ValueError, json.JSONDecodeError) as exc:
                self.log.warning("Некорректный маячок от %s: %s", addr, exc)
                continue
            peer_id = payload["id"]
            if peer_id == self.id:
                continue  # собственный маячок
            is_new = self.peers.update(peer_id, addr[0], int(payload["tcp_port"]))
            if is_new:
                self.log.info("ОБНАРУЖЕН узел %s (ip=%s tcp=%d)",
                              peer_id, addr[0], payload["tcp_port"])

    def _housekeeping_loop(self) -> None:
        """Удаление просроченных соседей и записей дедупликации."""
        while not self._stop.is_set():
            for peer in self.peers.prune_expired():
                self.log.info("ТАЙМ-АУТ соседа %s (id=%s, не отвечал >%.0f c)",
                              peer.ip, peer.id, PEER_TTL)
            now = time.time()
            with self._seen_lock:
                for msg_id in [m for m, t in self._seen.items() if now - t > SEEN_TTL]:
                    del self._seen[m]
            self._stop.wait(1.0)

    # ---------------- TCP-сервер и обработка кадров ----------------

    def _tcp_accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, addr = self._tcp_server.accept()
            except OSError:
                return
            self._start_thread(self._handle_connection, "conn", args=(conn, addr))

    def _handle_connection(self, conn: socket.socket, addr: tuple) -> None:
        conn.settimeout(30)
        try:
            while not self._stop.is_set():
                try:
                    envelope = protocol.recv_frame(conn)
                except (ConnectionError, OSError):
                    break
                try:
                    self._process_envelope(envelope, addr[0])
                except Exception as exc:  # noqa: BLE001 — не ронять сервер
                    self.log.error("Обработка кадра: %s", exc)
        finally:
            conn.close()

    def _process_envelope(self, envelope: dict, source_ip: str) -> None:
        if envelope.get("type") != "msg":
            self.log.warning("Неизвестный тип кадра: %r", envelope.get("type"))
            return
        msg_id = envelope.get("msg_id", "?")

        if self._is_duplicate(msg_id):
            self.log.info("ДУБЛЬ проигнорирован: msg=%s", msg_id[:8])
            return
        self._mark_seen(msg_id)

        recipient_is_me = envelope.get("to") in (self.id, "broadcast")
        if recipient_is_me:
            self._deliver(envelope)

        if envelope.get("to") == self.id:
            return  # сообщение адресовано мне — пересылка не нужна
        if envelope.get("ttl", 0) <= 1:
            self.log.info("msg=%s отброшена: TTL исчерпан", msg_id[:8])
        else:
            self._relay(envelope, source_ip)

    def _deliver(self, envelope: dict) -> None:
        try:
            raw = self.crypto.decrypt(
                envelope["enc"], protocol.aad_bytes(envelope))
            text = json.loads(raw.decode("utf-8")).get("text", "")
        except Exception as exc:  # noqa: BLE001
            self.log.error("msg=%s: ошибка расшифровки (%s: %s)",
                           envelope.get("msg_id", "?")[:8],
                           type(exc).__name__, exc)
            return
        sender = envelope.get("from", "?")
        self.history.add(envelope.get("msg_id", ""), envelope.get("ts", time.time()),
                         sender, self.id, text, "in")
        # В лог-файл открытый текст НЕ пишется — только метаданные.
        self.log.info("ПРИНЯТО msg=%s от %s (%d байт открытого текста)",
                      envelope.get("msg_id", "?")[:8], sender, len(text))
        print(f"\n[СООБЩЕНИЕ от {sender}]: {text}", flush=True)

    def _relay(self, envelope: dict, source_ip: str) -> None:
        # Пересылаем ВСЕМ известным соседям: от петель и дублей защищает
        # дедупликация по msg_id и уменьшение TTL (на одной машине все
        # узлы имеют один IP, поэтому фильтровать по IP нельзя).
        envelope = dict(envelope)
        envelope["ttl"] = envelope.get("ttl", 0) - 1
        frame = protocol.pack_frame(envelope)
        sent = 0
        for peer in self.peers.snapshot():
            if self._send_frame(peer.ip, peer.tcp_port, frame):
                sent += 1
        self.log.info("ПЕРЕСЫЛКА msg=%s -> %d сосед(ей), ttl теперь %d",
                      envelope.get("msg_id", "?")[:8], sent, envelope["ttl"])

    # ---------------- отправка сообщений ----------------

    def send_text(self, recipient: str, text: str) -> bool:
        msg_id = protocol.new_msg_id()
        ts = time.time()
        envelope = {
            "type": "msg",
            "msg_id": msg_id,
            "from": self.id,
            "to": recipient,
            "ttl": MAX_HOPS,
            "ts": ts,
        }
        plaintext = json.dumps({"text": text}, ensure_ascii=False).encode("utf-8")
        envelope["enc"] = self.crypto.encrypt(plaintext, protocol.aad_bytes(envelope))
        self._mark_seen(msg_id)

        if recipient == "broadcast":
            targets = self.peers.snapshot()
        else:
            direct = self.peers.get(recipient)
            if direct:
                targets = [direct]
            else:
                # Получатель — не прямой сосед: flooding всем известным
                # соседям с ограничением TTL (маршрутизация через узлы).
                targets = self.peers.snapshot()
                self.log.info("Узел %s не является прямым соседом — flooding "
                              "(TTL=%d) всем %d сосед(ям)",
                              recipient, MAX_HOPS, len(targets))
        if not targets:
            self.log.warning("Нет ни одного известного соседа для %r", recipient)
            return False

        frame = protocol.pack_frame(envelope)
        delivered = 0
        for peer in targets:
            if self._send_frame(peer.ip, peer.tcp_port, frame):
                delivered += 1
        if recipient == "broadcast":
            self.log.info("ОТПРАВЛЕНО msg=%s broadcast -> %d сосед(ей)",
                          msg_id[:8], delivered)
        else:
            self.log.info("ОТПРАВЛЕНО msg=%s -> %s (%s:%d)",
                          msg_id[:8], recipient,
                          targets[0].ip, targets[0].tcp_port)
        self.history.add(msg_id, ts, self.id, recipient, text, "out")
        return delivered > 0

    def _send_frame(self, ip: str, port: int, frame: bytes) -> bool:
        try:
            with socket.create_connection((ip, port), timeout=3) as sock:
                sock.sendall(frame)
            return True
        except OSError as exc:
            self.log.warning("Не удалось отправить на %s:%d — %s", ip, port, exc)
            return False

    # ---------------- дедуплификация ----------------

    def _is_duplicate(self, msg_id: str) -> bool:
        with self._seen_lock:
            return msg_id in self._seen

    def _mark_seen(self, msg_id: str) -> None:
        with self._seen_lock:
            self._seen[msg_id] = time.time()

    # ---------------- консоль ----------------

    def console_loop(self) -> None:
        print(f"Узел {self.id} (TCP :{self.tcp_port}). Команды: "
              "/peers, /send <id> <текст>, /broadcast <текст>, "
              "/history [n], /search <текст>, /quit")
        while not self._stop.is_set():
            try:
                line = input(f"{self.id}> ").strip()
            except (EOFError, KeyboardInterrupt):
                break
            if not line:
                continue
            self._handle_command(line)

    def _handle_command(self, line: str) -> None:
        parts = line.split(maxsplit=2)
        cmd = parts[0].lower()
        if cmd == "/quit":
            self._stop.set()
        elif cmd == "/peers":
            self._print_peers()
        elif cmd == "/send" and len(parts) == 3:
            self.send_text(parts[1], parts[2])
        elif cmd == "/broadcast" and len(parts) >= 2:
            self.send_text("broadcast", line[len("/broadcast"):].strip())
        elif cmd == "/history":
            limit = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 10
            self._print_history(self.history.last(limit))
        elif cmd == "/search" and len(parts) >= 2:
            self._print_history(self.history.search(line[len("/search"):].strip()))
        elif cmd == "!wait" and len(parts) > 1:
            time.sleep(float(parts[1]))  # служебная команда для автотестов
        else:
            print("Неизвестная команда. Доступно: /peers, /send, /broadcast, "
                  "/history, /search, /quit")

    def _print_peers(self) -> None:
        peers = self.peers.snapshot()
        print(f"Соседей: {len(peers)}")
        print(f"{'ID':<10} {'IP':<16} {'TCP':<7} {'послед. маячок'}")
        for p in peers:
            print(f"{p.id:<10} {p.ip:<16} {p.tcp_port:<7} {p.age():.1f} c назад "
                  f"(TTL {PEER_TTL - p.age():.1f} c)")

    def _print_history(self, rows: list[tuple]) -> None:
        if not rows:
            print("История пуста")
            return
        for ts, direction, sender, recipient, text in rows:
            arrow = "->" if direction == "out" else "<-"
            print(f"[{format_ts(ts)}] {arrow} {sender} -> {recipient}: {text}")
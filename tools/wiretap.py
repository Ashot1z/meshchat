"""Wiretap — пассивный «перехватчик» трафика для демонстрации шифрования.

Узел подключается к mesh-сети как обычный сосед (рассылает маячки),
поэтому другие узлы пересылают ему трафик. Все входящие TCP-кадры
записываются в файл в исходном (сыром) виде, а также печатаются
hex-дампом: шифротекст нечитаем, расшифроваться может только узел
с тем же ключом.

Запуск:  python -m tools.wiretap --tcp-port 51009 --key *** --beacon-port 50000
"""
from __future__ import annotations

import argparse
import json
import socket
import struct
import sys
import threading
import time
import uuid

sys.path.insert(0, ".")

from meshchat import protocol  # noqa: E402
from meshchat.crypto_utils import ChannelCrypto, derive_key  # noqa: E402


def hexdump(data: bytes, width: int = 16) -> str:
    lines = []
    for off in range(0, len(data), width):
        chunk = data[off:off + width]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{off:08x}  {hex_part:<{width * 3}} {ascii_part}")
    return "\n".join(lines)


class Wiretap:
    def __init__(self, tap_id: str, tcp_port: int, key: bytes,
                 beacon_port: int, out_file: str) -> None:
        self.id = tap_id
        self.tcp_port = tcp_port
        self.crypto = ChannelCrypto(key)
        self.beacon_port = beacon_port
        self.out = open(out_file, "w", encoding="utf-8")
        self._stop = threading.Event()

    def log(self, text: str) -> None:
        print(text, flush=True)
        self.out.write(text + "\n")
        self.out.flush()

    def run(self, duration: float) -> None:
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        udp.bind(("0.0.0.0", self.beacon_port))

        tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp.bind(("0.0.0.0", self.tcp_port))
        tcp.listen(8)

        threading.Thread(target=self._beacon_loop, args=(udp,), daemon=True).start()
        self.log(f"[{self.id}] перехватчик запущен, TCP :{self.tcp_port}, "
                 f"маячки на :{self.beacon_port}. Ожидание {duration:.0f} c...")

        deadline = time.time() + duration
        tcp.settimeout(1.0)
        while time.time() < deadline and not self._stop.is_set():
            try:
                conn, addr = tcp.accept()
            except socket.timeout:
                continue
            with conn:
                self._read_frames(conn, addr)
        self.log(f"[{self.id}] завершение работы")
        self.out.close()

    def _beacon_loop(self, udp: socket.socket) -> None:
        while not self._stop.is_set():
            payload = protocol.make_beacon(self.id, self.tcp_port, time.time())
            try:
                udp.sendto(payload, ("255.255.255.255", self.beacon_port))
            except OSError:
                return
            self._stop.wait(3.0)

    def _read_frames(self, conn: socket.socket, addr: tuple) -> None:
        try:
            while not self._stop.is_set():
                raw_len = self._recv_exact(conn, 4)
                if raw_len is None:
                    return
                (length,) = struct.unpack(">I", raw_len)
                body = self._recv_exact(conn, length)
                if body is None:
                    return
                raw = raw_len + body
                self.log(f"\n=== КАДР от {addr[0]}:{addr[1]}, {len(raw)} байт (сырые данные на проводе) ===")
                self.log(hexdump(raw))
                try:
                    envelope = json.loads(body.decode("utf-8"))
                    self.log("--- заголовок (JSON, открытая часть) ---")
                    self.log(json.dumps(
                        {k: v for k, v in envelope.items() if k != "enc"},
                        ensure_ascii=False))
                    enc = envelope.get("enc", {})
                    try:
                        plaintext = self.crypto.decrypt(
                            enc, protocol.aad_bytes(envelope)).decode("utf-8")
                        self.log(f"--- расшифровано (ключ совпал): {plaintext}")
                    except Exception:
                        self.log("--- расшифровка невозможна: ключ не совпал "
                                  "или данные повреждены")
                except Exception as exc:
                    self.log(f"--- не удалось разобрать JSON: {exc}")
        except (ConnectionError, OSError):
            pass

    @staticmethod
    def _recv_exact(conn: socket.socket, n: int) -> bytes | None:
        conn.settimeout(5)
        chunks = []
        remaining = n
        while remaining > 0:
            try:
                chunk = conn.recv(remaining)
            except OSError:
                return None
            if not chunk:
                return None
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="Wiretap — перехват трафика mesh-сети")
    parser.add_argument("--tcp-port", type=int, required=True)
    parser.add_argument("--key", default="meshchat-demo-key")
    parser.add_argument("--beacon-port", type=int, default=50000)
    parser.add_argument("--duration", type=float, default=60.0)
    parser.add_argument("--out", default="wiretap_capture.txt")
    args = parser.parse_args()

    tap = Wiretap(f"TAP{uuid.uuid4().hex[:4]}", args.tcp_port,
                  derive_key(args.key), args.beacon_port, args.out)
    tap.run(args.duration)


if __name__ == "__main__":
    main()
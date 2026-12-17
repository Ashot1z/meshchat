"""Прикладной протокол MeshChat.

UDP-маячок (peer discovery), JSON, отправляется широковещательно:
{
  "proto": 1,             # версия протокола
  "id": "a1b2c3",         # идентификатор узла
  "tcp_port": 51001,      # порт TCP-сервера узла
  "ts": 1700000000.123    # время отправки (unix, сек)
}

TCP-кадр: [4 байта, длина big-endian][UTF-8 JSON-конверт].
Конверт сообщения:
{
  "type": "msg",
  "msg_id": "<uuid-hex>",       # для дедупликации
  "from": "<id отправителя>",
  "to": "<id получателя|broadcast>",
  "ttl": 5,                     # число оставшихся хопов
  "ts": 1700000000.123,
  "enc": {"nonce": "<b64>", "ct": "<b64>"}   # AES-256-GCM
}
Открытый текст сообщения шифруется в enc.ct; AAD — заголовок
без полей enc и ttl (ttl — маршрутная метаданная, меняется при
пересылке, поэтому не аутентифицируется: type, msg_id, from, to, ts).
"""
from __future__ import annotations

import json
import socket
import struct
import uuid

PROTO_VERSION = 1
LENGTH_PREFIX = struct.Struct(">I")  # 4 байта, длина JSON
MAX_FRAME = 1 << 20                  # 1 МБ — защита от аномальных кадров
AAD_FIELDS = ("type", "msg_id", "from", "to", "ts")


def new_msg_id() -> str:
    return uuid.uuid4().hex


def aad_bytes(envelope: dict) -> bytes:
    """Дополнительные аутентифицируемые данные (AAD) для GCM."""
    head = {k: envelope[k] for k in AAD_FIELDS}
    return json.dumps(head, sort_keys=True, separators=(",", ":")).encode("utf-8")


def pack_frame(obj: dict) -> bytes:
    body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return LENGTH_PREFIX.pack(len(body)) + body


def recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks = []
    remaining = n
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError("соединение закрыто")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def recv_frame(sock: socket.socket) -> dict:
    """Принять один TCP-кадр (заголовок длины + JSON)."""
    raw_len = recv_exact(sock, LENGTH_PREFIX.size)
    (length,) = LENGTH_PREFIX.unpack(raw_len)
    if length > MAX_FRAME:
        raise ValueError(f"кадр слишком большой: {length}")
    return json.loads(recv_exact(sock, length).decode("utf-8"))


def make_beacon(node_id: str, tcp_port: int, ts: float) -> bytes:
    payload = {
        "proto": PROTO_VERSION,
        "id": node_id,
        "tcp_port": tcp_port,
        "ts": ts,
    }
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def parse_beacon(data: bytes) -> dict:
    payload = json.loads(data.decode("utf-8"))
    if payload.get("proto") != PROTO_VERSION:
        raise ValueError(f"неподдерживаемая версия протокола: {payload.get('proto')}")
    return payload
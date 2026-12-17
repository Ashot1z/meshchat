"""История сообщений в SQLite (вариант D) с поиском."""
from __future__ import annotations

import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS messages (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    msg_id    TEXT NOT NULL,
    ts        REAL NOT NULL,
    sender    TEXT NOT NULL,
    recipient TEXT NOT NULL,
    text      TEXT NOT NULL,
    direction TEXT NOT NULL CHECK (direction IN ('in', 'out'))
);
CREATE INDEX IF NOT EXISTS idx_messages_ts ON messages (ts);
"""


class HistoryStore:
    def __init__(self, path: str) -> None:
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    def add(self, msg_id: str, ts: float, sender: str, recipient: str,
            text: str, direction: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO messages (msg_id, ts, sender, recipient, text, direction)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (msg_id, ts, sender, recipient, text, direction),
            )
            self._conn.commit()

    def last(self, limit: int = 10) -> list[tuple]:
        with self._lock:
            cur = self._conn.execute(
                "SELECT ts, direction, sender, recipient, text"
                " FROM messages ORDER BY id DESC LIMIT ?", (limit,))
            return list(reversed(cur.fetchall()))

    def search(self, query: str, limit: int = 20) -> list[tuple]:
        with self._lock:
            cur = self._conn.execute(
                "SELECT ts, direction, sender, recipient, text"
                " FROM messages WHERE text LIKE ? ORDER BY id DESC LIMIT ?",
                (f"%{query}%", limit))
            return list(reversed(cur.fetchall()))

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def format_ts(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))
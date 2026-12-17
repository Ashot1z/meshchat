"""Таблица известных соседей (peer table) с TTL."""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field


@dataclass
class Peer:
    id: str
    ip: str
    tcp_port: int
    last_seen: float = field(default_factory=time.time)

    def age(self) -> float:
        return time.time() - self.last_seen


class PeerTable:
    """Потокобезопасная таблица соседей с удалением по TTL."""

    def __init__(self, ttl_seconds: float) -> None:
        self.ttl = ttl_seconds
        self._lock = threading.RLock()
        self._peers: dict[str, Peer] = {}

    def update(self, peer_id: str, ip: str, tcp_port: int) -> bool:
        """Обновить запись; вернуть True, если узел новый."""
        with self._lock:
            is_new = peer_id not in self._peers
            self._peers[peer_id] = Peer(peer_id, ip, tcp_port)
            return is_new

    def remove(self, peer_id: str) -> None:
        with self._lock:
            self._peers.pop(peer_id, None)

    def get(self, peer_id: str) -> Peer | None:
        with self._lock:
            return self._peers.get(peer_id)

    def snapshot(self) -> list[Peer]:
        with self._lock:
            return sorted(self._peers.values(), key=lambda p: p.id)

    def prune_expired(self) -> list[Peer]:
        """Удалить записи старше TTL; вернуть удалённых."""
        now = time.time()
        expired = []
        with self._lock:
            for pid in list(self._peers):
                if now - self._peers[pid].last_seen > self.ttl:
                    expired.append(self._peers.pop(pid))
        return expired

    def __len__(self) -> int:
        with self._lock:
            return len(self._peers)
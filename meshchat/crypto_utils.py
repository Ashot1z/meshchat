"""Симметричное шифрование полезной нагрузки: AES-256-GCM.

Ключ извлекается из общего пароля через SHA-256 (для учебных целей).
В реальных системах пароль следует заменять на обмен ключами
(Diffie-Hellman / PKI) — см. README, раздел «Безопасность».
"""
from __future__ import annotations

import base64
import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_SIZE = 12  # байт, стандарт для AES-GCM
KEY_SIZE = 32    # AES-256


def derive_key(secret: str) -> bytes:
    """Пароль -> 32-байтный ключ AES-256."""
    return hashlib.sha256(secret.encode("utf-8")).digest()


class ChannelCrypto:
    """Шифрование/расшифровка полезной нагрузки алгоритмом AES-256-GCM.

    Nonce генерируется случайным для каждого сообщения и передаётся
    вместе с шифротекстом (поле ``enc.nonce``). GCM-тег (16 байт)
    автоматически присоединяется к шифротексту библиотекой.
    """

    def __init__(self, key: bytes) -> None:
        if len(key) != KEY_SIZE:
            raise ValueError(f"ключ должен быть {KEY_SIZE} байт")
        self._aesgcm = AESGCM(key)

    def encrypt(self, plaintext: bytes, aad: bytes) -> dict:
        nonce = os.urandom(NONCE_SIZE)
        ct = self._aesgcm.encrypt(nonce, plaintext, aad)
        return {
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ct": base64.b64encode(ct).decode("ascii"),
        }

    def decrypt(self, enc: dict, aad: bytes) -> bytes:
        nonce = base64.b64decode(enc["nonce"])
        ct = base64.b64decode(enc["ct"])
        return self._aesgcm.decrypt(nonce, ct, aad)
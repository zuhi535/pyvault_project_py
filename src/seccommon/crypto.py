from __future__ import annotations

import base64
import json
import secrets
from dataclasses import dataclass
from typing import Any, Dict, Tuple

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


@dataclass(frozen=True)
class KdfParams:
    # Argon2id
    time_cost: int = 3
    memory_cost_kib: int = 65536  # 64 MiB
    parallelism: int = 2
    hash_len: int = 32  # 256-bit

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": "argon2id",
            "time_cost": self.time_cost,
            "memory_cost_kib": self.memory_cost_kib,
            "parallelism": self.parallelism,
            "hash_len": self.hash_len,
        }

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "KdfParams":
        if d.get("type") != "argon2id":
            raise ValueError("Unsupported KDF type")
        return KdfParams(
            time_cost=int(d["time_cost"]),
            memory_cost_kib=int(d["memory_cost_kib"]),
            parallelism=int(d["parallelism"]),
            hash_len=int(d["hash_len"]),
        )


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


def derive_key(password: str, salt: bytes, params: KdfParams) -> bytes:
    pw_bytes = password.encode("utf-8")
    return hash_secret_raw(
        secret=pw_bytes,
        salt=salt,
        time_cost=params.time_cost,
        memory_cost=params.memory_cost_kib,
        parallelism=params.parallelism,
        hash_len=params.hash_len,
        type=Type.ID,
    )


def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> Tuple[bytes, bytes]:
    aesgcm = AESGCM(key)
    nonce = secrets.token_bytes(12)
    ct = aesgcm.encrypt(nonce, plaintext, aad)
    return nonce, ct


def aead_decrypt(key: bytes, nonce: bytes, ct: bytes, aad: bytes) -> bytes:
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ct, aad)


CHECK_PLAINTEXT = b"sec-suite-check-v1"
CHECK_AAD = b"sec-suite-check-aad"


def make_check_blob(key: bytes) -> Dict[str, str]:
    nonce, ct = aead_encrypt(key, CHECK_PLAINTEXT, CHECK_AAD)
    return {"nonce": b64e(nonce), "ct": b64e(ct)}


def verify_check_blob(key: bytes, blob: Dict[str, str]) -> None:
    pt = aead_decrypt(key, b64d(blob["nonce"]), b64d(blob["ct"]), CHECK_AAD)
    if pt != CHECK_PLAINTEXT:
        raise ValueError("Invalid check plaintext")


def encrypt_json(key: bytes, obj: Dict[str, Any], aad: bytes) -> Dict[str, str]:
    pt = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    nonce, ct = aead_encrypt(key, pt, aad)
    return {"nonce": b64e(nonce), "ct": b64e(ct)}


def decrypt_json(key: bytes, blob: Dict[str, str], aad: bytes) -> Dict[str, Any]:
    pt = aead_decrypt(key, b64d(blob["nonce"]), b64d(blob["ct"]), aad)
    return json.loads(pt.decode("utf-8"))


def encrypt_bytes(key: bytes, plaintext: bytes, aad: bytes) -> Dict[str, str]:
    nonce, ct = aead_encrypt(key, plaintext, aad)
    return {"nonce": b64e(nonce), "ct": b64e(ct)}


def decrypt_bytes(key: bytes, blob: Dict[str, str], aad: bytes) -> bytes:
    return aead_decrypt(key, b64d(blob["nonce"]), b64d(blob["ct"]), aad)

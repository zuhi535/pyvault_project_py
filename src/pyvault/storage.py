from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .crypto import KdfParams, b64d, b64e, derive_key, make_check_blob, verify_check_blob


VAULT_VERSION = 1


@dataclass
class VaultMeta:
    version: int
    vault_id: str
    kdf: KdfParams
    salt: bytes
    check: Dict[str, str]


def now_ts() -> int:
    import time
    return int(time.time())


def set_strict_permissions(path: Path) -> None:
    if os.name != "nt":
        os.chmod(path, 0o600)


def atomic_write_json(path: Path, data: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        set_strict_permissions(path)
    finally:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass


def create_vault(password: str, kdf: KdfParams, vault_id: str) -> Dict[str, Any]:
    import secrets
    salt = secrets.token_bytes(16)
    key = derive_key(password, salt, kdf)
    data = {
        "version": VAULT_VERSION,
        "vault_id": vault_id,
        "kdf": kdf.to_dict(),
        "salt": b64e(salt),
        "check": make_check_blob(key),
        "created_at": now_ts(),
        "updated_at": now_ts(),
        "records": [],  # list[{id, blob:{nonce,ct}}]
    }
    return data


def load_vault(path: Path) -> Dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(f"Vault nem található: {path}")
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)
    if data.get("version") != VAULT_VERSION:
        raise ValueError("Inkompatibilis vault verzió.")
    return data


def unlock_vault(path: Path, password: str) -> Tuple[bytes, Dict[str, Any], VaultMeta]:
    data = load_vault(path)

    vault_id = data["vault_id"]
    kdf = KdfParams.from_dict(data["kdf"])
    salt = b64d(data["salt"])
    key = derive_key(password, salt, kdf)

    try:
        verify_check_blob(key, data["check"])
    except Exception as e:
        raise ValueError("Hibás mesterjelszó vagy sérült vault.") from None

    meta = VaultMeta(
        version=int(data["version"]),
        vault_id=vault_id,
        kdf=kdf,
        salt=salt,
        check=data["check"],
    )
    return key, data, meta

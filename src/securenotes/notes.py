from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from seccommon.crypto import (
    KdfParams,
    b64d,
    b64e,
    decrypt_json,
    derive_key,
    encrypt_json,
    make_check_blob,
    verify_check_blob,
    aead_encrypt,
    aead_decrypt,
)
from seccommon.fs import atomic_write_json
from .model import Note, Attachment


VAULT_VERSION = 1
ATT_MAGIC = b"SSAT1"  # Sec-Suite ATtachment v1


def now_ts() -> int:
    import time
    return int(time.time())


def note_aad(vault_id: str, note_id: str) -> bytes:
    return f"securenotes:v1:{vault_id}:note:{note_id}".encode("utf-8")


def att_aad(vault_id: str, note_id: str, att_id: str) -> bytes:
    return f"securenotes:v1:{vault_id}:note:{note_id}:att:{att_id}".encode("utf-8")


def attachments_dir(notes_path: Path) -> Path:
    return notes_path.parent / f"{notes_path.stem}_attachments"


def _write_encrypted_attachment(path: Path, key: bytes, plaintext: bytes, aad: bytes) -> None:
    nonce, ct = aead_encrypt(key, plaintext, aad)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(ATT_MAGIC + nonce + ct)
    tmp.replace(path)


def _read_encrypted_attachment(path: Path, key: bytes, aad: bytes) -> bytes:
    raw = path.read_bytes()
    if len(raw) < len(ATT_MAGIC) + 12 or raw[: len(ATT_MAGIC)] != ATT_MAGIC:
        raise ValueError("Sérült attachment fájl (magic/format).")
    nonce = raw[len(ATT_MAGIC) : len(ATT_MAGIC) + 12]
    ct = raw[len(ATT_MAGIC) + 12 :]
    return aead_decrypt(key, nonce, ct, aad)


def create_notes_vault(password: str, kdf: KdfParams, vault_id: str) -> Dict[str, Any]:
    import secrets
    salt = secrets.token_bytes(16)
    key = derive_key(password, salt, kdf)
    return {
        "version": VAULT_VERSION,
        "vault_id": vault_id,
        "kdf": kdf.to_dict(),
        "salt": b64e(salt),
        "check": make_check_blob(key),
        "created_at": now_ts(),
        "updated_at": now_ts(),
        "records": [],
    }


def load(path: Path) -> Dict[str, Any]:
    data = __import__("json").load(path.open("r", encoding="utf-8"))
    if data.get("version") != VAULT_VERSION:
        raise ValueError("Inkompatibilis verzió.")
    return data


def unlock(path: Path, password: str) -> Tuple[bytes, Dict[str, Any], str, KdfParams]:
    data = load(path)
    vault_id = data["vault_id"]
    kdf = KdfParams.from_dict(data["kdf"])
    salt = b64d(data["salt"])
    key = derive_key(password, salt, kdf)
    verify_check_blob(key, data["check"])
    return key, data, vault_id, kdf


def list_notes(key: bytes, data: Dict[str, Any], vault_id: str) -> List[Note]:
    out: List[Note] = []
    for rec in data.get("records", []):
        nid = rec["id"]
        obj = decrypt_json(key, rec["blob"], aad=note_aad(vault_id, nid))
        out.append(Note.from_dict(obj))
    out.sort(key=lambda n: (n.title.lower(), n.updated_at), reverse=False)
    return out


def find_notes(key: bytes, data: Dict[str, Any], vault_id: str, query: Optional[str] = None, note_id: Optional[str] = None) -> List[Note]:
    notes = list_notes(key, data, vault_id)
    if note_id:
        return [n for n in notes if n.id == note_id]
    if query:
        q = query.lower().strip()

        def hay(n: Note) -> str:
            return " ".join([n.title, " ".join(n.tags), n.content]).lower()

        return [n for n in notes if q in hay(n)]
    return notes


def add_note(key: bytes, data: Dict[str, Any], vault_id: str, title: str, content: str, tags: List[str]) -> Note:
    nid = str(uuid.uuid4())
    ts = now_ts()
    note = Note(id=nid, title=title, content=content, tags=tags, attachments=[], created_at=ts, updated_at=ts)
    blob = encrypt_json(key, note.to_dict(), aad=note_aad(vault_id, nid))
    data["records"].append({"id": nid, "blob": blob})
    data["updated_at"] = ts
    return note


def update_note(key: bytes, data: Dict[str, Any], vault_id: str, note_id: str, title: Optional[str], content: Optional[str], tags: Optional[List[str]]) -> Note:
    ts = now_ts()
    for rec in data.get("records", []):
        if rec["id"] != note_id:
            continue
        obj = decrypt_json(key, rec["blob"], aad=note_aad(vault_id, note_id))
        note = Note.from_dict(obj)
        if title is not None:
            note.title = title
        if content is not None:
            note.content = content
        if tags is not None:
            note.tags = tags
        note.updated_at = ts
        rec["blob"] = encrypt_json(key, note.to_dict(), aad=note_aad(vault_id, note_id))
        data["updated_at"] = ts
        return note
    raise KeyError("Nincs ilyen note_id")


def _load_note_by_id(key: bytes, data: Dict[str, Any], vault_id: str, note_id: str) -> Tuple[Note, Dict[str, Any]]:
    for rec in data.get("records", []):
        if rec["id"] == note_id:
            obj = decrypt_json(key, rec["blob"], aad=note_aad(vault_id, note_id))
            return Note.from_dict(obj), rec
    raise KeyError("Nincs ilyen note_id")


def add_attachment(notes_path: Path, key: bytes, data: Dict[str, Any], vault_id: str, note_id: str, filename: str, content_bytes: bytes, mime: str = "application/octet-stream") -> Attachment:
    note, rec = _load_note_by_id(key, data, vault_id, note_id)

    att_id = str(uuid.uuid4())
    ts = now_ts()
    safe_name = Path(filename).name
    storage_name = f"{note_id}_{att_id}.bin"
    out_path = attachments_dir(notes_path) / storage_name

    _write_encrypted_attachment(out_path, key, content_bytes, aad=att_aad(vault_id, note_id, att_id))

    att = Attachment(
        id=att_id,
        filename=safe_name,
        mime=mime or "application/octet-stream",
        size=len(content_bytes),
        storage=storage_name,
        created_at=ts,
        updated_at=ts,
    )
    note.attachments = list(note.attachments or []) + [att]
    note.updated_at = ts

    rec["blob"] = encrypt_json(key, note.to_dict(), aad=note_aad(vault_id, note_id))
    data["updated_at"] = ts
    return att


def get_attachment(notes_path: Path, key: bytes, data: Dict[str, Any], vault_id: str, note_id: str, att_id: str) -> Tuple[Attachment, bytes]:
    note, _ = _load_note_by_id(key, data, vault_id, note_id)
    for a in note.attachments or []:
        if a.id == att_id:
            p = attachments_dir(notes_path) / a.storage
            b = _read_encrypted_attachment(p, key, aad=att_aad(vault_id, note_id, att_id))
            return a, b
    raise KeyError("Nincs ilyen attachment")


def delete_attachment(notes_path: Path, key: bytes, data: Dict[str, Any], vault_id: str, note_id: str, att_id: str) -> None:
    note, rec = _load_note_by_id(key, data, vault_id, note_id)
    kept: List[Attachment] = []
    removed: Optional[Attachment] = None
    for a in note.attachments or []:
        if a.id == att_id:
            removed = a
        else:
            kept.append(a)
    if removed is None:
        raise KeyError("Nincs ilyen attachment")

    p = attachments_dir(notes_path) / removed.storage
    if p.exists():
        p.unlink()

    note.attachments = kept
    note.updated_at = now_ts()
    rec["blob"] = encrypt_json(key, note.to_dict(), aad=note_aad(vault_id, note_id))
    data["updated_at"] = note.updated_at


def replace_attachment(notes_path: Path, key: bytes, data: Dict[str, Any], vault_id: str, note_id: str, att_id: str, filename: str, content_bytes: bytes, mime: str) -> Attachment:
    note, rec = _load_note_by_id(key, data, vault_id, note_id)
    ts = now_ts()
    for idx, a in enumerate(note.attachments or []):
        if a.id != att_id:
            continue
        out_path = attachments_dir(notes_path) / a.storage
        _write_encrypted_attachment(out_path, key, content_bytes, aad=att_aad(vault_id, note_id, att_id))
        a.filename = Path(filename).name
        a.mime = mime or "application/octet-stream"
        a.size = len(content_bytes)
        a.updated_at = ts
        note.attachments[idx] = a
        note.updated_at = ts
        rec["blob"] = encrypt_json(key, note.to_dict(), aad=note_aad(vault_id, note_id))
        data["updated_at"] = ts
        return a
    raise KeyError("Nincs ilyen attachment")


def delete_note(notes_path: Path, key: bytes, data: Dict[str, Any], vault_id: str, note_id: str) -> None:
    # delete attachments first
    try:
        note, _ = _load_note_by_id(key, data, vault_id, note_id)
        for a in note.attachments or []:
            p = attachments_dir(notes_path) / a.storage
            if p.exists():
                p.unlink()
    except Exception:
        pass

    before = len(data.get("records", []))
    data["records"] = [r for r in data.get("records", []) if r["id"] != note_id]
    if len(data["records"]) == before:
        raise KeyError("Nincs ilyen note_id")
    data["updated_at"] = now_ts()


def rekey(notes_path: Path, data: Dict[str, Any], vault_id: str, old_key: bytes, new_password: str, kdf_new: KdfParams) -> bytes:
    import secrets
    salt_new = secrets.token_bytes(16)
    new_key = derive_key(new_password, salt_new, kdf_new)

    notes = list_notes(old_key, data, vault_id)

    att_dir = attachments_dir(notes_path)
    att_dir.mkdir(parents=True, exist_ok=True)

    for n in notes:
        for a in n.attachments or []:
            p = att_dir / a.storage
            if not p.exists():
                continue
            b = _read_encrypted_attachment(p, old_key, aad=att_aad(vault_id, n.id, a.id))
            _write_encrypted_attachment(p, new_key, b, aad=att_aad(vault_id, n.id, a.id))

    data["kdf"] = kdf_new.to_dict()
    data["salt"] = b64e(salt_new)
    data["check"] = make_check_blob(new_key)
    data["records"] = []
    for n in notes:
        blob = encrypt_json(new_key, n.to_dict(), aad=note_aad(vault_id, n.id))
        data["records"].append({"id": n.id, "blob": blob})
    data["updated_at"] = now_ts()
    atomic_write_json(notes_path, data)
    return new_key

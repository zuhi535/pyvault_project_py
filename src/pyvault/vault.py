from __future__ import annotations

import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from .crypto import decrypt_json, encrypt_json
from .model import Entry
from .storage import atomic_write_json, now_ts


def entry_aad(vault_id: str, entry_id: str) -> bytes:
    # AAD megakadályozza a rekordok "átmozgatását" más vaultba / más ID alá
    return f"pyvault:v1:{vault_id}:entry:{entry_id}".encode("utf-8")


def list_entries(key: bytes, vault_id: str, data: Dict[str, Any]) -> List[Entry]:
    out: List[Entry] = []
    for rec in data.get("records", []):
        eid = rec["id"]
        obj = decrypt_json(key, rec["blob"], aad=entry_aad(vault_id, eid))
        out.append(Entry.from_dict(obj))
    return out


def find_entries(
    key: bytes,
    vault_id: str,
    data: Dict[str, Any],
    query: Optional[str] = None,
    entry_id: Optional[str] = None,
) -> List[Entry]:
    entries = list_entries(key, vault_id, data)
    if entry_id:
        return [e for e in entries if e.id == entry_id]
    if query:
        q = query.lower().strip()
        def hay(e: Entry) -> str:
            return " ".join([e.site, e.username, " ".join(e.tags or []), e.url or "", e.notes or ""]).lower()
        return [e for e in entries if q in hay(e)]
    return entries


def add_entry(
    key: bytes,
    vault_id: str,
    data: Dict[str, Any],
    site: str,
    username: str,
    password: str,
    url: Optional[str] = None,
    notes: Optional[str] = None,
    tags: Optional[List[str]] = None,
) -> Entry:
    eid = str(uuid.uuid4())
    ts = now_ts()
    entry = Entry(
        id=eid,
        site=site,
        username=username,
        password=password,
        url=url,
        notes=notes,
        tags=tags or [],
        created_at=ts,
        updated_at=ts,
    )

    blob = encrypt_json(key, entry.to_dict(), aad=entry_aad(vault_id, eid))
    data["records"].append({"id": eid, "blob": blob})
    data["updated_at"] = ts
    return entry


def update_entry(
    key: bytes,
    vault_id: str,
    data: Dict[str, Any],
    entry_id: str,
    *,
    site: Optional[str] = None,
    username: Optional[str] = None,
    password: Optional[str] = None,
    url: Optional[str] = None,
    notes: Optional[str] = None,
    tags: Optional[List[str]] = None,
) -> Entry:
    ts = now_ts()
    for i, rec in enumerate(data["records"]):
        if rec["id"] != entry_id:
            continue
        obj = decrypt_json(key, rec["blob"], aad=entry_aad(vault_id, entry_id))
        e = Entry.from_dict(obj)

        if site is not None:
            e.site = site
        if username is not None:
            e.username = username
        if password is not None:
            e.password = password
        if url is not None:
            e.url = url
        if notes is not None:
            e.notes = notes
        if tags is not None:
            e.tags = tags

        e.updated_at = ts
        rec["blob"] = encrypt_json(key, e.to_dict(), aad=entry_aad(vault_id, entry_id))
        data["updated_at"] = ts
        return e

    raise KeyError("Nincs ilyen entry_id")


def delete_entry(data: Dict[str, Any], entry_id: str) -> None:
    before = len(data.get("records", []))
    data["records"] = [r for r in data.get("records", []) if r["id"] != entry_id]
    if len(data["records"]) == before:
        raise KeyError("Nincs ilyen entry_id")
    data["updated_at"] = now_ts()

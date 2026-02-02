from pathlib import Path
import json
import uuid

import pytest

from pyvault.crypto import KdfParams, derive_key
from pyvault.storage import create_vault, atomic_write_json, unlock_vault
from pyvault.vault import add_entry, list_entries, entry_aad


def test_roundtrip(tmp_path: Path):
    vf = tmp_path / "vault.json"
    pw = "correct horse battery staple"
    data = create_vault(pw, KdfParams(), vault_id=str(uuid.uuid4()))
    atomic_write_json(vf, data)

    key, data2, meta = unlock_vault(vf, pw)
    add_entry(key, meta.vault_id, data2, "gmail.com", "u", "p", tags=["x"])
    atomic_write_json(vf, data2)

    key3, data3, meta3 = unlock_vault(vf, pw)
    entries = list_entries(key3, meta3.vault_id, data3)
    assert len(entries) == 1
    assert entries[0].site == "gmail.com"
    assert entries[0].password == "p"


def test_wrong_password(tmp_path: Path):
    vf = tmp_path / "vault.json"
    pw = "pw1"
    data = create_vault(pw, KdfParams(), vault_id=str(uuid.uuid4()))
    atomic_write_json(vf, data)

    with pytest.raises(ValueError):
        unlock_vault(vf, "pw2")


def test_record_swap_detected(tmp_path: Path):
    vf = tmp_path / "vault.json"
    pw = "pw1"
    data = create_vault(pw, KdfParams(), vault_id=str(uuid.uuid4()))
    atomic_write_json(vf, data)

    key, data2, meta = unlock_vault(vf, pw)
    e1 = add_entry(key, meta.vault_id, data2, "a.com", "u1", "p1")
    e2 = add_entry(key, meta.vault_id, data2, "b.com", "u2", "p2")
    atomic_write_json(vf, data2)

    # Swap blobs between IDs (should fail decrypt because AAD binds id)
    keyx, datax, metax = unlock_vault(vf, pw)
    recs = datax["records"]
    assert len(recs) == 2
    recs[0]["blob"], recs[1]["blob"] = recs[1]["blob"], recs[0]["blob"]
    atomic_write_json(vf, datax)

    keyy, datay, metay = unlock_vault(vf, pw)
    with pytest.raises(Exception):
        list_entries(keyy, metay.vault_id, datay)

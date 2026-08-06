from __future__ import annotations

def _open_folder(path: str) -> None:
    """Open a folder on the local machine (works on Windows/macOS/Linux)."""
    try:
        if sys.platform.startswith("win"):
            os.startfile(path)  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.Popen(["open", path])
        else:
            subprocess.Popen(["xdg-open", path])
    except Exception as e:
        st.error(f"Nem sikerült megnyitni a mappát: {e}")


import os
import subprocess
import sys
import sys
from pathlib import Path as _Path

# Force this project's bundled packages (./src) to be FIRST on sys.path
_SRC = (_Path(__file__).parent / "src").resolve()
_src_s = str(_SRC)

# Remove existing occurrences (so we can re-insert at 0)
sys.path = [p for p in sys.path if p != _src_s]

# Optional: drop a known conflicting editable path if present
sys.path = [p for p in sys.path if "sec_suite" not in p.replace("/", "\\").lower()]

sys.path.insert(0, _src_s)

import io
import json
import csv
import time
import mimetypes
from pathlib import Path
from typing import List, Dict, Any, Optional

import streamlit as st

# PyVault
from pyvault.crypto import (
    KdfParams as PVKdfParams,
    b64e as pv_b64e,
    derive_key as pv_derive_key,
    make_check_blob as pv_make_check_blob,
    encrypt_json as pv_encrypt_json,
)
from pyvault.storage import (
    atomic_write_json as pv_atomic_write_json,
    unlock_vault as pv_unlock_vault,
    now_ts as pv_now_ts,
    create_vault as pv_create_vault,
)
from pyvault.vault import (
    add_entry as pv_add_entry,
    delete_entry as pv_delete_entry,
    entry_aad as pv_entry_aad,
    find_entries as pv_find_entries,
    list_entries as pv_list_entries,
    update_entry as pv_update_entry,
)

# Secure Notes
from seccommon.crypto import KdfParams as SNKdfParams
from seccommon.fs import atomic_write_json as sn_atomic_write_json
from securenotes.notes import (
    unlock as sn_unlock,
    create_notes_vault as sn_create_vault,
    add_note as sn_add_note,
    find_notes as sn_find_notes,
    update_note as sn_update_note,
    delete_note as sn_delete_note,
    add_attachment as sn_add_attachment,
    get_attachment as sn_get_attachment,
    delete_attachment as sn_delete_attachment,
    replace_attachment as sn_replace_attachment,
    rekey as sn_rekey,
)

# Secrets Scanner
from secretscanner.scanner import scan as ss_scan

# PDF
from pypdf import PdfReader, PdfWriter
from openpyxl import Workbook


st.set_page_config(page_title="Security Portal", page_icon="🛡️", layout="wide")

# --- UI polish (CSS) ---
st.markdown(
    '''
    <style>
      .stApp {
        background: radial-gradient(1200px 800px at 20% 10%, rgba(124,58,237,0.18), transparent 50%),
                    radial-gradient(900px 700px at 80% 0%, rgba(59,130,246,0.14), transparent 45%),
                    radial-gradient(900px 700px at 80% 90%, rgba(16,185,129,0.10), transparent 45%),
                    linear-gradient(180deg, #0B1220 0%, #070B14 100%);
      }

      section.main > div.block-container { padding-top: 1.25rem; max-width: 1250px; }

      [data-testid="stSidebar"] {
        background: linear-gradient(180deg, rgba(17,26,46,0.96), rgba(11,18,32,0.96));
        border-right: 1px solid rgba(255,255,255,0.06);
      }

      .sp-card {
        border: 1px solid rgba(255,255,255,0.08);
        background: rgba(17,26,46,0.55);
        box-shadow: 0 10px 30px rgba(0,0,0,0.30);
        border-radius: 18px;
        padding: 16px 18px;
        backdrop-filter: blur(8px);
      }

      .sp-hero {
        border: 1px solid rgba(255,255,255,0.08);
        background: linear-gradient(135deg, rgba(124,58,237,0.20), rgba(59,130,246,0.10), rgba(16,185,129,0.08));
        border-radius: 22px;
        padding: 18px 18px 14px 18px;
        position: relative;
        overflow: hidden;
      }
      .sp-hero:before {
        content: "";
        position: absolute;
        inset: -40%;
        background: radial-gradient(circle at 30% 30%, rgba(255,255,255,0.22), transparent 45%);
        animation: sp-float 10s ease-in-out infinite;
        transform: rotate(10deg);
      }
      @keyframes sp-float {
        0% { transform: translate3d(0,0,0) rotate(10deg); opacity: 0.35; }
        50% { transform: translate3d(2%, 2%, 0) rotate(12deg); opacity: 0.55; }
        100% { transform: translate3d(0,0,0) rotate(10deg); opacity: 0.35; }
      }
      .sp-hero-inner { position: relative; z-index: 1; display: flex; gap: 14px; align-items: center; }
      .sp-logo {
        width: 44px; height: 44px; border-radius: 14px;
        display: grid; place-items: center;
        background: rgba(0,0,0,0.25);
        border: 1px solid rgba(255,255,255,0.10);
      }
      .sp-title { font-size: 30px; font-weight: 800; letter-spacing: -0.4px; margin: 0; }
      .sp-sub { margin: 2px 0 0 0; color: rgba(229,231,235,0.72); font-size: 13px; }

      .sp-badges { margin-top: 10px; display: flex; flex-wrap: wrap; gap: 8px; }
      .sp-badge {
        font-size: 12px;
        padding: 6px 10px;
        border-radius: 999px;
        border: 1px solid rgba(255,255,255,0.10);
        background: rgba(0,0,0,0.18);
        color: rgba(229,231,235,0.86);
      }

      .stButton>button {
        border-radius: 14px !important;
        border: 1px solid rgba(255,255,255,0.10) !important;
        background: rgba(17,26,46,0.65) !important;
        transition: transform 0.06s ease, background 0.12s ease, border-color 0.12s ease;
      }
      .stButton>button:hover {
        transform: translateY(-1px);
        border-color: rgba(124,58,237,0.35) !important;
        background: rgba(124,58,237,0.12) !important;
      }

      .stTextInput input, .stTextArea textarea, .stNumberInput input {
        border-radius: 14px !important;
      }

      [data-testid="stDataFrame"] {
        border: 1px solid rgba(255,255,255,0.08);
        border-radius: 18px;
        overflow: hidden;
      }

      div[data-baseweb="tab-list"] {
        gap: 6px;
        background: rgba(17,26,46,0.40);
        border: 1px solid rgba(255,255,255,0.08);
        padding: 6px;
        border-radius: 16px;
      }
      button[data-baseweb="tab"] {
        border-radius: 12px !important;
        padding: 10px 12px !important;
      }
      button[data-baseweb="tab"][aria-selected="true"] {
        background: rgba(124,58,237,0.18) !important;
        border: 1px solid rgba(124,58,237,0.35) !important;
      }
    </style>
    ''',
    unsafe_allow_html=True,
)


def ns(prefix: str, key: str) -> str:
    return f"{prefix}{key}"


def set_status(prefix: str, kind: str, msg: str) -> None:
    st.session_state[ns(prefix, "status")] = (kind, msg)


def show_status(prefix: str) -> None:
    s = st.session_state.get(ns(prefix, "status"))
    if not s:
        return
    kind, msg = s
    if kind == "success":
        st.success(msg)
    elif kind == "error":
        st.error(msg)
    elif kind == "warning":
        st.warning(msg)
    else:
        st.info(msg)


def clear_status(prefix: str) -> None:
    st.session_state.pop(ns(prefix, "status"), None)


# ----------------------------- Utilities -----------------------------
def gen_password(length: int) -> str:
    import secrets
    import string

    if length < 12:
        raise ValueError("Minimum 12 karakter javasolt.")
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]{};:,.?/"
    picks = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
        secrets.choice("!@#$%^&*()-_=+[]{};:,.?/"),
    ]
    picks += [secrets.choice(alphabet) for _ in range(length - len(picks))]
    secrets.SystemRandom().shuffle(picks)
    return "".join(picks)


def parse_range_spec(spec: str, n_pages: int) -> List[int]:
    # Accepts: "1-3,5,7-" and returns 0-based page indices.
    spec = (spec or "").strip()
    if not spec:
        raise ValueError("Üres tartomány.")
    out: List[int] = []
    parts = [p.strip() for p in spec.split(",") if p.strip()]
    for p in parts:
        if "-" in p:
            a, b = p.split("-", 1)
            a = a.strip()
            b = b.strip()
            start = int(a) if a else 1
            end = int(b) if b else n_pages
            if start < 1 or end < 1 or start > n_pages:
                raise ValueError(f"Hibás tartomány: {p}")
            end = min(end, n_pages)
            if end < start:
                raise ValueError(f"Hibás tartomány: {p}")
            out.extend(list(range(start - 1, end)))
        else:
            idx = int(p)
            if idx < 1 or idx > n_pages:
                raise ValueError(f"Hibás oldal: {p}")
            out.append(idx - 1)
    return out


def pdf_extract_text_pymupdf(pdf_bytes: bytes) -> List[str]:
    # (removed)
    texts = []
    for i in range(doc.page_count):
        texts.append(doc.load_page(i).get_text("text") or "")
    doc.close()
    return texts

def pdf_extract_text_pypdf(pdf_bytes: bytes) -> List[str]:
    # Portable fallback: use pypdf built-in text extraction (no native deps).
    reader = PdfReader(io.BytesIO(pdf_bytes))
    texts: List[str] = []
    for p in reader.pages:
        try:
            texts.append(p.extract_text() or "")
        except Exception:
            texts.append("")
    return texts


def pdf_search(pdf_bytes: bytes, keywords: List[str]) -> List[Dict[str, Any]]:
    texts = pdf_extract_text_pypdf(pdf_bytes)
    results = []
    kws = [k.strip() for k in keywords if k.strip()]
    kws_lower = [k.lower() for k in kws]
    for i, t in enumerate(texts, start=1):
        tl = t.lower()
        for kw, kwl in zip(kws, kws_lower):
            pos = tl.find(kwl)
            if pos == -1:
                continue
            start = max(0, pos - 60)
            end = min(len(t), pos + len(kw) + 60)
            snippet = t[start:end].replace("\n", " ").strip()
            results.append({"page": i, "keyword": kw, "snippet": snippet})
    return results


def workbook_bytes(rows: List[Dict[str, Any]], sheet_name: str = "Results") -> bytes:
    wb = Workbook()
    ws = wb.active
    ws.title = sheet_name
    if not rows:
        ws.append(["(empty)"])
    else:
        headers = list(rows[0].keys())
        ws.append(headers)
        for r in rows:
            ws.append([r.get(h, "") for h in headers])
    bio = io.BytesIO()
    wb.save(bio)
    return bio.getvalue()


# ----------------------------- Tab: PyVault -----------------------------
def render_pyvault():
    prefix = "pv_"
    c_left, c_right = st.columns([1, 2], gap="large")

    with c_left:
        st.subheader("🔐 PyVault")
        vault_path_str = st.text_input(
            "Vault fájl útvonala",
            value=st.session_state.get(ns(prefix, "vault_path"), "vault.json"),
            key=ns(prefix, "vault_path_in"),
        )
        st.session_state[ns(prefix, "vault_path")] = vault_path_str
        vault_path = Path(vault_path_str).expanduser()

        autolock_min = st.slider(
            "Auto-lock (perc)",
            1,
            60,
            int(st.session_state.get(ns(prefix, "autolock"), 5)),
            key=ns(prefix, "autolock_in"),
        )
        st.session_state[ns(prefix, "autolock")] = autolock_min

        show_status(prefix)
        st.divider()

        master = st.text_input("Mesterjelszó", type="password", key=ns(prefix, "master_in"))
        b1, b2 = st.columns(2)
        with b1:
            if st.button("Feloldás", use_container_width=True, key=ns(prefix, "unlock_btn")):
                clear_status(prefix)
                if not vault_path.exists():
                    set_status(prefix, "error", "A vault fájl nem létezik.")
                elif not master:
                    set_status(prefix, "error", "Add meg a mesterjelszót.")
                else:
                    try:
                        key, data, meta = pv_unlock_vault(vault_path, master)
                        st.session_state[ns(prefix, "key")] = key
                        st.session_state[ns(prefix, "data")] = data
                        st.session_state[ns(prefix, "meta")] = meta
                        st.session_state[ns(prefix, "unlocked")] = True
                        st.session_state[ns(prefix, "last_active")] = time.time()
                        set_status(prefix, "success", "Vault feloldva.")
                    except Exception:
                        st.session_state[ns(prefix, "unlocked")] = False
                        set_status(prefix, "error", "Nem sikerült feloldani (hibás jelszó vagy sérült vault).")
                st.rerun()
        with b2:
            if st.button(
                "Zárolás",
                use_container_width=True,
                disabled=not st.session_state.get(ns(prefix, "unlocked"), False),
                key=ns(prefix, "lock_btn"),
            ):
                for k in ["unlocked", "key", "data", "meta"]:
                    st.session_state.pop(ns(prefix, k), None)
                set_status(prefix, "info", "Vault zárolva.")
                st.rerun()

        st.divider()
        st.markdown("**Új vault**")
        with st.form(ns(prefix, "create_vault_form")):
            new_path_str = st.text_input("Új vault útvonal", value="vault.json", key=ns(prefix, "new_path"))
            memory_mib = st.selectbox("Argon2id memória (MiB)", options=[64, 128, 256], index=0, key=ns(prefix, "mem"))
            time_cost = st.selectbox("Argon2id time_cost", options=[2, 3, 4, 5], index=1, key=ns(prefix, "tc"))
            parallelism = st.selectbox("Argon2id parallelism", options=[1, 2, 4], index=1, key=ns(prefix, "par"))
            pw1 = st.text_input("Mesterjelszó", type="password", key=ns(prefix, "pw1"))
            pw2 = st.text_input("Mesterjelszó újra", type="password", key=ns(prefix, "pw2"))
            created = st.form_submit_button("Létrehozás", use_container_width=True)
        if created:
            clear_status(prefix)
            new_path = Path(new_path_str).expanduser()
            if new_path.exists():
                set_status(prefix, "error", "A megadott útvonalon már létezik fájl.")
            elif not pw1:
                set_status(prefix, "error", "A mesterjelszó nem lehet üres.")
            elif pw1 != pw2:
                set_status(prefix, "error", "A két mesterjelszó nem egyezik.")
            else:
                import uuid
                kdf = PVKdfParams(time_cost=int(time_cost), memory_cost_kib=int(memory_mib) * 1024, parallelism=int(parallelism), hash_len=32)
                data = pv_create_vault(pw1, kdf, vault_id=str(uuid.uuid4()))
                pv_atomic_write_json(new_path, data)
                st.session_state[ns(prefix, "vault_path")] = str(new_path)
                set_status(prefix, "success", f"Vault létrehozva: {new_path}")
            st.rerun()

    with c_right:
        st.subheader("Bejegyzések")

        last = st.session_state.get(ns(prefix, "last_active"))
        if st.session_state.get(ns(prefix, "unlocked"), False) and last:
            if time.time() - last > st.session_state.get(ns(prefix, "autolock"), 5) * 60:
                for k in ["unlocked", "key", "data", "meta"]:
                    st.session_state.pop(ns(prefix, k), None)
                set_status(prefix, "warning", "Auto-lock: zárolva inaktivitás miatt.")
                st.rerun()

        if not st.session_state.get(ns(prefix, "unlocked"), False):
            st.info("Nyisd meg a vault-ot a bal oldali panelen.")
            return

        st.session_state[ns(prefix, "last_active")] = time.time()

        vault_path = Path(st.session_state[ns(prefix, "vault_path")]).expanduser()
        key = st.session_state[ns(prefix, "key")]
        data = st.session_state[ns(prefix, "data")]
        meta = st.session_state[ns(prefix, "meta")]

        t1, t2, t3, t4 = st.tabs(["📄 Lista", "➕ Új", "✏️ Szerkesztés", "🔄 Rekey"])

        with t1:
            q = st.text_input("Keresés (site/username/tag/url/notes)", value="", key=ns(prefix, "q"))
            entries = pv_find_entries(key, meta.vault_id, data, query=q if q else None)
            rows = [
                {"id": e.id, "site": e.site, "username": e.username, "tags": ", ".join(e.tags or []), "url": e.url or "", "updated_at": e.updated_at}
                for e in sorted(entries, key=lambda x: (x.site, x.username))
            ]
            st.dataframe(rows, use_container_width=True, hide_index=True)

            st.divider()
            sel_id = st.text_input("Entry ID (másold ide a táblából)", value="", key=ns(prefix, "sel"))
            if sel_id:
                matches = pv_find_entries(key, meta.vault_id, data, entry_id=sel_id)
                if not matches:
                    st.error("Nincs ilyen ID.")
                else:
                    e = matches[0]
                    colA, colB = st.columns([2, 1])
                    with colA:
                        st.write(f"**Site:** {e.site}")
                        st.write(f"**Username:** {e.username}")
                        if e.url:
                            st.write(f"**URL:** {e.url}")
                        if e.tags:
                            st.write(f"**Tags:** {', '.join(e.tags)}")
                        if e.notes:
                            st.write("**Notes:**")
                            st.code(e.notes)
                    with colB:
                        reveal = st.checkbox("Jelszó megjelenítése", value=False, key=ns(prefix, "reveal"))
                        if reveal:
                            st.warning("A jelszó megjelenik a képernyőn — óvatosan.")
                            st.code(e.password)
                        if st.button("Bejegyzés törlése", type="primary", key=ns(prefix, "del")):
                            pv_delete_entry(data, sel_id)
                            pv_atomic_write_json(vault_path, data)
                            set_status(prefix, "success", "Bejegyzés törölve.")
                            st.rerun()

        with t2:
            with st.form(ns(prefix, "add_form")):
                site = st.text_input("Site", value="")
                username = st.text_input("Username", value="")
                url = st.text_input("URL", value="")
                tags = st.text_input("Tags (vesszővel)", value="")
                notes = st.text_area("Notes", value="")
                gen = st.checkbox("Generáljon jelszót", value=True)
                length = st.slider("Jelszó hossz", 12, 64, 24)
                password = st.text_input("Jelszó (ha nem generálsz)", type="password", value="")
                ok = st.form_submit_button("Mentés")
            if ok:
                if not site.strip() or not username.strip():
                    st.error("A site és username kötelező.")
                else:
                    pw = gen_password(length) if gen else password
                    if not pw:
                        st.error("Jelszó üres.")
                    else:
                        tag_list = [t.strip() for t in tags.split(",") if t.strip()]
                        e = pv_add_entry(key, meta.vault_id, data, site.strip(), username.strip(), pw, url=url.strip() or None, notes=notes or None, tags=tag_list)
                        pv_atomic_write_json(vault_path, data)
                        set_status(prefix, "success", f"Mentve. ID: {e.id}")
                        st.rerun()

        with t3:
            edit_id = st.text_input("Szerkesztendő Entry ID", value="", key=ns(prefix, "edit_id"))
            if edit_id:
                matches = pv_find_entries(key, meta.vault_id, data, entry_id=edit_id)
                if not matches:
                    st.error("Nincs ilyen ID.")
                else:
                    e = matches[0]
                    with st.form(ns(prefix, "edit_form")):
                        site = st.text_input("Site", value=e.site)
                        username = st.text_input("Username", value=e.username)
                        url = st.text_input("URL", value=e.url or "")
                        tags = st.text_input("Tags (vesszővel)", value=",".join(e.tags or []))
                        notes = st.text_area("Notes", value=e.notes or "")
                        change_pw = st.checkbox("Jelszó cseréje", value=False)
                        gen = st.checkbox("Generáljon új jelszót", value=False, disabled=not change_pw)
                        length = st.slider("Új jelszó hossz", 12, 64, 24, disabled=not (change_pw and gen))
                        new_pw = st.text_input("Új jelszó (ha nem generálsz)", type="password", value="", disabled=not (change_pw and not gen))
                        ok = st.form_submit_button("Frissítés")
                    if ok:
                        pw = None
                        if change_pw:
                            pw = gen_password(length) if gen else new_pw
                            if not pw:
                                st.error("Az új jelszó üres.")
                                return
                        tag_list = [t.strip() for t in tags.split(",") if t.strip()]
                        pv_update_entry(key, meta.vault_id, data, edit_id, site=site.strip(), username=username.strip(), password=pw, url=url.strip() or None, notes=notes or None, tags=tag_list)
                        pv_atomic_write_json(vault_path, data)
                        set_status(prefix, "success", "Frissítve.")
                        st.rerun()

        with t4:
            st.info("Új salt + új KDF paraméterek, majd minden rekord újratitkosítása az új kulccsal.")
            with st.form(ns(prefix, "rekey_form")):
                new_pw1 = st.text_input("Új mesterjelszó", type="password")
                new_pw2 = st.text_input("Új mesterjelszó újra", type="password")
                memory_mib = st.selectbox("Új Argon2id memória (MiB)", [64, 128, 256], index=0)
                time_cost = st.selectbox("Új Argon2id time_cost", [2, 3, 4, 5], index=1)
                parallelism = st.selectbox("Új Argon2id parallelism", [1, 2, 4], index=1)
                ok = st.form_submit_button("Rekey")
            if ok:
                if not new_pw1 or new_pw1 != new_pw2:
                    st.error("A mesterjelszavak nem egyeznek vagy üresek.")
                else:
                    import secrets as _secrets

                    salt_new = _secrets.token_bytes(16)
                    kdf_new = PVKdfParams(time_cost=int(time_cost), memory_cost_kib=int(memory_mib) * 1024, parallelism=int(parallelism), hash_len=32)
                    key_new = pv_derive_key(new_pw1, salt_new, kdf_new)

                    entries = pv_list_entries(key, meta.vault_id, data)
                    data["kdf"] = kdf_new.to_dict()
                    data["salt"] = pv_b64e(salt_new)
                    data["check"] = pv_make_check_blob(key_new)
                    data["records"] = []
                    for e in entries:
                        blob = pv_encrypt_json(key_new, e.to_dict(), aad=pv_entry_aad(meta.vault_id, e.id))
                        data["records"].append({"id": e.id, "blob": blob})
                    data["updated_at"] = pv_now_ts()

                    pv_atomic_write_json(vault_path, data)
                    st.session_state[ns(prefix, "key")] = key_new
                    set_status(prefix, "success", "Rekey kész. A vault feloldva maradt.")
                    st.rerun()


# ----------------------------- Tab: Secure Notes -----------------------------
def render_secure_notes():
    prefix = "sn_"
    c_left, c_right = st.columns([1, 2], gap="large")

    with c_left:
        st.subheader("🗒️ Secure Notes")
        notes_path_str = st.text_input("Notes vault útvonala", value=st.session_state.get(ns(prefix, "path"), "notes.json"), key=ns(prefix, "path_in"))
        st.session_state[ns(prefix, "path")] = notes_path_str
        notes_path = Path(notes_path_str).expanduser()

        autolock_min = st.slider("Auto-lock (perc)", 1, 60, int(st.session_state.get(ns(prefix, "autolock"), 5)), key=ns(prefix, "autolock_in"))
        st.session_state[ns(prefix, "autolock")] = autolock_min

        show_status(prefix)
        st.caption(f"Attachments: `{notes_path.parent / (notes_path.stem + '_attachments')}`")
        st.divider()

        master = st.text_input("Mesterjelszó", type="password", key=ns(prefix, "master"))
        b1, b2 = st.columns(2)
        with b1:
            if st.button("Feloldás", use_container_width=True, key=ns(prefix, "unlock")):
                clear_status(prefix)
                if not notes_path.exists():
                    set_status(prefix, "error", "A notes vault nem létezik.")
                elif not master:
                    set_status(prefix, "error", "Add meg a mesterjelszót.")
                else:
                    try:
                        key, data, vault_id, _kdf = sn_unlock(notes_path, master)
                        st.session_state[ns(prefix, "key")] = key
                        st.session_state[ns(prefix, "data")] = data
                        st.session_state[ns(prefix, "vault_id")] = vault_id
                        st.session_state[ns(prefix, "unlocked")] = True
                        st.session_state[ns(prefix, "last_active")] = time.time()
                        set_status(prefix, "success", "Feloldva.")
                    except Exception:
                        st.session_state[ns(prefix, "unlocked")] = False
                        set_status(prefix, "error", "Nem sikerült feloldani (hibás jelszó vagy sérült vault).")
                st.rerun()
        with b2:
            if st.button("Zárolás", use_container_width=True, disabled=not st.session_state.get(ns(prefix, "unlocked"), False), key=ns(prefix, "lock")):
                for k in ["unlocked", "key", "data", "vault_id"]:
                    st.session_state.pop(ns(prefix, k), None)
                set_status(prefix, "info", "Zárolva.")
                st.rerun()

        st.divider()
        st.markdown("**Új notes vault**")
        with st.form(ns(prefix, "create_form")):
            new_path_str = st.text_input("Új fájl", value="notes.json", key=ns(prefix, "new_path"))
            memory_mib = st.selectbox("Memória (MiB)", [64, 128, 256], index=0, key=ns(prefix, "mem"))
            time_cost = st.selectbox("time_cost", [2, 3, 4, 5], index=1, key=ns(prefix, "tc"))
            parallelism = st.selectbox("parallelism", [1, 2, 4], index=1, key=ns(prefix, "par"))
            pw1 = st.text_input("Mesterjelszó", type="password", key=ns(prefix, "pw1"))
            pw2 = st.text_input("Mesterjelszó újra", type="password", key=ns(prefix, "pw2"))
            create = st.form_submit_button("Létrehozás", use_container_width=True)
        if create:
            clear_status(prefix)
            new_path = Path(new_path_str).expanduser()
            if new_path.exists():
                set_status(prefix, "error", "Már létezik.")
            elif not pw1 or pw1 != pw2:
                set_status(prefix, "error", "Üres vagy nem egyezik.")
            else:
                import uuid
                kdf = SNKdfParams(time_cost=int(time_cost), memory_cost_kib=int(memory_mib) * 1024, parallelism=int(parallelism), hash_len=32)
                data = sn_create_vault(pw1, kdf, vault_id=str(uuid.uuid4()))
                sn_atomic_write_json(new_path, data)
                st.session_state[ns(prefix, "path")] = str(new_path)
                set_status(prefix, "success", f"Létrehozva: {new_path}")
            st.rerun()

    with c_right:
        st.subheader("Jegyzetek")

        last = st.session_state.get(ns(prefix, "last_active"))
        if st.session_state.get(ns(prefix, "unlocked"), False) and last:
            if time.time() - last > st.session_state.get(ns(prefix, "autolock"), 5) * 60:
                for k in ["unlocked", "key", "data", "vault_id"]:
                    st.session_state.pop(ns(prefix, k), None)
                set_status(prefix, "warning", "Auto-lock: zárolva inaktivitás miatt.")
                st.rerun()

        if not st.session_state.get(ns(prefix, "unlocked"), False):
            st.info("Nyisd meg a notes vault-ot a bal oldali panelen.")
            return

        st.session_state[ns(prefix, "last_active")] = time.time()

        notes_path = Path(st.session_state[ns(prefix, "path")]).expanduser()
        key = st.session_state[ns(prefix, "key")]
        data = st.session_state[ns(prefix, "data")]
        vault_id = st.session_state[ns(prefix, "vault_id")]

        t1, t2, t3 = st.tabs(["📄 Lista", "➕ Új", "🔄 Rekey"])

        with t1:
            q = st.text_input("Keresés (title/tags/content)", value="", key=ns(prefix, "q"))
            notes = sn_find_notes(key, data, vault_id, query=q if q else None)
            rows = [{"id": n.id, "title": n.title, "tags": ", ".join(n.tags), "files": len(n.attachments or []), "updated_at": n.updated_at} for n in notes]
            st.dataframe(rows, use_container_width=True, hide_index=True)

            st.divider()
            sel = st.text_input("Note ID (másold ide a táblából)", value="", key=ns(prefix, "sel"))
            if sel:
                matches = sn_find_notes(key, data, vault_id, note_id=sel)
                if not matches:
                    st.error("Nincs ilyen ID.")
                else:
                    n = matches[0]
                    st.subheader(n.title)
                    if n.tags:
                        st.caption(", ".join(n.tags))
                    st.markdown(n.content or "")

                    st.divider()
                    st.subheader("📎 Csatolmányok")

                    up = st.file_uploader("Új fájl hozzáadása ehhez a jegyzethez", key=ns(prefix, "upl"))
                    if up is not None and st.button("Fájl mentése", type="primary", key=ns(prefix, "upl_btn")):
                        b = up.getvalue()
                        mime = up.type or (mimetypes.guess_type(up.name)[0] or "application/octet-stream")
                        a = sn_add_attachment(notes_path, key, data, vault_id, sel, filename=up.name, content_bytes=b, mime=mime)
                        sn_atomic_write_json(notes_path, data)
                        set_status(prefix, "success", f"Fájl mentve: {a.filename}")
                        st.rerun()

                    if not n.attachments:
                        st.info("Nincs csatolmány ennél a jegyzetnél.")
                    else:
                        for a in n.attachments:
                            with st.expander(f"{a.filename}  ({a.mime}, {a.size} bytes)"):
                                try:
                                    _meta, b = sn_get_attachment(notes_path, key, data, vault_id, sel, a.id)
                                except Exception:
                                    st.error("Nem sikerült beolvasni a csatolmányt (hiányzik vagy sérült).")
                                    continue

                                if a.mime.startswith("image/"):
                                    st.image(b, caption=a.filename)

                                st.download_button("⬇️ Letöltés", data=b, file_name=a.filename, mime=a.mime, use_container_width=True, key=ns(prefix, f"dl_{a.id}"))

                                col1, col2 = st.columns(2)
                                with col1:
                                    if st.button("🗑️ Törlés", key=ns(prefix, f"del_{a.id}"), type="primary"):
                                        sn_delete_attachment(notes_path, key, data, vault_id, sel, a.id)
                                        sn_atomic_write_json(notes_path, data)
                                        set_status(prefix, "success", "Csatolmány törölve.")
                                        st.rerun()
                                with col2:
                                    rep = st.file_uploader("Csere / frissítés", key=ns(prefix, f"rep_{a.id}"))
                                    if rep is not None and st.button("Csere mentése", key=ns(prefix, f"repbtn_{a.id}")):
                                        bb = rep.getvalue()
                                        mm = rep.type or (mimetypes.guess_type(rep.name)[0] or "application/octet-stream")
                                        sn_replace_attachment(notes_path, key, data, vault_id, sel, a.id, rep.name, bb, mm)
                                        sn_atomic_write_json(notes_path, data)
                                        set_status(prefix, "success", "Csatolmány frissítve.")
                                        st.rerun()

                    with st.expander("✏️ Jegyzet szerkesztése", expanded=False):
                        with st.form(ns(prefix, "edit_form")):
                            title = st.text_input("Title", value=n.title)
                            tags = st.text_input("Tags (vesszővel)", value=",".join(n.tags))
                            content = st.text_area("Content (Markdown)", value=n.content, height=240)
                            ok = st.form_submit_button("Mentés")
                        if ok:
                            tag_list = [t.strip() for t in tags.split(",") if t.strip()]
                            sn_update_note(key, data, vault_id, sel, title=title, content=content, tags=tag_list)
                            sn_atomic_write_json(notes_path, data)
                            set_status(prefix, "success", "Mentve.")
                            st.rerun()

                    if st.button("🗑️ Jegyzet törlése (csatolmányokkal együtt)", type="primary", key=ns(prefix, "del_note")):
                        sn_delete_note(notes_path, key, data, vault_id, sel)
                        sn_atomic_write_json(notes_path, data)
                        set_status(prefix, "success", "Jegyzet törölve.")
                        st.rerun()

        with t2:
            with st.form(ns(prefix, "add_form")):
                title = st.text_input("Title")
                tags = st.text_input("Tags (vesszővel)")
                content = st.text_area("Content (Markdown)", height=260)
                ok = st.form_submit_button("Hozzáadás", use_container_width=True)
            if ok:
                if not title.strip():
                    st.error("A title kötelező.")
                else:
                    tag_list = [t.strip() for t in tags.split(",") if t.strip()]
                    nn = sn_add_note(key, data, vault_id, title=title.strip(), content=content or "", tags=tag_list)
                    sn_atomic_write_json(notes_path, data)
                    set_status(prefix, "success", f"Mentve. ID: {nn.id}")
                    st.rerun()

        with t3:
            st.info("Rekey: új mesterjelszó + új KDF, majd minden note és csatolmány újratitkosítása.")
            with st.form(ns(prefix, "rekey_form")):
                pw1 = st.text_input("Új mesterjelszó", type="password")
                pw2 = st.text_input("Új mesterjelszó újra", type="password")
                memory_mib = st.selectbox("Memória (MiB)", [64, 128, 256], index=0)
                time_cost = st.selectbox("time_cost", [2, 3, 4, 5], index=1)
                parallelism = st.selectbox("parallelism", [1, 2, 4], index=1)
                ok = st.form_submit_button("Rekey")
            if ok:
                if not pw1 or pw1 != pw2:
                    st.error("Üres vagy nem egyezik.")
                else:
                    kdf_new = SNKdfParams(time_cost=int(time_cost), memory_cost_kib=int(memory_mib) * 1024, parallelism=int(parallelism), hash_len=32)
                    new_key = sn_rekey(notes_path, data, vault_id, old_key=key, new_password=pw1, kdf_new=kdf_new)
                    st.session_state[ns(prefix, "key")] = new_key
                    set_status(prefix, "success", "Rekey kész.")
                    st.rerun()


# ----------------------------- Tab: Secrets Scanner -----------------------------
def render_secrets_scanner():
    prefix = "ss_"
    st.subheader("🕵️ Secrets Scanner (defensive)")
    show_status(prefix)

    c1, c2, c3 = st.columns([2, 1, 1])
    with c1:
        root = st.text_input("Repo / mappa útvonala", value=st.session_state.get(ns(prefix, "root"), "."), key=ns(prefix, "root_in"))
        st.session_state[ns(prefix, "root")] = root
    with c2:
        cur = st.session_state.get(ns(prefix, "sev"), "low")
        severity = st.selectbox("Minimum severity", options=["low", "medium", "high"], index=["low", "medium", "high"].index(cur), key=ns(prefix, "sev_in"))
        st.session_state[ns(prefix, "sev")] = severity
    with c3:
        use_gitignore = st.checkbox("Vegye figyelembe a .gitignore-t", value=st.session_state.get(ns(prefix, "gi"), True), key=ns(prefix, "gi_in"))
        st.session_state[ns(prefix, "gi")] = use_gitignore

    entropy = st.slider("Entropy threshold (heurisztika)", 3.5, 5.5, float(st.session_state.get(ns(prefix, "ent"), 4.2)), 0.1, key=ns(prefix, "ent_in"))
    st.session_state[ns(prefix, "ent")] = entropy

    if st.button("Szkennelés", type="primary", key=ns(prefix, "scan_btn")):
        clear_status(prefix)
        p = Path(root).expanduser()
        if not p.exists():
            set_status(prefix, "error", "Az útvonal nem létezik.")
        else:
            findings = ss_scan(p, use_gitignore=use_gitignore, severity_min=severity, entropy_threshold=entropy)
            st.session_state[ns(prefix, "findings")] = [f.to_dict() for f in findings]
            set_status(prefix, "success", f"Kész: {len(findings)} találat")
        st.rerun()

    rows = st.session_state.get(ns(prefix, "findings"), [])
    st.dataframe(rows, use_container_width=True, hide_index=True)

    if rows:
        j = json.dumps(rows, ensure_ascii=False, indent=2).encode("utf-8")
        st.download_button("⬇️ JSON letöltés", data=j, file_name="secrets_report.json", mime="application/json", key=ns(prefix, "dl_json"))

        sio = io.StringIO()
        w = csv.DictWriter(sio, fieldnames=["severity", "kind", "path", "line", "preview", "fingerprint", "confidence"])
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in w.fieldnames})
        st.download_button("⬇️ CSV letöltés", data=sio.getvalue().encode("utf-8"), file_name="secrets_report.csv", mime="text/csv", key=ns(prefix, "dl_csv"))

    st.info("Tipp: találat esetén kezeld úgy, mintha valódi secret lenne: rotálás/csere + repo history ellenőrzése.")


# ----------------------------- Tab: PDF Toolkit -----------------------------
def render_pdf_toolkit():
    st.subheader("📄 PDF Toolkit")
    t1, t2, t3, t4 = st.tabs(["➕ Merge", "✂️ Split", "🔀 Reorder", "🔎 Search"])

    with t1:
        files = st.file_uploader("PDF-ek feltöltése (merge)", type=["pdf"], accept_multiple_files=True, key="pdf_merge_files")
        if st.button("Merge", type="primary", key="pdf_merge_btn"):
            if not files:
                st.error("Tölts fel legalább 1 PDF-et.")
            else:
                writer = PdfWriter()
                for f in files:
                    r = PdfReader(io.BytesIO(f.getvalue()))
                    for page in r.pages:
                        writer.add_page(page)
                out = io.BytesIO()
                writer.write(out)
                st.download_button("⬇️ Letöltés (merged.pdf)", data=out.getvalue(), file_name="merged.pdf", mime="application/pdf", key="pdf_merge_dl")

    with t2:
        pdf = st.file_uploader("PDF feltöltése (split)", type=["pdf"], key="pdf_split_file")
        spec = st.text_input("Oldaltartomány (pl. 1-3,5,7-)", value="1-")
        if st.button("Split", type="primary", key="pdf_split_btn"):
            if not pdf:
                st.error("Tölts fel egy PDF-et.")
            else:
                pdf_bytes = pdf.getvalue()
                reader = PdfReader(io.BytesIO(pdf_bytes))
                n = len(reader.pages)
                try:
                    idxs = parse_range_spec(spec, n)
                except Exception as e:
                    st.error(f"Hibás tartomány: {e}")
                    return
                writer = PdfWriter()
                for i in idxs:
                    writer.add_page(reader.pages[i])
                out = io.BytesIO()
                writer.write(out)
                st.download_button("⬇️ Letöltés (split.pdf)", data=out.getvalue(), file_name="split.pdf", mime="application/pdf", key="pdf_split_dl")

    with t3:
        pdf = st.file_uploader("PDF feltöltése (reorder)", type=["pdf"], key="pdf_reorder_file")
        spec = st.text_input("Reorder kifejezés (pl. 2,1,3-)", value="1-")
        if st.button("Reorder", type="primary", key="pdf_reorder_btn"):
            if not pdf:
                st.error("Tölts fel egy PDF-et.")
            else:
                pdf_bytes = pdf.getvalue()
                reader = PdfReader(io.BytesIO(pdf_bytes))
                n = len(reader.pages)
                try:
                    idxs = parse_range_spec(spec, n)
                except Exception as e:
                    st.error(f"Hibás kifejezés: {e}")
                    return
                writer = PdfWriter()
                for i in idxs:
                    writer.add_page(reader.pages[i])
                out = io.BytesIO()
                writer.write(out)
                st.download_button("⬇️ Letöltés (reordered.pdf)", data=out.getvalue(), file_name="reordered.pdf", mime="application/pdf", key="pdf_reorder_dl")

    with t4:
        pdf = st.file_uploader("PDF feltöltése (search)", type=["pdf"], key="pdf_search_file")
        kw = st.text_input("Kulcsszavak (vesszővel)", value="", key="pdf_kw")
        if st.button("Search", type="primary", key="pdf_search_btn"):
            if not pdf:
                st.error("Tölts fel egy PDF-et.")
            elif not kw.strip():
                st.error("Adj meg legalább 1 kulcsszót.")
            else:
                pdf_bytes = pdf.getvalue()
                keywords = [k.strip() for k in kw.split(",") if k.strip()]
                rows = pdf_search(pdf_bytes, keywords)
                st.session_state["pdf_search_rows"] = rows
                st.success(f"Találatok: {len(rows)}")

        rows = st.session_state.get("pdf_search_rows", [])
        st.dataframe(rows, use_container_width=True, hide_index=True)

        if rows:
            sio = io.StringIO()
            w = csv.DictWriter(sio, fieldnames=["page", "keyword", "snippet"])
            w.writeheader()
            for r in rows:
                w.writerow(r)
            st.download_button("⬇️ CSV letöltés", data=sio.getvalue().encode("utf-8"), file_name="pdf_search.csv", mime="text/csv", key="pdf_search_csv")
            xls = workbook_bytes(rows, sheet_name="PDF Search")
            st.download_button(
                "⬇️ XLSX letöltés",
                data=xls,
                file_name="pdf_search.xlsx",
                mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                key="pdf_search_xlsx",
            )


# ----------------------------- Main -----------------------------
st.markdown(
    '''
    <div class="sp-hero">
      <div class="sp-hero-inner">
        <div class="sp-logo">🛡️</div>
        <div>
          <div class="sp-title">Security Portal</div>
          <div class="sp-sub">Egy host, több eszköz — minden lokális: a fájlok a gépeden maradnak.</div>
        </div>
      </div>
      <div class="sp-badges">
        <div class="sp-badge">🔐 PyVault</div>
        <div class="sp-badge">🗒️ Secure Notes + csatolmányok</div>
        <div class="sp-badge">🕵️ Secrets Scanner</div>
        <div class="sp-badge">📄 PDF Toolkit</div>
        <div class="sp-badge">⏱️ Auto-lock</div>
      </div>
    </div>
    ''',
    unsafe_allow_html=True,
)
st.write("")

tab_dash, tab_vault, tab_notes, tab_scan, tab_pdf = st.tabs(["🏠 Dashboard","🔐 PyVault","🗒️ Secure Notes","🕵️ Secrets Scanner","📄 PDF Toolkit"])

with tab_dash:
    st.markdown('<div class="sp-card">', unsafe_allow_html=True)
    st.subheader("🏠 Dashboard")
    st.caption("Gyors áttekintés + shortcutok. (A vault-ok csak akkor olvashatók, ha fel vannak oldva.)")

    c1, c2, c3, c4 = st.columns(4, gap="medium")

    with c1:
        unlocked = st.session_state.get("pv_unlocked", False)
        data = st.session_state.get("pv_data")
        n = len(data.get("records", [])) if (unlocked and isinstance(data, dict)) else 0
        st.metric("PyVault", f"{n} bejegyzés", "Feloldva" if unlocked else "Zárolva")

    with c2:
        unlocked = st.session_state.get("sn_unlocked", False)
        data = st.session_state.get("sn_data")
        n = len(data.get("records", [])) if (unlocked and isinstance(data, dict)) else 0
        st.metric("Secure Notes", f"{n} jegyzet", "Feloldva" if unlocked else "Zárolva")

    with c3:
        rows = st.session_state.get("ss_findings", []) or []
        st.metric("Secrets Scanner", f"{len(rows)} találat", "Legutóbbi szkennelés")

    with c4:
        st.metric("PDF Toolkit", "Készen áll", "Merge / Split / Reorder / Search")

    st.divider()
    st.markdown("### Gyors műveletek")
    a, b, c = st.columns(3, gap="medium")
    with a:
        st.info("🔐 PyVault → bal oldalt: Feloldás, majd **Új** fülben bejegyzés.")
    with b:
        st.info("🗒️ Secure Notes → feloldás után **Lista**: Note ID → csatolmány feltöltés.")
    with c:
        st.info("🕵️ Scanner → állítsd be a mappát, majd **Szkennelés**.")

    st.markdown("</div>", unsafe_allow_html=True)

with tab_vault:
    render_pyvault()

with tab_notes:
    render_secure_notes()

with tab_scan:
    render_secrets_scanner()

with tab_pdf:
    render_pdf_toolkit()

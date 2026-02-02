from __future__ import annotations

import time
from pathlib import Path

import streamlit as st

from pyvault.crypto import KdfParams, b64e, derive_key, make_check_blob
from pyvault.storage import atomic_write_json, unlock_vault, now_ts
from pyvault.vault import add_entry, delete_entry, entry_aad, find_entries, list_entries, update_entry

st.set_page_config(page_title="pyvault", page_icon="🔐", layout="wide")

DEFAULT_AUTOLOCK_SECONDS = 5 * 60  # 5 perc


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


def touch_activity():
    st.session_state["last_active"] = time.time()


def set_status(kind: str, msg: str):
    # kind: success|error|warning|info
    st.session_state["unlock_status"] = (kind, msg)


def clear_status():
    st.session_state.pop("unlock_status", None)


def autolock_check():
    last = st.session_state.get("last_active")
    timeout = st.session_state.get("autolock_seconds", DEFAULT_AUTOLOCK_SECONDS)
    if last is None:
        return
    if time.time() - last > timeout:
        for k in ["unlocked", "key", "data", "meta"]:
            st.session_state.pop(k, None)
        set_status("warning", "Auto-lock: a vault zárolva lett inaktivitás miatt.")
        st.stop()


def lock_now():
    for k in ["unlocked", "key", "data", "meta"]:
        st.session_state.pop(k, None)
    set_status("info", "Vault zárolva.")
    st.rerun()


def save_back(vault_path: Path):
    atomic_write_json(vault_path, st.session_state["data"])


def ensure_unlocked():
    autolock_check()
    if not st.session_state.get("unlocked"):
        st.info("A folytatáshoz nyisd meg a vault-ot a bal oldali sávban.")
        st.stop()
    touch_activity()


with st.sidebar:
    st.header("🔐 pyvault")

    vault_path_str = st.text_input("Vault fájl útvonala", value=str(st.session_state.get("vault_path", "vault.json")))
    vault_path = Path(vault_path_str).expanduser()
    st.session_state["vault_path"] = vault_path

    autolock_min = st.slider(
        "Auto-lock (perc)",
        min_value=1,
        max_value=60,
        value=int(st.session_state.get("autolock_seconds", DEFAULT_AUTOLOCK_SECONDS) / 60),
    )
    st.session_state["autolock_seconds"] = autolock_min * 60

    status = st.session_state.get("unlock_status")
    if status:
        kind, msg = status
        if kind == "success":
            st.success(msg)
        elif kind == "error":
            st.error(msg)
        elif kind == "warning":
            st.warning(msg)
        else:
            st.info(msg)

    st.divider()

    with st.form("unlock_form", clear_on_submit=True):
        master = st.text_input("Mesterjelszó", type="password", value="")
        submitted = st.form_submit_button("Feloldás", use_container_width=True)

    c1, c2 = st.columns(2)
    with c1:
        if st.button("Zárolás", use_container_width=True, disabled=not st.session_state.get("unlocked", False)):
            lock_now()
    with c2:
        if st.button("Státusz törlése", use_container_width=True):
            clear_status()
            st.rerun()

    if submitted:
        clear_status()
        if not vault_path.exists():
            set_status("error", "A megadott vault fájl nem létezik.")
        elif not master:
            set_status("error", "Add meg a mesterjelszót.")
        else:
            try:
                key, data, meta = unlock_vault(vault_path, master)
                st.session_state["key"] = key
                st.session_state["data"] = data
                st.session_state["meta"] = meta
                st.session_state["unlocked"] = True
                touch_activity()
                set_status("success", "Vault feloldva.")
            except Exception:
                # IMPORTANT: ne módosítsd az unlocked állapotot sikertelen próbánál
                set_status("error", "Nem sikerült feloldani (hibás jelszó vagy sérült vault).")
        st.rerun()

    st.divider()
    st.subheader("Új vault")
    with st.form("create_vault_form"):
        new_path_str = st.text_input("Új vault útvonal", value="vault.json", key="new_vault_path")
        memory_mib = st.selectbox("Argon2id memória (MiB)", options=[64, 128, 256], index=0)
        time_cost = st.selectbox("Argon2id time_cost", options=[2, 3, 4, 5], index=1)
        parallelism = st.selectbox("Argon2id parallelism", options=[1, 2, 4], index=1)
        pw1 = st.text_input("Mesterjelszó", type="password", key="new_master1")
        pw2 = st.text_input("Mesterjelszó újra", type="password", key="new_master2")
        created = st.form_submit_button("Létrehozás", use_container_width=True)

    if created:
        clear_status()
        new_path = Path(new_path_str).expanduser()
        if new_path.exists():
            set_status("error", "A megadott útvonalon már létezik fájl.")
        elif not pw1:
            set_status("error", "A mesterjelszó nem lehet üres.")
        elif pw1 != pw2:
            set_status("error", "A két mesterjelszó nem egyezik.")
        else:
            import uuid as _uuid
            from pyvault.storage import create_vault

            kdf = KdfParams(
                time_cost=int(time_cost),
                memory_cost_kib=int(memory_mib) * 1024,
                parallelism=int(parallelism),
                hash_len=32,
            )
            data = create_vault(pw1, kdf, vault_id=str(_uuid.uuid4()))
            atomic_write_json(new_path, data)
            st.session_state["vault_path"] = new_path
            set_status("success", f"Vault létrehozva: {new_path}")
        st.rerun()

# Main
st.title("🔐 pyvault — lokális titkosított vault")
ensure_unlocked()

vault_path = st.session_state["vault_path"]
key = st.session_state["key"]
data = st.session_state["data"]
meta = st.session_state["meta"]

tab1, tab2, tab3, tab4 = st.tabs(["📄 Lista", "➕ Új bejegyzés", "✏️ Szerkesztés", "🔄 Rekey"])

with tab1:
    st.subheader("Bejegyzések")
    q = st.text_input("Keresés (site/username/tag/url/notes)", value="")
    entries = find_entries(key, meta.vault_id, data, query=q if q else None)

    rows = []
    for e in sorted(entries, key=lambda x: (x.site, x.username)):
        rows.append(
            {
                "id": e.id,
                "site": e.site,
                "username": e.username,
                "tags": ", ".join(e.tags or []),
                "url": e.url or "",
                "updated_at": e.updated_at,
            }
        )
    st.dataframe(rows, use_container_width=True, hide_index=True)

    st.divider()
    st.subheader("Részletek")
    sel_id = st.text_input("Entry ID (másold ide a táblából)", value="")
    if sel_id:
        matches = find_entries(key, meta.vault_id, data, entry_id=sel_id)
        if not matches:
            st.error("Nincs ilyen ID.")
        else:
            e = matches[0]
            c1, c2 = st.columns([2, 1])
            with c1:
                st.write(f"**Site:** {e.site}")
                st.write(f"**Username:** {e.username}")
                if e.url:
                    st.write(f"**URL:** {e.url}")
                if e.tags:
                    st.write(f"**Tags:** {', '.join(e.tags)}")
                if e.notes:
                    st.write("**Notes:**")
                    st.code(e.notes)
            with c2:
                reveal = st.checkbox("Jelszó megjelenítése", value=False)
                if reveal:
                    st.warning("A jelszó megjelenik a képernyőn — óvatosan.")
                    st.code(e.password)

                if st.button("Bejegyzés törlése", type="primary"):
                    try:
                        delete_entry(data, sel_id)
                        save_back(vault_path)
                        set_status("success", "Bejegyzés törölve.")
                        st.rerun()
                    except Exception:
                        st.error("Törlés nem sikerült (ID?).")

with tab2:
    st.subheader("Új bejegyzés")
    with st.form("add_form"):
        site = st.text_input("Site", value="")
        username = st.text_input("Username", value="")
        url = st.text_input("URL", value="")
        tags = st.text_input("Tags (vesszővel)", value="")
        notes = st.text_area("Notes", value="")
        gen = st.checkbox("Generáljon jelszót", value=True)
        length = st.slider("Jelszó hossz", min_value=12, max_value=64, value=24)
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
                e = add_entry(
                    key,
                    meta.vault_id,
                    data,
                    site.strip(),
                    username.strip(),
                    pw,
                    url=url.strip() or None,
                    notes=notes or None,
                    tags=tag_list,
                )
                save_back(vault_path)
                set_status("success", f"Mentve. ID: {e.id}")
                st.rerun()

with tab3:
    st.subheader("Szerkesztés")
    edit_id = st.text_input("Szerkesztendő Entry ID", value="")
    if edit_id:
        matches = find_entries(key, meta.vault_id, data, entry_id=edit_id)
        if not matches:
            st.error("Nincs ilyen ID.")
        else:
            e = matches[0]
            with st.form("edit_form"):
                site = st.text_input("Site", value=e.site)
                username = st.text_input("Username", value=e.username)
                url = st.text_input("URL", value=e.url or "")
                tags = st.text_input("Tags (vesszővel)", value=",".join(e.tags or []))
                notes = st.text_area("Notes", value=e.notes or "")
                change_pw = st.checkbox("Jelszó cseréje", value=False)
                gen = st.checkbox("Generáljon új jelszót", value=False, disabled=not change_pw)
                length = st.slider("Új jelszó hossz", min_value=12, max_value=64, value=24, disabled=not (change_pw and gen))
                new_pw = st.text_input("Új jelszó (ha nem generálsz)", type="password", value="", disabled=not (change_pw and not gen))
                ok = st.form_submit_button("Frissítés")

            if ok:
                pw = None
                if change_pw:
                    pw = gen_password(length) if gen else new_pw
                    if not pw:
                        st.error("Az új jelszó üres.")
                        st.stop()
                tag_list = [t.strip() for t in tags.split(",") if t.strip()]
                try:
                    update_entry(
                        key,
                        meta.vault_id,
                        data,
                        edit_id,
                        site=site.strip(),
                        username=username.strip(),
                        password=pw,
                        url=url.strip() or None,
                        notes=notes or None,
                        tags=tag_list,
                    )
                    save_back(vault_path)
                    set_status("success", "Frissítve.")
                    st.rerun()
                except Exception:
                    st.error("Frissítés nem sikerült.")

with tab4:
    st.subheader("Rekey (mesterjelszó csere + újratitkosítás)")
    st.info("Új salt + új KDF paraméterek, majd minden rekord újratitkosítása az új kulccsal.")

    with st.form("rekey_form"):
        new_pw1 = st.text_input("Új mesterjelszó", type="password")
        new_pw2 = st.text_input("Új mesterjelszó újra", type="password")
        memory_mib = st.selectbox("Új Argon2id memória (MiB)", options=[64, 128, 256], index=0)
        time_cost = st.selectbox("Új Argon2id time_cost", options=[2, 3, 4, 5], index=1)
        parallelism = st.selectbox("Új Argon2id parallelism", options=[1, 2, 4], index=1)
        ok = st.form_submit_button("Rekey végrehajtása")

    if ok:
        if not new_pw1 or new_pw1 != new_pw2:
            st.error("A mesterjelszavak nem egyeznek vagy üresek.")
        else:
            import secrets as _secrets
            from pyvault.crypto import encrypt_json

            salt_new = _secrets.token_bytes(16)
            kdf_new = KdfParams(
                time_cost=int(time_cost),
                memory_cost_kib=int(memory_mib) * 1024,
                parallelism=int(parallelism),
                hash_len=32,
            )
            key_new = derive_key(new_pw1, salt_new, kdf_new)

            entries = list_entries(key, meta.vault_id, data)

            data["kdf"] = kdf_new.to_dict()
            data["salt"] = b64e(salt_new)
            data["check"] = make_check_blob(key_new)
            data["records"] = []
            for e in entries:
                blob = encrypt_json(key_new, e.to_dict(), aad=entry_aad(meta.vault_id, e.id))
                data["records"].append({"id": e.id, "blob": blob})
            data["updated_at"] = now_ts()

            save_back(vault_path)
            st.session_state["key"] = key_new
            set_status("success", "Rekey kész. A vault feloldva maradt ebben a sessionben.")
            st.rerun()

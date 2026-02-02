from __future__ import annotations

import getpass
import json
import secrets
import string
import time
import uuid
from pathlib import Path
from typing import Optional, List

import typer
from rich import print
from rich.table import Table

from .crypto import KdfParams, b64d, b64e, derive_key, make_check_blob, verify_check_blob
from .storage import atomic_write_json, create_vault, load_vault, unlock_vault
from .vault import add_entry, delete_entry, find_entries, list_entries, update_entry

app = typer.Typer(add_completion=False)


def prompt_master(confirm: bool = False) -> str:
    pw1 = getpass.getpass("Mesterjelszó: ")
    if not pw1:
        raise typer.BadParameter("A mesterjelszó nem lehet üres.")
    if confirm:
        pw2 = getpass.getpass("Mesterjelszó újra: ")
        if pw1 != pw2:
            raise typer.BadParameter("A két mesterjelszó nem egyezik.")
    return pw1


def gen_password(length: int) -> str:
    if length < 12:
        raise typer.BadParameter("Minimum 12 karakter javasolt.")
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


@app.command()
def init(
    vault_file: Path = typer.Argument(..., help="Vault fájl, pl. vault.json"),
    memory_mib: int = typer.Option(64, help="Argon2id memória MiB (64/128/256)"),
    time_cost: int = typer.Option(3, help="Argon2id idő faktor (2-5)"),
    parallelism: int = typer.Option(2, help="Argon2id párhuzamosság"),
):
    if vault_file.exists():
        raise typer.BadParameter("A vault már létezik.")
    if memory_mib < 16:
        raise typer.BadParameter("Túl alacsony memória. Min 16 MiB.")
    pw = prompt_master(confirm=True)
    kdf = KdfParams(time_cost=time_cost, memory_cost_kib=memory_mib * 1024, parallelism=parallelism, hash_len=32)
    vault_id = str(uuid.uuid4())
    data = create_vault(pw, kdf, vault_id=vault_id)
    atomic_write_json(vault_file, data)
    print(f"[green]Kész![/green] Létrehozva: {vault_file}")
    print(f"[dim]vault_id: {vault_id}[/dim]")


@app.command()
def add(
    vault_file: Path = typer.Argument(...),
    site: str = typer.Option(...),
    username: str = typer.Option(...),
    password: Optional[str] = typer.Option(None, help="Ha nincs megadva, bekéri."),
    generate: bool = typer.Option(False, help="Jelszó generálása."),
    length: int = typer.Option(20, help="Generált jelszó hossza."),
    url: Optional[str] = typer.Option(None),
    notes: Optional[str] = typer.Option(None),
    tags: Optional[str] = typer.Option(None, help="Vesszővel elválasztva, pl. work,mail"),
):
    master = prompt_master(confirm=False)
    key, data, meta = unlock_vault(vault_file, master)

    pw = gen_password(length) if generate else (password or getpass.getpass("Jelszó: "))
    if not pw:
        raise typer.BadParameter("A jelszó nem lehet üres.")

    tag_list: List[str] = [t.strip() for t in (tags or "").split(",") if t.strip()]
    e = add_entry(key, meta.vault_id, data, site, username, pw, url=url, notes=notes, tags=tag_list)
    atomic_write_json(vault_file, data)
    print(f"[green]Mentve:[/green] {e.site} ({e.username})  [dim]{e.id}[/dim]")


@app.command()
def list(
    vault_file: Path = typer.Argument(...),
    query: Optional[str] = typer.Option(None, help="Szűrés site/username/tag/url/notes mezőkre"),
):
    master = prompt_master(confirm=False)
    key, data, meta = unlock_vault(vault_file, master)
    entries = find_entries(key, meta.vault_id, data, query=query)

    table = Table(title="Bejegyzések")
    table.add_column("ID", style="dim", no_wrap=True)
    table.add_column("Site", no_wrap=True)
    table.add_column("Username", no_wrap=True)
    table.add_column("Tags")
    table.add_column("URL", overflow="fold")

    for e in sorted(entries, key=lambda x: (x.site, x.username)):
        table.add_row(e.id, e.site, e.username, ", ".join(e.tags or []), e.url or "")

    print(table)
    print(f"[dim]Összes: {len(entries)}[/dim]")


@app.command()
def get(
    vault_file: Path = typer.Argument(...),
    entry_id: Optional[str] = typer.Option(None, help="Pontos ID"),
    query: Optional[str] = typer.Option(None, help="Keresés (ha 1 találat, azt adja)"),
    show_password: bool = typer.Option(False, help="Jelszó megjelenítése (óvatosan)."),
    copy: bool = typer.Option(False, help="Jelszó vágólapra másolása."),
    copy_timeout: int = typer.Option(15, help="Másolás után ennyi mp múlva törölje a vágólapot."),
):
    master = prompt_master(confirm=False)
    key, data, meta = unlock_vault(vault_file, master)

    matches = find_entries(key, meta.vault_id, data, query=query, entry_id=entry_id)

    if not matches:
        raise typer.BadParameter("Nincs találat.")
    if len(matches) > 1 and not entry_id:
        raise typer.BadParameter(f"Több találat ({len(matches)}). Használd az --entry-id-t vagy pontosíts a --query-n.")

    e = matches[0]
    print(f"[bold]{e.site}[/bold]  [dim]{e.id}[/dim]")
    print(f"Username: {e.username}")
    if e.url:
        print(f"URL: {e.url}")
    if e.tags:
        print(f"Tags: {', '.join(e.tags)}")
    if e.notes:
        print(f"Notes: {e.notes}")

    if show_password:
        print(f"[yellow]Password:[/yellow] {e.password}")
        return

    if copy:
        try:
            import pyperclip  # type: ignore
        except ImportError:
            raise typer.BadParameter("pyperclip nincs telepítve. pip install pyperclip")

        pyperclip.copy(e.password)
        print(f"[green]Jelszó vágólapra másolva.[/green] {copy_timeout} mp múlva törlöm…")
        time.sleep(copy_timeout)
        try:
            if pyperclip.paste() == e.password:
                pyperclip.copy("")
        except Exception:
            pass
        print("[dim]Clipboard törlés kész (best-effort).[/dim]")


@app.command()
def delete(
    vault_file: Path = typer.Argument(...),
    entry_id: str = typer.Option(...),
):
    master = prompt_master(confirm=False)
    key, data, meta = unlock_vault(vault_file, master)
    # key/meta itt nem kell, de unlock ellenőrzéshez jó
    delete_entry(data, entry_id)
    atomic_write_json(vault_file, data)
    print(f"[green]Törölve:[/green] {entry_id}")


@app.command()
def update(
    vault_file: Path = typer.Argument(...),
    entry_id: str = typer.Option(...),
    site: Optional[str] = typer.Option(None),
    username: Optional[str] = typer.Option(None),
    password: Optional[str] = typer.Option(None),
    generate: bool = typer.Option(False),
    length: int = typer.Option(20),
    url: Optional[str] = typer.Option(None),
    notes: Optional[str] = typer.Option(None),
    tags: Optional[str] = typer.Option(None, help="Vesszővel elválasztva"),
):
    master = prompt_master(confirm=False)
    key, data, meta = unlock_vault(vault_file, master)

    new_pw = gen_password(length) if generate else password
    tag_list = None
    if tags is not None:
        tag_list = [t.strip() for t in tags.split(",") if t.strip()]

    e = update_entry(
        key,
        meta.vault_id,
        data,
        entry_id,
        site=site,
        username=username,
        password=new_pw,
        url=url,
        notes=notes,
        tags=tag_list,
    )
    atomic_write_json(vault_file, data)
    print(f"[green]Frissítve:[/green] {e.site} ({e.username})  [dim]{e.id}[/dim]")


@app.command()
def rekey(
    vault_file: Path = typer.Argument(..., help="Master jelszó cseréje + opcionális KDF param módosítás"),
    memory_mib: Optional[int] = typer.Option(None, help="Új Argon2id memória MiB (ha megadod)"),
    time_cost: Optional[int] = typer.Option(None, help="Új Argon2id time_cost (ha megadod)"),
    parallelism: Optional[int] = typer.Option(None, help="Új Argon2id parallelism (ha megadod)"),
):
    old_master = prompt_master(confirm=False)
    key_old, data, meta = unlock_vault(vault_file, old_master)

    new_master = prompt_master(confirm=True)

    # Új salt + KDF (ha változik)
    import secrets as _secrets
    salt_new = _secrets.token_bytes(16)
    kdf_new = meta.kdf
    if memory_mib is not None or time_cost is not None or parallelism is not None:
        kdf_new = KdfParams(
            time_cost=time_cost if time_cost is not None else meta.kdf.time_cost,
            memory_cost_kib=(memory_mib * 1024) if memory_mib is not None else meta.kdf.memory_cost_kib,
            parallelism=parallelism if parallelism is not None else meta.kdf.parallelism,
            hash_len=meta.kdf.hash_len,
        )

    key_new = derive_key(new_master, salt_new, kdf_new)

    # Ellenőrző blob újragenerálás
    data["kdf"] = kdf_new.to_dict()
    data["salt"] = b64e(salt_new)
    data["check"] = make_check_blob(key_new)

    # Minden rekord újratitkosítása
    # (decrypt old key, encrypt new key)
    from .vault import list_entries, entry_aad
    entries = list_entries(key_old, meta.vault_id, data)

    # Üresítsük és töltsük újra
    data["records"] = []
    from .crypto import encrypt_json
    for e in entries:
        blob = encrypt_json(key_new, e.to_dict(), aad=entry_aad(meta.vault_id, e.id))
        data["records"].append({"id": e.id, "blob": blob})

    from .storage import now_ts
    data["updated_at"] = now_ts()

    atomic_write_json(vault_file, data)
    print("[green]Kész![/green] Master jelszó és kulcs újragenerálva (rekey).")


@app.command()
def export_plain(
    vault_file: Path = typer.Argument(...),
    out: Path = typer.Option(..., help="Hova írjuk a plaintext exportot (JSON)"),
    i_understand_this_is_plaintext: bool = typer.Option(
        False, "--i-understand-this-is-plaintext", help="Kötelező zászló, különben nem exportál."
    ),
):
    if not i_understand_this_is_plaintext:
        raise typer.BadParameter("A plaintext export veszélyes. Add meg: --i-understand-this-is-plaintext")

    master = prompt_master(confirm=False)
    key, data, meta = unlock_vault(vault_file, master)
    entries = [e.to_dict() for e in list_entries(key, meta.vault_id, data)]
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(entries, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[yellow]Plaintext export elkészült:[/yellow] {out}")


@app.command()
def genpass(length: int = typer.Option(20)):
    print(gen_password(length))


def main() -> None:
    app()

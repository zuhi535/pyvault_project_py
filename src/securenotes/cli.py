from __future__ import annotations

import getpass
import json
import mimetypes
import os
import subprocess
import tempfile
import uuid
from pathlib import Path
from typing import List, Optional

import typer
from rich import print
from rich.markdown import Markdown
from rich.table import Table

from seccommon.crypto import KdfParams
from seccommon.fs import atomic_write_json
from .notes import (
    add_attachment,
    add_note,
    create_notes_vault,
    delete_attachment,
    delete_note,
    find_notes,
    get_attachment,
    rekey as rekey_impl,
    replace_attachment,
    unlock,
    update_note,
)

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


def read_multiline(prompt: str = "Tartalom (Ctrl+D / Ctrl+Z a végén):") -> str:
    print(f"[dim]{prompt}[/dim]")
    lines: List[str] = []
    try:
        while True:
            lines.append(input())
    except EOFError:
        pass
    return "\n".join(lines).strip()


@app.command()
def init(
    notes_file: Path = typer.Argument(..., help="Jegyzet vault fájl, pl. notes.json"),
    memory_mib: int = typer.Option(64, help="Argon2id memória MiB (64/128/256)"),
    time_cost: int = typer.Option(3, help="Argon2id time_cost (2-5)"),
    parallelism: int = typer.Option(2, help="Argon2id parallelism"),
):
    if notes_file.exists():
        raise typer.BadParameter("A notes vault már létezik.")
    pw = prompt_master(confirm=True)
    kdf = KdfParams(time_cost=time_cost, memory_cost_kib=memory_mib * 1024, parallelism=parallelism, hash_len=32)
    data = create_notes_vault(pw, kdf, vault_id=str(uuid.uuid4()))
    atomic_write_json(notes_file, data)
    print(f"[green]Kész![/green] Létrehozva: {notes_file}")
    print(f"[dim]Csatolmány mappa:[/dim] {notes_file.parent / (notes_file.stem + '_attachments')}")


@app.command()
def add(
    notes_file: Path = typer.Argument(...),
    title: str = typer.Option(...),
    tags: Optional[str] = typer.Option(None, help="Vesszővel elválasztva"),
    content: Optional[str] = typer.Option(None, help="Ha nincs, bekéri multi-line"),
):
    master = prompt_master(confirm=False)
    key, data, vault_id, _kdf = unlock(notes_file, master)

    tag_list = [t.strip() for t in (tags or "").split(",") if t.strip()]
    body = content if content is not None else read_multiline()
    note = add_note(key, data, vault_id, title=title, content=body, tags=tag_list)
    atomic_write_json(notes_file, data)
    print(f"[green]Mentve:[/green] {note.title}  [dim]{note.id}[/dim]")


@app.command()
def list(
    notes_file: Path = typer.Argument(...),
    query: Optional[str] = typer.Option(None),
):
    master = prompt_master(confirm=False)
    key, data, vault_id, _kdf = unlock(notes_file, master)
    notes = find_notes(key, data, vault_id, query=query)

    table = Table(title="Secure Notes")
    table.add_column("ID", style="dim", no_wrap=True)
    table.add_column("Title")
    table.add_column("Tags")
    table.add_column("Files", justify="right", no_wrap=True)
    table.add_column("Updated", justify="right", no_wrap=True)

    for n in notes:
        table.add_row(n.id, n.title, ", ".join(n.tags), str(len(n.attachments or [])), str(n.updated_at))

    print(table)
    print(f"[dim]Összes: {len(notes)}[/dim]")


@app.command()
def view(
    notes_file: Path = typer.Argument(...),
    note_id: Optional[str] = typer.Option(None),
    query: Optional[str] = typer.Option(None),
    show: bool = typer.Option(True, help="Tartalom megjelenítése"),
):
    master = prompt_master(confirm=False)
    key, data, vault_id, _kdf = unlock(notes_file, master)
    matches = find_notes(key, data, vault_id, query=query, note_id=note_id)

    if not matches:
        raise typer.BadParameter("Nincs találat.")
    if len(matches) > 1 and not note_id:
        raise typer.BadParameter(f"Több találat ({len(matches)}). Add meg a --note-id-t.")
    n = matches[0]

    print(f"[bold]{n.title}[/bold]  [dim]{n.id}[/dim]")
    if n.tags:
        print(f"[dim]Tags:[/dim] {', '.join(n.tags)}")
    if n.attachments:
        print(f"[dim]Csatolmányok:[/dim] {len(n.attachments)} db (lásd: attachments parancs)")
    if show:
        print(Markdown(n.content or ""))


@app.command()
def attachments(
    notes_file: Path = typer.Argument(...),
    note_id: str = typer.Option(...),
):
    master = prompt_master(confirm=False)
    key, data, vault_id, _kdf = unlock(notes_file, master)
    matches = find_notes(key, data, vault_id, note_id=note_id)
    if not matches:
        raise typer.BadParameter("Nincs ilyen note_id.")
    n = matches[0]

    table = Table(title=f"Csatolmányok — {n.title}")
    table.add_column("Att ID", style="dim", no_wrap=True)
    table.add_column("Filename")
    table.add_column("MIME")
    table.add_column("Size", justify="right")
    table.add_column("Updated", justify="right")
    for a in n.attachments or []:
        table.add_row(a.id, a.filename, a.mime, str(a.size), str(a.updated_at))
    print(table)


@app.command()
def attach(
    notes_file: Path = typer.Argument(...),
    note_id: str = typer.Option(...),
    file: Path = typer.Option(..., help="Feltöltendő fájl útvonala"),
    mime: Optional[str] = typer.Option(None, help="MIME típus (ha nincs, guess)"),
):
    master = prompt_master(confirm=False)
    key, data, vault_id, _kdf = unlock(notes_file, master)

    if not file.exists() or not file.is_file():
        raise typer.BadParameter("A megadott fájl nem létezik.")
    b = file.read_bytes()
    mt = mime or (mimetypes.guess_type(file.name)[0] or "application/octet-stream")

    a = add_attachment(notes_file, key, data, vault_id, note_id, filename=file.name, content_bytes=b, mime=mt)
    atomic_write_json(notes_file, data)
    print(f"[green]Csatolmány mentve:[/green] {a.filename}  [dim]{a.id}[/dim]")


@app.command()
def export_attachment(
    notes_file: Path = typer.Argument(...),
    note_id: str = typer.Option(...),
    att_id: str = typer.Option(...),
    out: Path = typer.Option(...),
):
    master = prompt_master(confirm=False)
    key, data, vault_id, _kdf = unlock(notes_file, master)
    a, b = get_attachment(notes_file, key, data, vault_id, note_id, att_id)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(b)
    print(f"[green]Export kész:[/green] {out}  [dim]{a.filename}[/dim]")


@app.command()
def delete_attachment_cmd(
    notes_file: Path = typer.Argument(...),
    note_id: str = typer.Option(...),
    att_id: str = typer.Option(...),
):
    master = prompt_master(confirm=False)
    key, data, vault_id, _kdf = unlock(notes_file, master)
    delete_attachment(notes_file, key, data, vault_id, note_id, att_id)
    atomic_write_json(notes_file, data)
    print(f"[green]Csatolmány törölve:[/green] {att_id}")


@app.command()
def replace_attachment_cmd(
    notes_file: Path = typer.Argument(...),
    note_id: str = typer.Option(...),
    att_id: str = typer.Option(...),
    file: Path = typer.Option(...),
    mime: Optional[str] = typer.Option(None),
):
    master = prompt_master(confirm=False)
    key, data, vault_id, _kdf = unlock(notes_file, master)
    if not file.exists() or not file.is_file():
        raise typer.BadParameter("A megadott fájl nem létezik.")
    b = file.read_bytes()
    mt = mime or (mimetypes.guess_type(file.name)[0] or "application/octet-stream")
    replace_attachment(notes_file, key, data, vault_id, note_id, att_id, file.name, b, mt)
    atomic_write_json(notes_file, data)
    print("[green]Csatolmány frissítve.[/green]")


@app.command()
def edit(
    notes_file: Path = typer.Argument(...),
    note_id: str = typer.Option(...),
):
    master = prompt_master(confirm=False)
    key, data, vault_id, _kdf = unlock(notes_file, master)
    matches = find_notes(key, data, vault_id, note_id=note_id)
    if not matches:
        raise typer.BadParameter("Nincs ilyen note_id.")
    n = matches[0]

    editor = os.environ.get("EDITOR")
    if not editor:
        raise typer.BadParameter("Nincs EDITOR beállítva. Pl. Windows: setx EDITOR \"code --wait\"")

    with tempfile.NamedTemporaryFile("w+", suffix=".md", delete=False, encoding="utf-8") as tf:
        tf.write(n.content or "")
        tf.flush()
        tmp_name = tf.name

    try:
        subprocess.call([*editor.split(), tmp_name])
        new_content = Path(tmp_name).read_text(encoding="utf-8", errors="ignore")
    finally:
        try:
            os.remove(tmp_name)
        except OSError:
            pass

    update_note(key, data, vault_id, note_id, title=None, content=new_content, tags=None)
    atomic_write_json(notes_file, data)
    print("[green]Mentve.[/green]")


@app.command()
def update(
    notes_file: Path = typer.Argument(...),
    note_id: str = typer.Option(...),
    title: Optional[str] = typer.Option(None),
    tags: Optional[str] = typer.Option(None),
    content: Optional[str] = typer.Option(None, help="Ha nincs megadva, változatlan"),
):
    master = prompt_master(confirm=False)
    key, data, vault_id, _kdf = unlock(notes_file, master)

    tag_list = None
    if tags is not None:
        tag_list = [t.strip() for t in tags.split(",") if t.strip()]

    update_note(key, data, vault_id, note_id, title=title, content=content, tags=tag_list)
    atomic_write_json(notes_file, data)
    print("[green]Frissítve.[/green]")


@app.command()
def delete(
    notes_file: Path = typer.Argument(...),
    note_id: str = typer.Option(...),
):
    master = prompt_master(confirm=False)
    key, data, vault_id, _kdf = unlock(notes_file, master)
    delete_note(notes_file, key, data, vault_id, note_id)
    atomic_write_json(notes_file, data)
    print(f"[green]Törölve:[/green] {note_id}")


@app.command()
def rekey(
    notes_file: Path = typer.Argument(...),
    memory_mib: int = typer.Option(64),
    time_cost: int = typer.Option(3),
    parallelism: int = typer.Option(2),
):
    old_master = prompt_master(confirm=False)
    key, data, vault_id, _kdf = unlock(notes_file, old_master)

    new_master = prompt_master(confirm=True)
    kdf_new = KdfParams(time_cost=time_cost, memory_cost_kib=memory_mib * 1024, parallelism=parallelism, hash_len=32)
    rekey_impl(notes_file, data, vault_id, old_key=key, new_password=new_master, kdf_new=kdf_new)
    print("[green]Rekey kész.[/green]")


@app.command()
def export_plain(
    notes_file: Path = typer.Argument(...),
    out: Path = typer.Option(...),
    i_understand_this_is_plaintext: bool = typer.Option(False, "--i-understand-this-is-plaintext"),
):
    if not i_understand_this_is_plaintext:
        raise typer.BadParameter("Add meg: --i-understand-this-is-plaintext")

    master = prompt_master(confirm=False)
    key, data, vault_id, _kdf = unlock(notes_file, master)
    notes = [n.to_dict() for n in find_notes(key, data, vault_id)]
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(notes, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[yellow]Plaintext export:[/yellow] {out}")


def main() -> None:
    app(prog_name="securenotes")


if __name__ == "__main__":
    main()

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any, Dict


def set_strict_permissions(path: Path) -> None:
    # Unix: 600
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

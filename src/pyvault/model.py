from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Optional


@dataclass
class Entry:
    id: str
    site: str
    username: str
    password: str
    url: Optional[str] = None
    notes: Optional[str] = None
    tags: List[str] = None
    created_at: int = 0
    updated_at: int = 0

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        if d["tags"] is None:
            d["tags"] = []
        return d

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "Entry":
        return Entry(
            id=d["id"],
            site=d.get("site", ""),
            username=d.get("username", ""),
            password=d.get("password", ""),
            url=d.get("url"),
            notes=d.get("notes"),
            tags=list(d.get("tags", []) or []),
            created_at=int(d.get("created_at", 0)),
            updated_at=int(d.get("updated_at", 0)),
        )

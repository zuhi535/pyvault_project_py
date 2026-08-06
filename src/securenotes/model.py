from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Any, Dict, List


@dataclass
class Attachment:
    id: str
    filename: str
    mime: str
    size: int
    storage: str  # relative file name in attachments dir
    created_at: int
    updated_at: int

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "Attachment":
        return Attachment(
            id=d["id"],
            filename=d.get("filename", ""),
            mime=d.get("mime", "application/octet-stream"),
            size=int(d.get("size", 0)),
            storage=d.get("storage", ""),
            created_at=int(d.get("created_at", 0)),
            updated_at=int(d.get("updated_at", 0)),
        )


@dataclass
class Note:
    id: str
    title: str
    content: str
    tags: List[str]
    attachments: List[Attachment]
    created_at: int
    updated_at: int

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["attachments"] = [a.to_dict() for a in self.attachments or []]
        return d

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "Note":
        atts = [Attachment.from_dict(x) for x in (d.get("attachments", []) or [])]
        return Note(
            id=d["id"],
            title=d.get("title", ""),
            content=d.get("content", ""),
            tags=list(d.get("tags", []) or []),
            attachments=atts,
            created_at=int(d.get("created_at", 0)),
            updated_at=int(d.get("updated_at", 0)),
        )

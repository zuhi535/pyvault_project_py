from __future__ import annotations

import hashlib
import math
import os
import re
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

import pathspec

DEFAULT_IGNORE_DIRS = {
    ".git", ".hg", ".svn",
    "node_modules", ".venv", "venv",
    "__pycache__", ".pytest_cache",
    "dist", "build", ".mypy_cache",
}

# A defensive scanner: match types are indicative; always rotate/replace real secrets.
PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("AWS_ACCESS_KEY_ID", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("AWS_SECRET_ACCESS_KEY", re.compile(r"(?i)\baws_secret_access_key\b\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?")),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("GITLAB_TOKEN", re.compile(r"\bglpat-[A-Za-z0-9\-_]{20,}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("STRIPE_LIVE_KEY", re.compile(r"\bsk_live_[A-Za-z0-9]{20,}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9\-_]+=*\.[A-Za-z0-9\-_]+=*\.[A-Za-z0-9\-_+/=]*\b")),
    ("GENERIC_PASSWORD_ASSIGN", re.compile(r"(?i)\b(pass(word)?|pwd|secret|api[_-]?key|token)\b\s*[:=]\s*['\"][^'\"]{6,}['\"]")),
]

# High entropy candidates (heuristic): base64/hex-like strings in code/config.
BASE64ish = re.compile(r"\b[A-Za-z0-9+/=]{24,}\b")
HEXish = re.compile(r"\b[0-9a-fA-F]{32,}\b")


@dataclass
class Finding:
    path: str
    line: int
    kind: str
    severity: str  # low/medium/high
    confidence: str  # low/medium/high
    preview: str
    fingerprint: str

    def to_dict(self) -> Dict:
        return asdict(self)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    ent = 0.0
    n = len(s)
    for c in freq.values():
        p = c / n
        ent -= p * math.log2(p)
    return ent


def redact(s: str, keep: int = 3) -> str:
    s = s.strip()
    if len(s) <= keep * 2:
        return "*" * len(s)
    return s[:keep] + "…" + s[-keep:]


def make_fingerprint(path: str, kind: str, raw: str, line: int) -> str:
    h = hashlib.sha256()
    h.update((path + "|" + kind + "|" + str(line) + "|" + raw).encode("utf-8", errors="ignore"))
    return h.hexdigest()[:16]


def load_ignore_regex(root: Path) -> List[re.Pattern]:
    p = root / ".secretscan-ignore"
    out: List[re.Pattern] = []
    if not p.exists():
        return out
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            out.append(re.compile(line))
        except re.error:
            # ignore bad regex lines
            continue
    return out


def compile_gitignore(root: Path) -> Optional[pathspec.PathSpec]:
    gi = root / ".gitignore"
    if not gi.exists():
        return None
    lines = [ln.rstrip("\n") for ln in gi.read_text(encoding="utf-8", errors="ignore").splitlines()]
    patterns = [ln for ln in lines if ln.strip() and not ln.strip().startswith("#")]
    if not patterns:
        return None
    return pathspec.PathSpec.from_lines("gitwildmatch", patterns)


def is_text_file(path: Path, max_bytes: int = 2_000_000) -> bool:
    try:
        if path.stat().st_size > max_bytes:
            return False
        with path.open("rb") as f:
            chunk = f.read(4096)
        # crude binary detection: lots of null bytes
        return b"\x00" not in chunk
    except OSError:
        return False


def iter_files(root: Path, use_gitignore: bool = True) -> Iterable[Path]:
    spec = compile_gitignore(root) if use_gitignore else None
    for dirpath, dirnames, filenames in os.walk(root):
        # prune ignored dirs
        dirnames[:] = [d for d in dirnames if d not in DEFAULT_IGNORE_DIRS and not d.startswith(".tox")]
        for fn in filenames:
            p = Path(dirpath) / fn
            rel = p.relative_to(root).as_posix()
            if spec and spec.match_file(rel):
                continue
            yield p


def scan_file(path: Path, root: Path, ignore_regex: List[re.Pattern], entropy_threshold: float = 4.2) -> List[Finding]:
    if not is_text_file(path):
        return []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    rel = path.relative_to(root).as_posix()
    findings: List[Finding] = []

    for i, line in enumerate(text.splitlines(), start=1):
        # ignore allowlist patterns
        if any(r.search(line) for r in ignore_regex):
            continue

        # explicit patterns
        for kind, rx in PATTERNS:
            m = rx.search(line)
            if not m:
                continue

            raw = m.group(0)
            if kind == "AWS_SECRET_ACCESS_KEY" and m.groups():
                raw = m.group(1)

            sev = "high" if kind in {"PRIVATE_KEY", "AWS_SECRET_ACCESS_KEY", "STRIPE_LIVE_KEY"} else "medium"
            conf = "high"
            preview = "[PRIVATE KEY]" if kind == "PRIVATE_KEY" else redact(raw)
            fp = make_fingerprint(rel, kind, raw, i)
            findings.append(Finding(rel, i, kind, sev, conf, preview, fp))

        # entropy heuristic (low confidence)
        # skip lines that already matched something
        if any(f.path == rel and f.line == i for f in findings):
            continue

        # base64ish candidates
        for m in BASE64ish.finditer(line):
            token = m.group(0)
            if len(token) < 24:
                continue
            ent = shannon_entropy(token)
            # base64 alphabet max entropy ~6; use conservative threshold
            if ent >= entropy_threshold:
                kind = "HIGH_ENTROPY_BASE64ISH"
                fp = make_fingerprint(rel, kind, token, i)
                findings.append(Finding(rel, i, kind, "low", "low", redact(token), fp))

        # hex candidates
        for m in HEXish.finditer(line):
            token = m.group(0)
            if len(token) < 32:
                continue
            ent = shannon_entropy(token.lower())
            if ent >= 3.2:  # hex max ~4
                kind = "HIGH_ENTROPY_HEXISH"
                fp = make_fingerprint(rel, kind, token, i)
                findings.append(Finding(rel, i, kind, "low", "low", redact(token), fp))

    return findings


def scan(
    root: Path,
    use_gitignore: bool = True,
    severity_min: str = "low",
    entropy_threshold: float = 4.2,
) -> List[Finding]:
    root = root.resolve()
    ignore_regex = load_ignore_regex(root)

    sev_rank = {"low": 1, "medium": 2, "high": 3}
    min_rank = sev_rank.get(severity_min, 1)

    out: List[Finding] = []
    for p in iter_files(root, use_gitignore=use_gitignore):
        fs = scan_file(p, root, ignore_regex, entropy_threshold=entropy_threshold)
        for f in fs:
            if sev_rank.get(f.severity, 1) >= min_rank:
                out.append(f)

    # stable sort
    out.sort(key=lambda x: (x.path, x.line, x.kind))
    return out

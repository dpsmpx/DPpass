"""Collect root license and attribution files from verified module sources."""
import re
from pathlib import Path

PRIMARY_NAMES = ("LICENSE", "LICENSE.txt", "LICENSE.md", "LICENCE", "COPYING", "LICENSE-APACHE")
NOTICE_NAME = re.compile(r"(?:LICENSE|LICENCE|COPYING|NOTICE|PATENTS|COPYRIGHT)(?:[._-].*)?", re.I)
MAX_FILE = 4 << 20
MAX_TOTAL = 8 << 20


def bundle(directory):
    """Return (primary license, full root notices), or None without a primary.

    This is root-level collection, not a recursive license audit. Reject
    symlinks and invalid text rather than silently dropping obligations.
    """
    root = Path(directory)
    files = sorted(p for p in root.iterdir() if NOTICE_NAME.fullmatch(p.name))
    files = [p for p in files if not p.is_dir() or p.is_symlink()]
    names = {p.name: p for p in files}
    primary = next((names[n] for n in PRIMARY_NAMES if n in names), None)
    if primary is None:
        return None
    total = 0
    texts = {}
    for path in [primary, *(p for p in files if p != primary)]:
        if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= MAX_FILE:
            raise ValueError(f"invalid notice file: {path.name}")
        raw = path.read_bytes()
        total += len(raw)
        if not 0 < len(raw) <= MAX_FILE or total > MAX_TOTAL:
            raise ValueError(f"notice size limit: {path.name}")
        text = raw.decode("utf-8-sig").strip()
        if not text or "\x00" in text:
            raise ValueError(f"empty or invalid notice: {path.name}")
        texts[path.name] = text + "\n"
    base = texts.pop(primary.name)
    combined = base + "".join(f"\n--- {name} ---\n{text}" for name, text in texts.items())
    return base, combined

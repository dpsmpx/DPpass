"""Корневые и проверенные вложенные уведомления из архивов модулей Go."""
import hashlib
import re
from pathlib import Path

PRIMARY_NAMES = ("LICENSE", "LICENSE.txt", "LICENSE.md", "LICENCE", "COPYING", "LICENSE-APACHE")
NOTICE_NAME = re.compile(r"(?:LICENSE|LICENCE|COPYING|NOTICE|PATENTS|COPYRIGHT)(?:[._-].*)?", re.I)
MAX_FILE = 4 << 20
MAX_TOTAL = 8 << 20

# D-43. Только проверенные подкаталоги из графа JNI. Изменение состава
# требует повторной сверки со стендом S4 и матрицей лицензий.
XRAY = "github.com/xtls/xray-core"
NESTED = {
    XRAY: ("transport/internet/masque/connectip/LICENSE",),
    "github.com/klauspost/compress": ("internal/snapref/LICENSE", "zstd/internal/xxhash/LICENSE.txt"),
    "github.com/refraction-networking/utls": ("dicttls/LICENSE",),
    "github.com/stretchr/testify": ("internal/difflib/LICENSE", "internal/spew/LICENSE"),
}

# SHA-256 всего блока модуля после сборки, включая корневой текст.
# Сверка готового APK не требует Go, доступа к сети или кешу модулей.
REVIEWED = {
    XRAY: "a395627e403891f26c041b532a4e8a9ee93616f2e22975e0171fd0b6af29ccdb",
    "github.com/klauspost/compress": "b0ca460028e52135a62edfed0c30345efd4adc44aa99724afdd4178243df4849",
    "github.com/refraction-networking/utls": "2e47246ab97b5cdd4c621dc68dedaeb4efd20db81faf2641af8b76e3364d38f3",
    "github.com/stretchr/testify": "add7d95b32658c8b1212f3d0512b1dd695a70070e7819d8fba2547e59a428edb",
}


def digest(text):
    # Каталог разделяет блоки пустыми строками, не входящими в текст.
    return hashlib.sha256(text.strip().encode("utf-8")).hexdigest()


def nested_path(root, name):
    parts = name.split("/")
    if (len(parts) < 2 or any(not p or p in (".", "..") or "\\" in p or ":" in p for p in parts)
            or not NOTICE_NAME.fullmatch(parts[-1])):
        raise ValueError(f"invalid notice path: {name}")
    path = root
    for part in parts:
        path = path / part
        if path.is_symlink():
            raise ValueError(f"symlink in notice path: {name}")
    return path


def bundle(directory, module=None):
    """Return (primary license, combined notices), or None without a primary.

    Reject symlinks and invalid text rather than silently dropping obligations.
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
    nested = [nested_path(root, name) for name in NESTED.get(module, ())]
    for path in [primary, *(p for p in files if p != primary), *nested]:
        if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= MAX_FILE:
            raise ValueError(f"invalid notice file: {path.name}")
        raw = path.read_bytes()
        total += len(raw)
        if not 0 < len(raw) <= MAX_FILE or total > MAX_TOTAL:
            raise ValueError(f"notice size limit: {path.name}")
        text = raw.decode("utf-8-sig").strip()
        if not text or "\x00" in text:
            raise ValueError(f"empty or invalid notice: {path.name}")
        texts[path.relative_to(root).as_posix()] = text + "\n"
    base = texts.pop(primary.name)
    combined = base
    for name, text in texts.items():
        # В compress полный текст snapref уже включён в корневой LICENSE.
        if "/" in name and (combined.startswith(text) or "\n" + text in combined):
            continue
        combined += f"\n--- {name} ---\n{text}"
    return base, combined

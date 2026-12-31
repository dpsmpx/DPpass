"""Сопоставление состава JNI и лицензионных файлов для двух версий Xray."""
import hashlib
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "legal"))
import notices  # noqa: E402
import notice_sources as sources  # noqa: E402

# Только в модуле 26.12.22. Не переносить эти файлы в уведомления
# закреплённой 26.11.9. При смене ядра потребуется пересмотр по D-18.
HTTP2 = {
    "common/http2/LICENSE": "911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad",
    "common/http2/PATENTS": "96f408bfae65bf137fc2525d3ecb030271c50c1e90799f87abf8846d8dd505cc",
}


def package_directories(rows, linked):
    """Собираем только пути от компилируемых пакетов до корня их модуля."""
    roots = {}
    directories = {}
    for row in rows:
        name, version, root, package = row.split("\t")
        if not root or not package or linked.get(name) != version:
            raise ValueError(f"Пакет не соответствует модулю JNI: {name}@{version}")
        root = Path(root)
        if roots.setdefault(name, root) != root:
            raise ValueError(f"Несколько корней модуля {name}")
        relative = Path(package).relative_to(root)
        if ".." in relative.parts:
            raise ValueError(f"Пакет вне модуля {name}")
        dirs = directories.setdefault(name, set())
        while relative.parts:
            dirs.add(relative)
            relative = relative.parent
    if roots.keys() != linked.keys() or not roots:
        raise ValueError(f"Нет пакетов для модулей JNI: {sorted(linked.keys() - roots.keys())}")
    return roots, directories


def nested_files(root, directories):
    files = set()
    for directory in sorted(directories):
        folder = root / directory
        if folder.is_symlink():
            raise ValueError(f"Ссылка вместо каталога пакета: {directory}")
        for path in folder.iterdir():
            if sources.NOTICE_NAME.fullmatch(path.name):
                if path.is_symlink():
                    raise ValueError(f"Ссылка вместо уведомления: {path.name}")
                if path.is_file():
                    files.add(path.relative_to(root).as_posix())
    return files


def verify(rows, linked, candidate):
    roots, directories = package_directories(rows, linked)
    matrix = {n: v for k, n, v, _ in notices.components() if k == "go"}
    digests = {}
    count = 0
    for name, root in sorted(roots.items()):
        if name not in matrix or (not candidate and matrix[name] != linked[name]):
            raise ValueError(f"Нет строки матрицы для {name}@{linked[name]}")
        found = nested_files(root, directories[name])
        expected = set(sources.NESTED.get(name, ()))
        if candidate and name == sources.XRAY:
            expected.update(HTTP2)
            for path, digest in HTTP2.items():
                if hashlib.sha256(sources.nested_path(root, path).read_bytes()).hexdigest() != digest:
                    raise ValueError(f"Изменён текст {name}/{path}")
        if found != expected:
            raise ValueError(f"Требуется сверка вложенных уведомлений {name}: {sorted(found ^ expected)}")
        count += len(found)
        bundle = sources.bundle(root, name)
        if bundle is None:
            raise ValueError(f"Нет лицензии модуля {name}")
        digests[name] = sources.digest(bundle[1])
        if name in sources.REVIEWED and digests[name] != sources.REVIEWED[name]:
            raise ValueError(f"Изменился блок уведомлений {name}")
    return digests, count


def audit(module, env, linked, candidate):
    # Флаги, CC и ABI те же, что у native.py android. Исключаем пакеты
    # стандартной библиотеки Go и собственные пакеты DPpass.
    template = ("{{if and .Module (not .Module.Main)}}{{.Module.Path}}\t{{.Module.Version}}"
                "\t{{.Module.Dir}}\t{{.Dir}}{{end}}")
    output = subprocess.check_output(["go", "list", "-mod=readonly", "-deps", "-buildmode=c-shared",
                                      "-tags=localdpi_native", "-f", template, "./jni"],
                                     cwd=module, env=env, text=True)
    return verify(output.splitlines(), linked, candidate)

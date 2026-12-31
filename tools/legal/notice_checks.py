#!/usr/bin/env python3
"""Structural checks for generated notices; not a legal approval or SPDX scanner."""
import argparse
import re
import tarfile
from collections import Counter
from pathlib import Path

import notice_sources

MAX_NOTICE = 8 << 20
MAX_DATABASE = 2 << 20
HEADING = re.compile(r"(?m)^--- \[([1-9][0-9]*)\] ---[ \t]*$")
REFERENCE = re.compile(r"; текст \[([1-9][0-9]*)\]$")


def check_catalog(text, items, extra_markers=()):
    """Check every matrix row, its license, and nonempty referenced text."""
    problems = []
    blocks = HEADING.split(text)
    head = blocks[0].splitlines()
    numbers = Counter(blocks[1::2])
    texts = dict(zip(blocks[1::2], blocks[2::2]))
    for number, count in numbers.items():
        if count != 1 or not texts[number].strip():
            problems.append(f"invalid license text [{number}]")
    used = set()
    for kind, name, version, license_ in items:
        prefix = f"* {name} {version} — {license_}"
        rows = [line for line in head if line == prefix or line.startswith(prefix + "; текст [")]
        if len(rows) != 1:
            problems.append(f"missing or duplicate notice: {prefix}")
            continue
        ref = REFERENCE.search(rows[0])
        if kind != "data" and (not ref or not texts.get(ref[1], "").strip()):
            problems.append(f"missing license text: {prefix}")
        if ref:
            used.add(ref[1])
            module = notice_sources.XRAY if kind == "xray" else name
            expected = notice_sources.REVIEWED.get(module)
            if expected and notice_sources.digest(texts.get(ref[1], "")) != expected:
                problems.append(f"changed license bundle: {prefix}")
    runtime = [line for line in head if line.startswith("* Go (среда выполнения) ")]
    if len(runtime) != 1 or not re.fullmatch(r"\* Go \(среда выполнения\) go\S+ — BSD-3-Clause; текст \[[1-9][0-9]*\]", runtime[0]):
        problems.append("missing or malformed Go runtime notice")
    else:
        ref = REFERENCE.search(runtime[0])[1]
        used.add(ref)
        if not texts.get(ref, "").strip():
            problems.append("missing Go runtime license text")
    for ref in sorted(set(texts) - used):
        problems.append(f"unreferenced license text [{ref}]")
    for marker in extra_markers:
        if marker not in blocks[0]:
            problems.append(f"missing attribution or source reference: {marker}")
    return problems


def check_assets(apk):
    """Check notices for actual packaged optional assets, without extracting APK files."""
    problems = []
    names = apk.namelist()
    entries = set(names)
    if len(names) != len(entries):
        problems.append("duplicate APK entry")

    def require(path, markers=()):
        try:
            info = apk.getinfo(path)
            if not 0 < info.file_size <= MAX_NOTICE:
                raise ValueError("empty or oversized")
            text = apk.read(info).decode("utf-8")
            if not text.strip() or any(marker not in text for marker in markers):
                raise ValueError("empty or incomplete")
        except (KeyError, ValueError, UnicodeError, OSError):
            problems.append(f"missing or invalid notice: {path}")

    def present(directory, libraries=()):
        return any(name.startswith(f"assets/{directory}/") or
                   (name.startswith("lib/") and name.rsplit("/", 1)[-1] in libraries)
                   for name in entries)

    require("assets/geodata/NOTICE.txt", ("IP Geolocation by DB-IP", "CC BY 4.0"))
    if present("zapret2"):
        require("assets/zapret2/LICENSE.txt", ("bol-van", "Permission is hereby granted"))
    if present("byedpi", ("libciadpi.so",)):
        require("assets/byedpi/LICENSE.txt", ("hufrea", "Permission is hereby granted"))
        require("assets/byedpi/SOURCE.txt", ("https://github.com/hufrea/byedpi/tree/",))
    if present("localdpi"):
        require("assets/localdpi/LICENSE.txt", ("hufrea", "Permission is hereby granted"))
        require("assets/localdpi/SOURCE.txt", ("https://github.com/hufrea/byedpi/tree/",))
    if present("alpine", ("libproot.so", "libproot-loader.so")):
        require("assets/alpine/NOTICE.txt", ("PRoot", "GPL-2.0"))
        require("assets/alpine/GPL-2.0.txt", ("GNU GENERAL PUBLIC LICENSE",))
        require("assets/alpine/PACKAGES.txt", ("Alpine installed packages",))
    # The candidate verifier also compares every byte with the pinned inventory.
    if present("v2fly", ("libdppassv2fly.so",)):
        require("assets/v2fly/NOTICES.txt", ("github.com/v2fly/v2ray-core/v5", "V2Fly Community", "Go runtime", "not-approved"))
    return problems


def alpine_packages(archive):
    """Read the pinned rootfs package database without filesystem extraction."""
    database = None
    with tarfile.open(archive, "r|gz") as tar:
        for member in tar:
            if member.name not in ("lib/apk/db/installed", "./lib/apk/db/installed"):
                continue
            if database is not None or not member.isfile() or not 0 < member.size <= MAX_DATABASE:
                raise ValueError("invalid or duplicate Alpine package database")
            database = tar.extractfile(member).read(MAX_DATABASE + 1).decode("utf-8")
    if database is None or len(database.encode("utf-8")) > MAX_DATABASE:
        raise ValueError("missing or oversized Alpine package database")
    packages = {}
    for record in database.strip().split("\n\n"):
        fields = {}
        for line in record.splitlines():
            if line[:2] in ("P:", "V:", "L:"):
                key, value = line[:1], line[2:].strip()
                if key in fields or not value or any(ord(c) < 32 or ord(c) == 127 for c in value):
                    raise ValueError("invalid Alpine package field")
                fields[key] = value
        if set(fields) != {"P", "V", "L"} or fields["P"] in packages:
            raise ValueError("incomplete or duplicate Alpine package record")
        packages[fields["P"]] = (fields["V"], fields["L"])
    return "\n".join([
        "Alpine installed packages — declared package licenses (not a completed legal review)",
        "Source: lib/apk/db/installed in the bundled rootfs", "",
        *(f"{name} {version} — {license_}" for name, (version, license_) in sorted(packages.items())),
        "",
    ])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("rootfs", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.write_text(alpine_packages(args.rootfs), encoding="utf-8")


if __name__ == "__main__":
    main()

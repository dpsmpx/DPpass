#!/usr/bin/env python3
"""Check the compiled manifest's explicit ROOT acceptance role (aapt xmltree)."""
import argparse
import re
from pathlib import Path

KEY = "com.dpsmpx.dppass.ROOT_ACCEPTANCE_CANDIDATE"
MAX_DUMP = 1024 * 1024


def verify(text, candidate):
    # aapt emits a hierarchy with indented E: nodes and their A: attributes.
    # Require exactly one matching metadata element, directly under application.
    stack = []
    matches = []
    current = None
    for line in text.splitlines():
        match = re.fullmatch(r"( *)E: ([^ ]+)(?: .*)?", line)
        if match:
            indent, name = len(match[1]), match[2]
            while stack and stack[-1][0] >= indent:
                stack.pop()
            current = {"path": tuple(x[1] for x in stack) + (name,), "attrs": []}
            stack.append((indent, name, current))
            if name == "meta-data":
                matches.append(current)
        elif current is not None and re.match(r" *A: ", line):
            current["attrs"].append(line.strip())
    found = []
    name_pattern = re.compile(r'A: android:name(?:\(0x[0-9a-fA-F]+\))?="' + re.escape(KEY) + r'"(?: \(Raw: ".*"\))?')
    value_pattern = re.compile(r"A: android:value(?:\(0x[0-9a-fA-F]+\))?=\(type 0x12\)0x([0-9a-fA-F]+)")
    for node in matches:
        if not any(name_pattern.fullmatch(row) for row in node["attrs"]):
            continue
        if node["path"] != ("manifest", "application", "meta-data"):
            raise ValueError("ROOT role metadata outside application")
        names = [row for row in node["attrs"] if row.startswith("A: android:name")]
        values = [row for row in node["attrs"] if row.startswith("A: android:value")]
        if len(names) != 1 or len(values) != 1:
            raise ValueError("ambiguous ROOT role attributes")
        value = value_pattern.fullmatch(values[0])
        if not value or int(value[1], 16) not in (0, 0xffffffff):
            raise ValueError("ROOT role must be a compiled boolean")
        found.append(int(value[1], 16) != 0)
    if found != [candidate]:
        raise ValueError("missing, duplicated or unexpected ROOT acceptance role")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dump", type=Path)
    parser.add_argument("role", choices=("candidate", "ordinary"))
    args = parser.parse_args()
    try:
        with args.dump.open("rb") as stream:
            raw = stream.read(MAX_DUMP + 1)
        if len(raw) > MAX_DUMP:
            raise ValueError("manifest dump too large")
        verify(raw.decode("utf-8"), args.role == "candidate")
    except (OSError, ValueError) as exc:
        parser.exit(1, f"ROOT manifest check failed: {exc}\n")
    print("Verified compiled ROOT acceptance role: " + args.role)


if __name__ == "__main__":
    main()

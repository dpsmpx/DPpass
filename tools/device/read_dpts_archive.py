#!/usr/bin/env python3
"""Read a DPpass DPTS archive export without loading it as live evidence."""
import argparse
from dataclasses import dataclass
import io
from pathlib import Path
import re
import sys

from device_artifact_digest import read_bounded_file

MAX_RECORDS = 20
MAX_FIELD_BYTES = 128 * 1024
MAX_ARCHIVE_BYTES = MAX_RECORDS * (2 * MAX_FIELD_BYTES + 512) + 1024
IDENTITY = rb"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
HEADER = b"DPpass DPTS archive export v1\n"
NOTICE = b"Archived snapshots only; not a diagnostic result or training input.\n"


@dataclass(frozen=True)
class Record:
    id: str
    time: int
    report: bytes
    csv: bytes


@dataclass(frozen=True)
class Archive:
    records: tuple
    damaged: int
    blocked: int


def line(stream):
    result = stream.readline(513)
    if not result.endswith(b"\n") or len(result) > 512:
        raise ValueError("invalid archive header or delimiter")
    return result


def exact(stream, expected):
    if stream.read(len(expected)) != expected:
        raise ValueError("invalid archive framing")


def length(stream, key, required):
    match = re.fullmatch(key + rb"=(0|[1-9][0-9]{0,5})\n", line(stream))
    if not match:
        raise ValueError("invalid field length")
    size = int(match[1])
    if not int(required) <= size <= MAX_FIELD_BYTES:
        raise ValueError("field length outside limit")
    return size


def field(stream, key, required):
    size = length(stream, key, required)
    value = stream.read(size)
    if len(value) != size:
        raise ValueError("truncated archive field")
    decoded = value.decode("utf-8", errors="strict")
    if required and not decoded.strip():
        raise ValueError("blank report")
    return value


def parse(raw):
    if len(raw) > MAX_ARCHIVE_BYTES:
        raise ValueError("archive exceeds byte limit")
    stream = io.BytesIO(raw)
    exact(stream, HEADER)
    match = re.fullmatch(rb"records=(0|[1-9][0-9]?) damaged=(0|[1-9][0-9]?) blocked=(0|[1-9][0-9]?)\n",
                         line(stream))
    if not match:
        raise ValueError("invalid inventory counts")
    count, damaged, blocked = map(int, match.groups())
    if not 1 <= count <= MAX_RECORDS or count + damaged + blocked > MAX_RECORDS:
        raise ValueError("inventory outside limit")
    exact(stream, NOTICE)
    records = []
    ids = set()
    for _ in range(count):
        exact(stream, b"\n")
        match = re.fullmatch(rb"=== RECORD (" + IDENTITY + rb") saved_epoch_ms=([1-9][0-9]{0,18}) ===\n",
                             line(stream))
        if not match:
            raise ValueError("invalid record identity")
        ident, timestamp = match[1].decode("ascii"), int(match[2])
        if ident in ids or timestamp > 9223372036854775807:
            raise ValueError("duplicate identity or invalid timestamp")
        ids.add(ident)
        report = field(stream, b"report_utf8_bytes", True)
        exact(stream, b"\n")
        matrix = field(stream, b"csv_utf8_bytes", False)
        exact(stream, b"\n=== END RECORD ===\n")
        records.append(Record(ident, timestamp, report, matrix))
    if stream.read(1):
        raise ValueError("unexpected trailing data")
    return Archive(tuple(records), damaged, blocked)


def load(path):
    return parse(read_bounded_file(path, MAX_ARCHIVE_BYTES))


def describe(archive):
    lines = ["DPpass DPTS archived snapshots (not live evidence)",
             f"records={len(archive.records)} damaged={archive.damaged} blocked={archive.blocked}",
             "id\tsaved_epoch_ms\treport_utf8_bytes\tcsv_utf8_bytes\tcsv_schema"]
    for record in archive.records:
        # A schema label is only a hint, not validation of report contents.
        schema = "none"
        if record.csv:
            schema = "unknown"
            head = record.csv.partition(b"\n")[0]
            if head.startswith(b"format,run_state,interruption,network,host,"):
                schema = "dpts1"
            elif head.startswith(b"format,suite,run_state,interruption,budget_ms,"):
                schema = "dpts_local1"
        lines.append(f"{record.id}\t{record.time}\t{len(record.report)}\t{len(record.csv)}\t{schema}")
    return "\n".join(lines)


def extract(archive, ident, kind):
    record = next((r for r in archive.records if r.id == ident), None)
    if record is None:
        raise ValueError("record not found")
    if kind == "report":
        return record.report
    if kind == "csv" and record.csv:
        return record.csv
    raise ValueError("requested field unavailable")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--record", help="exact record UUID from the inventory")
    parser.add_argument("--field", choices=("report", "csv"))
    args = parser.parse_args(argv)
    if bool(args.record) != bool(args.field):
        parser.error("--record and --field must be provided together")
    try:
        archive = load(args.archive)
        if args.record:
            payload = extract(archive, args.record, args.field)
            # Byte-exact output including CRLF; do not normalize on Windows.
            sys.stdout.buffer.write(payload)
        else:
            print(describe(archive))
    except (OSError, UnicodeError, ValueError):
        print("Invalid archive or unavailable record/field.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

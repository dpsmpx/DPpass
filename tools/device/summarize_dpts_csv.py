#!/usr/bin/env python3
"""Read-only comparison of exported DPTS/1 network matrices; no network or training."""
import argparse
import csv
from collections import Counter, defaultdict
from dataclasses import dataclass
import io
from pathlib import Path
import re
import sys

from read_dpts_archive import load as load_archive, extract as extract_record

HEADER = ("format,run_state,interruption,network,host,dns_fingerprint,dns_answers,"
          "step,phase,protocol,method,ip_index,attempt,timeout_ms,binding,outcome,"
          "tls_stage,alpn,http_status,body_bytes_bounded,elapsed_ms,applied_delta,"
          "skipped_delta,handshake_verified,transport_verified,bounded_http_success,"
          "content_verified").split(",")
PLAN = ("phase", "protocol", "method", "ip_index", "attempt", "timeout_ms")
CONTEXT = ("network", "host", "dns_fingerprint", "dns_answers")
META = ("run_state", "interruption") + CONTEXT
FLAGS = ("handshake_verified", "transport_verified", "bounded_http_success", "content_verified")
NUMBERS = ("http_status", "body_bytes_bounded", "elapsed_ms", "applied_delta", "skipped_delta")
PHASES = {"https": {"h1", "h2"}, "quic": {"quic"}, "tls": {"tls12", "tls13"},
          "sni_api": {"h1"}, "sni_google": {"h1"}, "tls_google": {"tls12", "tls13"}}
REASONS = {"user_stop", "session_changed", "budget_expired", "execution_error", "dns_preparation_failed"}
TLS_STAGES = {"none", "tcp_connected", "clienthello_sent", "server_reply_seen", "serverhello_seen",
              "tls_verified", "udp_connected", "quic_initial_sent", "quic_tls_verified",
              "quic_peer_short_header", "quic_peer_vn_header", "quic_peer_retry_header",
              "quic_peer_initial_header", "quic_peer_handshake_header", "quic_peer_long_other",
              "quic_peer_unrecognized"}
MAX_BYTES = 128 * 1024
MAX_RUNS = 8
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,127}\Z")
HOST = re.compile(r"[a-z0-9][a-z0-9.-]{0,127}\Z")


def number(value, lower, upper):
    if not re.fullmatch(r"0|[1-9][0-9]{0,18}", value):
        raise ValueError("invalid numeric field")
    result = int(value)
    if not lower <= result <= upper:
        raise ValueError("numeric field outside bounds")
    return result


@dataclass
class Run:
    meta: dict
    rows: list

    def context(self):
        return tuple(self.meta[k] for k in CONTEXT)

    def plan(self):
        return tuple(tuple(r[k] for k in PLAN) for r in self.rows)


def parse(text):
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise ValueError("CSV exceeds byte limit")
    reader = csv.reader(io.StringIO(text, newline=""), strict=True)
    if next(reader, None) != HEADER:
        raise ValueError("expected exact dpts1 network CSV header")
    rows = []
    meta = None
    identities = set()
    budget = 0
    for values in reader:
        if len(rows) >= 64 or len(values) != len(HEADER):
            raise ValueError("invalid matrix dimensions")
        row = dict(zip(HEADER, values))
        if row["format"] != "dpts1" or number(row["step"], 0, 63) != len(rows):
            raise ValueError("invalid format or step order")
        current = {k: row[k] for k in META}
        if meta is None:
            meta = current
            if row["run_state"] not in {"complete", "incomplete", "interrupted"}:
                raise ValueError("invalid run state")
            if row["run_state"] == "interrupted":
                if row["interruption"] not in REASONS:
                    raise ValueError("invalid interruption")
            elif row["interruption"]:
                raise ValueError("unexpected interruption")
            if row["network"] and not TOKEN.fullmatch(row["network"]):
                raise ValueError("invalid network")
            if row["host"] and not HOST.fullmatch(row["host"]):
                raise ValueError("invalid host")
            if row["dns_fingerprint"] or row["dns_answers"]:
                if not re.fullmatch(r"[0-9a-f]{8}", row["dns_fingerprint"]):
                    raise ValueError("invalid DNS fingerprint")
                number(row["dns_answers"], 1, 8)
        elif meta != current:
            raise ValueError("mixed run metadata")
        if row["protocol"] not in PHASES.get(row["phase"], ()) or not TOKEN.fullmatch(row["method"]):
            raise ValueError("invalid probe dimensions")
        ip = number(row["ip_index"], 0, 7)
        number(row["attempt"], 1, 3)
        budget += number(row["timeout_ms"], 1000, 12000)
        if budget > 240000 or (row["dns_answers"] and ip >= int(row["dns_answers"])):
            raise ValueError("invalid budget or DNS binding")
        identity = tuple(row[k] for k in PLAN[:-1])
        if identity in identities:
            raise ValueError("duplicate probe identity")
        identities.add(identity)
        binding = row["binding"]
        if binding not in {"matched", "missing", "unbound"}:
            raise ValueError("invalid binding")
        if binding == "matched":
            if not row["dns_answers"]:
                raise ValueError("matched row without DNS identity")
            for key in ("outcome", "tls_stage", "alpn"):
                if row[key] and not TOKEN.fullmatch(row[key]):
                    raise ValueError("invalid observation token")
            for key in NUMBERS:
                number(row[key], 0, 9223372036854775807)
            if any(row[key] not in {"true", "false"} for key in FLAGS):
                raise ValueError("invalid evidence flags")
            flags = [row[key] == "true" for key in FLAGS]
            if any(right and not left for left, right in zip(flags, flags[1:])):
                raise ValueError("inconsistent evidence flags")
            if flags[2] and (row["phase"] != "https" or row["host"] == "youtubei.googleapis.com"):
                raise ValueError("invalid bounded HTTPS evidence")
            if flags[3] and row["host"] not in {"www.youtube.com", "i.ytimg.com"}:
                raise ValueError("invalid content evidence")
        elif any(row[key] for key in ("outcome", "tls_stage", "alpn") + NUMBERS + FLAGS):
            raise ValueError("measurement on unmatched row")
        rows.append(row)
    if not rows:
        raise ValueError("empty matrix")
    if meta["run_state"] == "complete" and any(r["binding"] != "matched" for r in rows):
        raise ValueError("complete run has unmatched rows")
    return Run(meta, rows)


def counts(rows):
    observed = [r for r in rows if r["binding"] == "matched"]
    return (len(rows), len(observed), *(sum(r[k] == "true" for r in observed) for k in FLAGS))


def groups(run):
    result = defaultdict(list)
    for row in run.rows:
        result[tuple(row[k] for k in PLAN[:3])].append(row)
    return result


def compare(base, other):
    if not all(base.context()) or base.context() != other.context():
        return None, "network/DNS context differs or is unknown"
    if base.plan() != other.plan():
        return None, "ordered plans differ"
    if base.meta["run_state"] != "complete" or other.meta["run_state"] != "complete":
        return None, "at least one run is not complete"
    result = []
    for key, rows in groups(base).items():
        a = counts(rows)
        b = counts(groups(other)[key])
        result.append((key, a[0], tuple(y-x for x, y in zip(a[2:], b[2:]))))
    return result, None


def observation_counts(rows):
    stages, statuses = Counter(), Counter()
    for row in rows:
        if row["binding"] != "matched":
            continue
        stage = row["tls_stage"] or "none"
        stages[stage if stage in TLS_STAGES else "other"] += 1
        status = int(row["http_status"])
        if 100 <= status <= 599:
            statuses[f"{status // 100}xx"] += 1
        else:
            statuses["other" if status else "none"] += 1
    return stages, statuses


def render(runs):
    lines = ["# DPpass — DPTS/1 matrix comparison", "",
             "All counts use the planned denominator; missing/unbound rows are not failures.", ""]
    for i, run in enumerate(runs, 1):
        m = run.meta
        # The hostname/fingerprint and file path are not echoed in this summary.
        lines += [f"## Run {i}: {m['run_state']}", "",
                  f"Network: {m['network'] or 'unknown'}; DNS answers: {m['dns_answers'] or 'unknown'}.",
                  f"Interruption: {m['interruption'] or 'none'}.", ""]
        stages, statuses = observation_counts(run.rows)
        if stages:
            for label, totals in (("TLS/QUIC stages", stages), ("HTTP status classes", statuses)):
                categories = ", ".join(f"{kind}={count}" for kind, count in sorted(totals.items()))
                lines.append(f"- {label} among matched rows: {categories}.")
            lines.append("")
        lines += ["| Phase | Protocol | Method | Matched/planned | Handshake | Transport | Bounded HTTPS | Content |",
                  "|---|---|---|---:|---:|---:|---:|---:|"]
        for key, rows in groups(run).items():
            planned, matched, *verified = counts(rows)
            values = " | ".join(f"{n}/{planned}" if matched else "—" for n in verified)
            lines.append("| " + " | ".join(key) + f" | {matched}/{planned} | {values} |")
        lines.append("")
    for i, run in enumerate(runs[1:], 2):
        result, reason = compare(runs[0], run)
        lines += [f"## Run {i} versus run 1", ""]
        if reason:
            lines += [f"Not comparable: {reason}.", ""]
            continue
        lines += ["Changes in verified counts (not causal effects).",
                  "| Phase | Protocol | Method | Planned | Δ handshake | Δ transport | Δ bounded HTTPS | Δ content |",
                  "|---|---|---|---:|---:|---:|---:|---:|"]
        for key, planned, delta in result:
            lines.append("| " + " | ".join(key) + f" | {planned} | " +
                         " | ".join(f"{n:+d}" for n in delta) + " |")
        lines.append("")
    lines += ["The CSV has no authenticated build or session identity. Equal labels and short DNS fingerprints "
              "do not establish identical conditions. These are exported evidence flags, not independent "
              "verification of data, playback, training eligibility, or physical acceptance."]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path, nargs="*")
    parser.add_argument("--archive", action="append", nargs=2, metavar=("PATH", "UUID"), default=[],
                        help="select a saved network matrix by its exact record UUID; repeat in comparison order")
    args = parser.parse_args(argv)
    if args.csv and args.archive:
        parser.error("provide CSV files or --archive selections separately")
    sources = ([(path, None) for path in args.csv] if args.csv else
               [(Path(path), ident) for path, ident in args.archive])
    if not 1 <= len(sources) <= MAX_RUNS:
        parser.error("provide 1–8 matrix exports")
    runs = []
    archives = {}
    for i, (path, ident) in enumerate(sources, 1):
        try:
            if ident is None:
                with path.open("rb") as stream:
                    raw = stream.read(MAX_BYTES + 1)
            else:
                if path not in archives:
                    archives[path] = load_archive(path)
                raw = extract_record(archives[path], ident, "csv")
            if len(raw) > MAX_BYTES:
                raise ValueError("CSV exceeds byte limit")
            runs.append(parse(raw.decode("utf-8-sig")))
        except (OSError, UnicodeError, csv.Error, ValueError):
            print(f"Invalid or unreadable DPTS/1 matrix: run {i}.", file=sys.stderr)
            return 2
    print(render(runs))
    return 0


if __name__ == "__main__":
    sys.exit(main())

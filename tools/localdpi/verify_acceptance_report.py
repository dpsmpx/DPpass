#!/usr/bin/env python3
"""Compare a combined DPTS local report with a trusted CI manifest offline."""
import argparse
import csv
import io
import re
import sys
from pathlib import Path

MAX_INPUT = 64 * 1024
SHA256 = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}")
CASES = [
    ("HTTP / plain", 0),
    ("HTTP / http-hostcase", 1),
    ("HTTP / http-hostows", 1),
    ("HTTP / http-host-combined", 1),
    *[(f"TLS {version} / {method}", int(method != "plain"))
      for version in ("1.2", "1.3")
      for method in ("plain", "multisplit", "tlsrec-split", "tlsrec-chain")],
]
MANIFEST_KEYS = {
    "commit", "native_localdpi", "applicationId", "apk_sha256",
    "jni_sha256", "go_build_tag", "physical_acceptance",
}
BUILD_KEYS = {
    "version", "split_count", "base_apk_sha256", "apk_arm64_jni_sha256",
    "single_apk_identity", "physical_network_acceptance",
}


def read_text(path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_INPUT + 1)
    if len(raw) > MAX_INPUT:
        raise ValueError("input exceeds 64 KiB")
    return raw.decode("utf-8-sig")


def fields(parts, expected):
    result = {}
    for part in parts:
        key, sep, value = part.strip().partition("=")
        if not sep or key not in expected or key in result or not value:
            raise ValueError("unexpected or duplicate field")
        result[key] = value
    if result.keys() != expected:
        raise ValueError("missing fields")
    return result


def one(lines, prefix):
    matches = [line for line in lines if line.startswith(prefix)]
    if len(matches) != 1:
        raise ValueError("missing or duplicate " + prefix.strip())
    return matches[0]


def manifest_fields(text):
    m = fields(text.splitlines(), MANIFEST_KEYS)
    if (not COMMIT.fullmatch(m["commit"]) or
            not SHA256.fullmatch(m["apk_sha256"]) or
            not SHA256.fullmatch(m["jni_sha256"])):
        raise ValueError("invalid candidate digest")
    if (m["native_localdpi"] != "enabled" or
            m["applicationId"] != "com.dpsmpx.dppass" or
            m["go_build_tag"] != "localdpi_native" or
            m["physical_acceptance"] != "pending"):
        raise ValueError("unexpected candidate manifest role")
    return m


def fits_budget(durations):
    # Local probes run serially. Only the last one may use the scheduling margin.
    budget = len(CASES) * 5000
    return sum(durations[:-1]) < budget and sum(durations) < budget + 5000


def verify(manifest, report, expected_version=None, *, timings=None):
    """Return (matched, reason); malformed or ambiguous input raises ValueError."""
    m = manifest_fields(manifest)
    lines = report.splitlines()
    if not lines or lines[0] != "=== DPpass local HTTP/TLS self-test ===":
        return False, "combined_acceptance_report_required"
    if any(line.startswith("===") for line in lines[1:]):
        raise ValueError("multiple report headers")
    build_line = one(lines, "BUILD: ")
    if build_line == "BUILD: identity_unavailable":
        return False, "build_identity_unavailable"
    b = fields(build_line[len("BUILD: "):].split(";"), BUILD_KEYS)
    if not re.fullmatch(r"[A-Za-z0-9._+\-]{1,80}", b["version"]):
        raise ValueError("invalid build version")
    if expected_version is not None and b["version"] != expected_version:
        return False, "candidate_version_mismatch"
    if (b["split_count"] != "0" or b["single_apk_identity"] != "true" or
            b["physical_network_acceptance"] != "not_measured"):
        return False, "single_apk_identity_required"
    if (b["base_apk_sha256"] != m["apk_sha256"] or
            b["apk_arm64_jni_sha256"] != m["jni_sha256"]):
        return False, "candidate_digest_mismatch"
    if one(lines, "RUN: ") != "RUN: completed; training_eligible=false":
        return False, "run_not_completed"
    if one(lines, "Executed: ") != "Executed: 12/12; missing=0; extra=0":
        return False, "incomplete_case_count"
    if one(lines, "budget_ms=") != "budget_ms=60000":
        return False, "unexpected_case_budget"
    # The report is a sequential finite fixture, not an unordered set.
    rows = [line for line in lines if re.match(r"^(HTTP|TLS [^:]+) / ", line)]
    if len(rows) != len(CASES):
        return False, "unexpected_case_rows"
    durations = []
    for row, (label, applied) in zip(rows, CASES):
        prefix = f"{label}: verified; applied={applied}; skipped=0; elapsed_ms="
        if not row.startswith(prefix) or not re.fullmatch(r"[0-9]{1,8}", row[len(prefix):]):
            return False, "case_not_verified"
        durations.append(int(row[len(prefix):]))
    for prefix, expected in (
        ("Verified: ", "Verified: 12/12"),
        ("HTTP: ", "HTTP: 4/4"),
        ("TLS 1.2: ", "TLS 1.2: 4/4"),
        ("TLS 1.3: ", "TLS 1.3: 4/4"),
        ("ACCEPTANCE: ", "ACCEPTANCE: PASS"),
    ):
        if one(lines, prefix) != expected:
            return False, "aggregate_not_verified"
    if not fits_budget(durations):
        return False, "case_budget_expired"
    if timings is not None:
        timings.extend(durations)
    return True, "reported_local_fixtures_match_candidate"


CSV_HEADER = ("format,suite,run_state,interruption,budget_ms,extra_rows,acceptance,"
              "training_eligible,physical_network_acceptance,version,split_count,base_apk_sha256,"
              "apk_arm64_jni_sha256,single_apk_identity,case_index,label,method,target,"
              "expected_outcome,observation,outcome,applied_delta,skipped_delta,elapsed_ms,verified").split(",")


def verify_csv(manifest, report, expected_version=None, *, timings=None):
    """Verify only the combined local fixture export, not live network evidence."""
    m = manifest_fields(manifest)
    if len(report.encode("utf-8")) > MAX_INPUT:
        raise ValueError("input exceeds 64 KiB")
    try:
        reader = csv.reader(io.StringIO(report, newline=""), strict=True)
        if next(reader, None) != CSV_HEADER:
            return False, "combined_local_csv_required"
        rows = []
        for values in reader:
            if len(rows) >= len(CASES) or len(values) != len(CSV_HEADER):
                return False, "unexpected_case_rows"
            rows.append(dict(zip(CSV_HEADER, values)))
    except csv.Error as exc:
        raise ValueError("invalid CSV syntax") from exc
    if len(rows) != len(CASES):
        return False, "unexpected_case_rows"
    first = rows[0]
    metadata = CSV_HEADER[:14]
    if any(any(row[key] != first[key] for key in metadata) for row in rows):
        return False, "mixed_csv_metadata"
    if first["format"] != "dpts_local1" or first["suite"] != "ACCEPTANCE":
        return False, "combined_local_csv_required"
    if not re.fullmatch(r"[A-Za-z0-9._+\-]{1,80}", first["version"]):
        return False, "build_identity_unavailable"
    if expected_version is not None and first["version"] != expected_version:
        return False, "candidate_version_mismatch"
    if (first["split_count"] != "0" or first["single_apk_identity"] != "true" or
            first["physical_network_acceptance"] != "not_measured"):
        return False, "single_apk_identity_required"
    if (first["base_apk_sha256"] != m["apk_sha256"] or
            first["apk_arm64_jni_sha256"] != m["jni_sha256"]):
        return False, "candidate_digest_mismatch"
    if (first["run_state"] != "completed" or first["interruption"] or
            first["training_eligible"] != "false"):
        return False, "run_not_completed"
    if first["budget_ms"] != "60000" or first["extra_rows"] != "0":
        return False, "unexpected_case_budget_or_count"
    if first["acceptance"] != "PASS":
        return False, "aggregate_not_verified"
    durations = []
    for index, (row, (label, applied)) in enumerate(zip(rows, CASES), 1):
        group, method = label.split(" / ")
        target = "local_http_hostcase" if group == "HTTP" else "local_tls" + group[-3:].replace(".", "")
        outcome = "local_http_verified" if group == "HTTP" else "local_tls_verified"
        expected = {
            "case_index": str(index), "label": label, "method": method,
            "target": target, "expected_outcome": outcome, "observation": "observed",
            "outcome": outcome, "applied_delta": str(applied), "skipped_delta": "0",
            "verified": "true",
        }
        if any(row[key] != value for key, value in expected.items()):
            return False, "case_not_verified"
        if not re.fullmatch(r"[0-9]{1,8}", row["elapsed_ms"]):
            return False, "case_not_verified"
        durations.append(int(row["elapsed_ms"]))
    if not fits_budget(durations):
        return False, "case_budget_expired"
    if timings is not None:
        timings.extend(durations)
    return True, "reported_local_fixtures_match_candidate"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("report", type=Path)
    parser.add_argument("--csv", action="store_true", help="read combined dpts_local1 CSV instead of text")
    args = parser.parse_args()
    try:
        check = verify_csv if args.csv else verify
        matched, reason = check(read_text(args.manifest), read_text(args.report))
    except (OSError, UnicodeError, ValueError):
        print("REPORT_INVALID: malformed, ambiguous or unreadable input")
        return 2
    print(("LOCAL_REPORT_MATCH" if matched else "LOCAL_REPORT_NOT_VERIFIED") + ": " + reason)
    print("physical_network_acceptance=not_measured; text_authenticity=not_verified")
    return 0 if matched else 1


if __name__ == "__main__":
    sys.exit(main())

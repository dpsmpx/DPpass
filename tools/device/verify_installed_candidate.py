#!/usr/bin/env python3
"""Read-only verification of an installed APK or extracted DPpass CI bundle."""
import argparse
import hashlib
import re
import subprocess
import sys
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path

from read_dpts_archive import load as load_archive, extract as extract_record

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "localdpi"))
from verify_acceptance_report import manifest_fields, read_text, verify as verify_report, verify_csv

PACKAGE = "com.dpsmpx.dppass"
PIN = "c18792812566ca4a18b518d51313515ff2d62bf8299446e99943eeb5d0630d11"
JNI = "lib/arm64-v8a/libdppassxray.so"
MAX_APK = 512 * 1024 * 1024
MAX_JNI = 128 * 1024 * 1024
BASE = re.compile(r"/data/app/[A-Za-z0-9_+=~./-]+/base\.apk")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-(?:rc|alpha)\.[0-9]+)?")


class Mismatch(Exception):
    """The evidence disagrees with the expected candidate."""


@dataclass(frozen=True)
class VerifiedBundle:
    apk: Path
    code: int
    name: str
    digest: str


def require(condition, reason):
    if not condition:
        raise Mismatch(reason)


def parse_version(text):
    rows = text.splitlines()
    if (len(rows) != 2 or not re.fullmatch(r"[1-9][0-9]{0,9}", rows[0])
            or int(rows[0]) > 2147483647 or not VERSION.fullmatch(rows[1])):
        raise ValueError("invalid update version file")
    return int(rows[0]), rows[1]


def run(args, timeout=30):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True, timeout=timeout).stdout


def base_path(output):
    lines = output.splitlines()
    require(len(lines) == 1 and lines[0].startswith("package:"), "single_base_apk_required")
    path = lines[0][len("package:"):]
    require(BASE.fullmatch(path) is not None and all(part not in (".", "..", "") for part in path[1:].split("/")),
            "unexpected_base_apk_path")
    return path


def apk_size(output):
    value = output.strip()
    if not re.fullmatch(r"[1-9][0-9]{0,9}", value):
        raise ValueError("invalid size from adb")
    size = int(value)
    require(size <= MAX_APK, "apk_size_limit")
    return size


def hash_stream(stream, limit):
    digest = hashlib.sha256()
    total = 0
    while True:
        chunk = stream.read(1024 * 1024)
        if not chunk:
            return digest.hexdigest(), total
        total += len(chunk)
        require(total <= limit, "file_size_limit")
        digest.update(chunk)


def check_signer(output):
    # Build Tools 36 and 37 label the same certificate differently.
    # Require exactly one signer and one digest, even for mixed formats.
    lines = output.splitlines()
    counts = [line for line in lines if line.startswith("Number of signers:")]
    rows = [line for line in lines if "certificate SHA-256 digest:" in line]
    require(counts == ["Number of signers: 1"] and len(rows) == 1 and rows[0] in (
        "Signer #1 certificate SHA-256 digest: " + PIN,
        "V3.0 Signer: certificate SHA-256 digest: " + PIN,
    ), "signer_mismatch")


def check_badging(output, code, name):
    rows = [line for line in output.splitlines() if line.startswith("package: ")]
    require(len(rows) == 1, "package_metadata_missing")
    match = re.match(r"package: name='([^']+)' versionCode='([0-9]+)' versionName='([^']+)'(?: |$)", rows[0])
    require(match is not None and match.groups() == (PACKAGE, str(code), name), "package_or_version_mismatch")


def check_commit(manifest, expected_commit):
    if expected_commit is not None:
        if not re.fullmatch(r"[0-9a-f]{40}", expected_commit):
            raise ValueError("expected full commit SHA")
        require(manifest["commit"] == expected_commit, "candidate_commit_mismatch")


def verify_apk(apk, m, code, name, apksigner, aapt, command=run):
    require(not apk.is_symlink() and apk.is_file(), "regular_apk_required")
    size = apk.stat().st_size
    require(0 < size <= MAX_APK, "apk_size_limit")
    with apk.open("rb") as stream:
        digest, total = hash_stream(stream, MAX_APK)
    require(total == size and digest == m["apk_sha256"], "apk_digest_mismatch")
    with zipfile.ZipFile(apk) as archive:
        matches = [entry for entry in archive.infolist() if entry.filename == JNI]
        require(len(matches) == 1 and not matches[0].is_dir()
                and 0 < matches[0].file_size <= MAX_JNI, "arm64_jni_missing_or_ambiguous")
        with archive.open(matches[0]) as stream:
            digest, total = hash_stream(stream, MAX_JNI)
        require(total == matches[0].file_size and digest == m["jni_sha256"], "jni_digest_mismatch")
    check_signer(command([apksigner, "verify", "--verbose", "--print-certs", str(apk)]))
    check_badging(command([aapt, "dump", "badging", str(apk)]), code, name)

    require(not apk.is_symlink() and apk.is_file(), "regular_apk_required")
    require(apk.stat().st_size == size, "apk_size_changed")
    with apk.open("rb") as stream:
        final_digest, final_size = hash_stream(stream, MAX_APK)
    require(final_size == size and final_digest == m["apk_sha256"], "apk_changed_during_verification")


def archive_evidence(path, record):
    """Read both fields of one exact archived record without writing files."""
    archive = load_archive(path)
    return dict(report=extract_record(archive, record, "report").decode("utf-8"),
                local_csv=extract_record(archive, record, "csv").decode("utf-8"))


def check_reports(manifest, name, report=None, local_csv=None):
    text_times, csv_times = [], []
    if report is not None:
        matched, reason = verify_report(manifest, report, expected_version=name, timings=text_times)
        require(matched, reason)
    if local_csv is not None:
        matched, reason = verify_csv(manifest, local_csv, expected_version=name, timings=csv_times)
        require(matched, reason)
    if report is not None and local_csv is not None:
        require(text_times == csv_times, "case_timings_mismatch")


def verified_bundle(directory, expected_commit, apksigner="apksigner", aapt="aapt",
                    command=run, report=None, local_csv=None):
    """Check an extracted CI updater artifact before installing anything."""
    if not re.fullmatch(r"[0-9a-f]{40}", expected_commit):
        raise ValueError("expected full commit SHA")
    require(directory.is_dir() and not directory.is_symlink(), "regular_bundle_required")
    entries = {p.name: p for p in directory.iterdir()}
    metadata = {"NATIVE_CANDIDATE.txt", "UPDATE_VERSION.txt", "SHA256SUMS.txt",
                "BUILD_SOURCE.txt", "CERTIFICATE.txt"}
    require(metadata <= entries.keys(), "bundle_metadata_missing")
    require(all(p.is_file() and not p.is_symlink() for p in entries.values()),
            "regular_bundle_files_required")
    manifest = read_text(entries["NATIVE_CANDIDATE.txt"])
    m = manifest_fields(manifest)
    check_commit(m, expected_commit)
    code, name = parse_version(read_text(entries["UPDATE_VERSION.txt"]))
    filename = f'DPpass-update-{code}-{m["apk_sha256"]}-arm64-v8a.apk'
    require(entries.keys() == metadata | {filename}, "bundle_members_mismatch")
    require(read_text(entries["SHA256SUMS.txt"]).splitlines() ==
            [f'{m["apk_sha256"]}  {filename}'], "bundle_checksum_mismatch")
    source = read_text(entries["BUILD_SOURCE.txt"]).splitlines()
    require(len(source) == 2 and source[0] == "Commit: " + expected_commit and
            re.fullmatch(r"Actions run: https://github\.com/dpsmpx/DPpass/actions/runs/[1-9][0-9]*", source[1]),
            "bundle_source_mismatch")
    cert = [line for line in read_text(entries["CERTIFICATE.txt"]).splitlines()
            if not line.startswith("#")]
    require(len(cert) == 4 and cert[0].startswith("alias: ") and
            cert[1:] == ["certificate-sha256: " + PIN, "package: " + PACKAGE, "label: DPpass"],
            "bundle_certificate_mismatch")
    check_reports(manifest, name, report, local_csv)
    apk = entries[filename]
    verify_apk(apk, m, code, name, apksigner, aapt, command)
    return VerifiedBundle(apk, code, name, m["apk_sha256"])


def verify_bundle(directory, expected_commit, apksigner="apksigner", aapt="aapt",
                  command=run, report=None, local_csv=None):
    bundle = verified_bundle(directory, expected_commit, apksigner, aapt, command, report, local_csv)
    return bundle.code, bundle.name


def adb_device(adb, serial, command):
    # Resolve once: never let later adb calls silently select another device.
    if serial is None:
        serial = command([adb, "get-serialno"]).strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:\[\]%-]{0,255}", serial) or serial == "unknown":
        raise ValueError("invalid adb device selection")
    prefix = [adb, "-s", serial]
    if command(prefix + ["get-state"]).strip() != "device":
        raise ValueError("adb device unavailable")
    return prefix


def installed_path(device, command, user=None):
    scope = [] if user is None else ["--user", str(user)]
    return base_path(command(device + ["shell", "pm", "path", *scope, PACKAGE]))


def installed_digest(device, path, command):
    output = command(device + ["shell", "sha256sum", path], timeout=180)
    # Toybox/GNU sha256sum: exactly one digest and the requested path.
    rows = output.splitlines()
    require(len(rows) == 1, "installed_apk_digest_unavailable")
    match = re.fullmatch(r"([0-9a-f]{64}) [ *](.+)", rows[0])
    require(match is not None and match.group(2) == path, "installed_apk_digest_unavailable")
    return match.group(1)


def verify(manifest, version, adb="adb", apksigner="apksigner", aapt="aapt", serial=None, command=run,
           report=None, local_csv=None, expected_commit=None):
    m = manifest_fields(manifest)
    check_commit(m, expected_commit)
    code, name = parse_version(version)
    check_reports(manifest, name, report, local_csv)
    prefix = adb_device(adb, serial, command)
    path = installed_path(prefix, command)
    size = apk_size(command(prefix + ["shell", "stat", "-c", "%s", path]))
    require(installed_digest(prefix, path, command) == m["apk_sha256"], "installed_apk_digest_mismatch")
    with tempfile.TemporaryDirectory(prefix="dppass-candidate-") as directory:
        apk = Path(directory) / "candidate.apk"
        command(prefix + ["pull", path, str(apk)], timeout=180)
        require(apk.is_file() and apk.stat().st_size == size, "installed_apk_size_changed")
        require(installed_path(prefix, command) == path, "installed_package_changed")
        verify_apk(apk, m, code, name, apksigner, aapt, command)
        require(installed_path(prefix, command) == path, "installed_package_changed")
        require(apk_size(command(prefix + ["shell", "stat", "-c", "%s", path])) == size,
                "installed_apk_size_changed")
        require(installed_digest(prefix, path, command) == m["apk_sha256"], "installed_apk_changed_during_verification")
        require(installed_path(prefix, command) == path, "installed_package_changed")
    return code, name


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path, nargs="?")
    parser.add_argument("version", type=Path, nargs="?")
    parser.add_argument("--bundle", type=Path, help="verify extracted updater artifact without adb")
    parser.add_argument("--expected-commit", help="trusted full CI commit SHA (required for --bundle, optional for installed mode)")
    parser.add_argument("--report", type=Path, help="also verify the combined local DPTS report")
    parser.add_argument("--local-csv", type=Path, help="also verify the combined local DPTS CSV")
    parser.add_argument("--archive", type=Path, help="verify both fields from a saved DPTS archive record")
    parser.add_argument("--record", help="exact UUID of the archived local acceptance record")
    parser.add_argument("--serial")
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--apksigner", default="apksigner")
    parser.add_argument("--aapt", default="aapt")
    args = parser.parse_args()
    if (args.archive is None) != (args.record is None):
        parser.error("--archive and --record must be provided together")
    if args.archive is not None and (args.report is not None or args.local_csv is not None):
        parser.error("archive evidence cannot be combined with standalone report or CSV")
    if args.bundle is not None:
        if args.manifest or args.version or not args.expected_commit or args.serial:
            parser.error("--bundle requires --expected-commit and no installed-device arguments")
    elif not args.manifest or not args.version:
        parser.error("provide manifest and version, or --bundle with --expected-commit")
    prefix = "BUNDLE_CANDIDATE" if args.bundle else "INSTALLED_CANDIDATE"
    try:
        evidence = (archive_evidence(args.archive, args.record) if args.archive is not None else
                    dict(report=read_text(args.report) if args.report else None,
                         local_csv=read_text(args.local_csv) if args.local_csv else None))
        if args.bundle:
            code, name = verify_bundle(args.bundle, args.expected_commit, args.apksigner, args.aapt,
                                       **evidence)
        else:
            code, name = verify(read_text(args.manifest), read_text(args.version),
                            args.adb, args.apksigner, args.aapt, args.serial,
                            expected_commit=args.expected_commit, **evidence)
    except Mismatch as exc:
        print(prefix + "_MISMATCH: " + str(exc))
        return 1
    except (OSError, ValueError, subprocess.SubprocessError, zipfile.BadZipFile):
        print(prefix + "_ERROR: invalid input, unavailable device or tool failure")
        return 2
    print(f"{prefix}_MATCH: version={name}; versionCode={code}")
    if evidence["report"] is not None:
        print("LOCAL_REPORT_MATCH: reported_local_fixtures_match_candidate; text_authenticity=not_verified")
    if evidence["local_csv"] is not None:
        print("LOCAL_CSV_MATCH: reported_local_fixtures_match_candidate; text_authenticity=not_verified")
    if args.archive is not None:
        print("ARCHIVE_RECORD_MATCH: report_and_csv_checked; archive_authenticity=not_verified")
    print("physical_network_acceptance=not_measured; updater_origin=not_verified; subscription_preservation=not_verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())

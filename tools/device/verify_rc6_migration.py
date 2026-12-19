#!/usr/bin/env python3
"""Verify a signed RC6 upgrade pair and, optionally, observe an in-place update."""

import argparse
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import zipfile

from verify_installed_candidate import (
    MAX_APK, MAX_JNI, PACKAGE, Mismatch, adb_device, check_badging, check_signer,
    hash_stream, installed_digest, installed_path, require, run, verified_bundle,
)

RC6_CODE = 162
RC6_NAME = "0.8.3-rc.6"
# Immutable control APK from the v0.8.3-rc.6 release (cd08ad620a3e).
RC6_SHA256 = "509d609e62da54a0ae350eedf819485dbfe84ebac3913bdcc41b15257bc333a2"
LEGACY_BINARIES = {"libciadpi.so", "libproot.so", "libproot-loader.so", "ciadpi", "zapret2-runtime.bin"}
REQUIRED_ASSETS = {"assets/localdpi/LICENSE.txt", "assets/localdpi/SOURCE.txt"}


@dataclass(frozen=True)
class Installation:
    app_id: int
    version_code: int
    first_install: datetime
    last_update: datetime
    data_inode: int


def apk_hash(apk):
    require(apk.is_file() and not apk.is_symlink(), "regular_apk_required")
    with apk.open("rb") as stream:
        return hash_stream(stream, MAX_APK)[0]


def check_rc6(apk, apksigner, aapt, command):
    require(apk_hash(apk) == RC6_SHA256, "rc6_digest_mismatch")
    check_signer(command([apksigner, "verify", "--verbose", "--print-certs", str(apk)]))
    check_badging(command([aapt, "dump", "badging", str(apk)]), RC6_CODE, RC6_NAME)
    require(apk_hash(apk) == RC6_SHA256, "rc6_changed_during_verification")


def candidate_inventory(apk, expected_digest):
    require(apk.is_file() and not apk.is_symlink(), "regular_apk_required")
    with zipfile.ZipFile(apk) as archive:
        files = [entry for entry in archive.infolist() if not entry.is_dir()]
        entries = {entry.filename: entry for entry in files}
        require(len(entries) == len(files), "candidate_has_duplicate_entries")
        for name in entries:
            require(name.isprintable() and "\\" not in name and
                    all(part not in ("", ".", "..") for part in name.split("/")), "invalid_candidate_entry")
        require(all(name in entries and entries[name].file_size > 0 for name in REQUIRED_ASSETS),
                "local_dpi_notices_missing")
        for helper in ("pidfd", "socket"):
            base = f"assets/root-{helper}/arm64-v8a/helper"
            binary, checksum = entries.get(base + ".bin"), entries.get(base + ".sha256")
            require(binary is not None and checksum is not None and
                    0 < binary.file_size <= MAX_JNI and checksum.file_size == 65, f"root_{helper}_asset_missing")
            with archive.open(binary) as stream:
                digest, size = hash_stream(stream, MAX_JNI)
            require(size == binary.file_size and archive.read(checksum) == (digest + "\n").encode("ascii"),
                    f"root_{helper}_digest_mismatch")
        legacy = sorted(name for name in entries if name.startswith("assets/alpine/")
                        or PurePosixPath(name).name in LEGACY_BINARIES)
    require(apk_hash(apk) == expected_digest, "candidate_changed_during_inventory")
    return legacy


def read_installation(output, user):
    # Older Android prints firstInstallTime at package level. Newer releases
    # put it under the selected Android user, alongside installed state.
    records = re.findall(rf"^  Package \[{re.escape(PACKAGE)}\] \([^\n]+\):\n((?:^ {{4}}[^\n]*\n)+)",
                         output.rstrip("\n") + "\n", re.MULTILINE)
    require(len(records) == 1, "package_record_missing_or_ambiguous")
    record = records[0]
    users = re.findall(rf"^    User {user}: ([^\n]*)\n((?:^ {{6}}[^\n]*\n)*)", record, re.MULTILINE)
    require(len(users) == 1, "installed_user_record_missing_or_ambiguous")
    state, properties = users[0]
    require(re.findall(r"(?:^| )installed=(\w+)(?= |$)", state) == ["true"], "package_not_installed_for_user")

    def field(pattern, reason, text=record):
        values = re.findall(pattern, text, re.MULTILINE)
        require(len(values) == 1, reason)
        return values[0]

    date = r"([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})$"
    if "firstInstallTime=" in properties:
        first_install = field(r"^ +firstInstallTime=" + date, "first_install_time_missing", properties)
    else:
        first_install = field(r"^    firstInstallTime=" + date, "first_install_time_missing")
    last_update = field(r"^    lastUpdateTime=" + date, "last_update_time_missing")
    inode = re.findall(r"(?:^| )ceDataInode=([0-9]+)(?= |$)", state)
    require(len(inode) <= 1, "data_inode_ambiguous")
    install = Installation(
        app_id=int(field(r"^    (?:appId|userId)=([0-9]+)$", "package_app_id_missing")),
        version_code=int(field(r"^    versionCode=([0-9]+)(?: |$)", "installed_version_missing")),
        first_install=datetime.strptime(first_install, "%Y-%m-%d %H:%M:%S"),
        last_update=datetime.strptime(last_update, "%Y-%m-%d %H:%M:%S"),
        data_inode=int(inode[0]) if inode else 0,
    )
    require(install.first_install <= install.last_update, "inconsistent_installation_timestamps")
    return install


def android_user(device, command):
    value = command(device + ["shell", "am", "get-current-user"]).strip()
    require(re.fullmatch(r"(?:0|[1-9][0-9]{0,8})", value) is not None, "current_android_user_unavailable")
    return int(value)


def measure(device, user, code, digest, command):
    package_info = device + ["shell", "dumpsys", "package", PACKAGE]
    before = read_installation(command(package_info), user)
    require(before.version_code == code, "installed_version_mismatch")
    path = installed_path(device, command, user)
    require(installed_digest(device, path, command) == digest, "installed_apk_digest_mismatch")
    require(installed_path(device, command, user) == path and
            read_installation(command(package_info), user) == before and android_user(device, command) == user,
            "installation_changed_during_verification")
    return before


def observe_upgrade(device, code, digest, wait_for_update, command):
    user = android_user(device, command)
    before = measure(device, user, RC6_CODE, RC6_SHA256, command)
    wait_for_update()
    require(android_user(device, command) == user, "android_user_changed")
    after = measure(device, user, code, digest, command)
    require(after.app_id == before.app_id and after.first_install == before.first_install and
            after.last_update > before.last_update and
            (before.data_inode == 0 or after.data_inode == before.data_inode), "installation_not_preserved")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rc6", type=Path, help="original signed ARM64 RC6 APK")
    parser.add_argument("bundle", type=Path, help="extracted signed CI update bundle")
    parser.add_argument("--expected-commit", required=True, help="trusted candidate commit SHA")
    parser.add_argument("--inventory", action="store_true", help="list legacy entries in a comparison candidate")
    parser.add_argument("--observe", action="store_true", help="observe RC6 before and the candidate after a manual Android update")
    parser.add_argument("--serial", help="adb device for --observe")
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--apksigner", default="apksigner")
    parser.add_argument("--aapt", default="aapt")
    args = parser.parse_args(argv)
    if args.serial and not args.observe:
        parser.error("--serial requires --observe")
    try:
        check_rc6(args.rc6, args.apksigner, args.aapt, run)
        bundle = verified_bundle(args.bundle, args.expected_commit, args.apksigner, args.aapt)
        require(bundle.code > RC6_CODE, "candidate_version_code_must_exceed_rc6")
        legacy = candidate_inventory(bundle.apk, bundle.digest)
        print(f"SIGNED_UPGRADE_PAIR_MATCH: {RC6_NAME} ({RC6_CODE}) -> {bundle.name} ({bundle.code})")
        for entry in legacy:
            print(f"LEGACY_APK_ENTRY: {entry}")
        if not args.inventory:
            require(not legacy, "legacy_apk_entries_present")
            print("APK_CUTOVER_CONTENTS_MATCH")
        if args.observe:
            device = adb_device(args.adb, args.serial, run)

            def wait_for_update():
                print(f"Install {bundle.apk.name} over RC6 using Android, then press Enter.", file=sys.stderr)
                input()

            observe_upgrade(device, bundle.code, bundle.digest, wait_for_update, run)
            print("ANDROID_IN_PLACE_UPDATE_OBSERVED")
    except Mismatch as exc:
        print(f"RC6_MIGRATION_MISMATCH: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, EOFError, subprocess.SubprocessError, zipfile.BadZipFile):
        print("RC6_MIGRATION_ERROR: invalid input, unavailable device or tool failure", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

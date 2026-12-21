#!/usr/bin/env python3
import contextlib
import hashlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile

import verify_rc6_migration as migration
from verify_installed_candidate import Mismatch, PIN, VerifiedBundle


CANDIDATE_CODE = 175
CANDIDATE_SHA256 = "a" * 64
FIRST = "2026-11-24 15:57:00"
LATER = "2026-12-04 11:00:00"
LEGACY = ("assets/alpine/rootfs.tgz", "assets/alpine/zapret2-runtime.bin",
          "lib/arm64-v8a/libproot.so", "lib/x86_64/libciadpi.so")


def package_record(code, last_update, user=0, first=FIRST, app_id=10364, inode=98765, old=False):
    app_id_key = "userId" if old else "appId"
    return ("Packages:\n"
            f"  Package [{migration.PACKAGE}] (f00dbab):\n"
            f"    {app_id_key}={app_id}\n"
            f"    versionCode={code} minSdk=26 targetSdk=36\n"
            f"    lastUpdateTime={last_update}\n"
            + (f"    firstInstallTime={first}\n" if old else "")
            + f"    User {user}: ceDataInode={inode} installed=true hidden=false\n"
            + (f"      firstInstallTime={first}\n" if not old else "")
            + "\nOther section:\n")


class Device:
    prefix = ["adb", "-s", "device-fixture"]
    path = "/data/app/~~installed_/com.dpsmpx.dppass-release/base.apk"

    def __init__(self):
        self.user = 10
        self.record = package_record(migration.RC6_CODE, FIRST, user=self.user, old=True)
        self.digest = migration.RC6_SHA256
        self.calls = []

    def __call__(self, args, timeout=30):
        self.calls.append(args)
        assert args[:len(self.prefix)] == self.prefix, args
        argv = args[len(self.prefix):]
        if argv == ["shell", "am", "get-current-user"]:
            return f"{self.user}\n"
        if argv == ["shell", "dumpsys", "package", migration.PACKAGE]:
            return self.record
        if argv == ["shell", "pm", "path", "--user", str(self.user), migration.PACKAGE]:
            return f"package:{self.path}\n"
        if argv == ["shell", "sha256sum", self.path]:
            return f"{self.digest}  {self.path}\n"
        raise AssertionError(args)

    def update(self, **changes):
        self.record = package_record(CANDIDATE_CODE, LATER, user=self.user, **changes)
        self.digest = CANDIDATE_SHA256


class Rc6MigrationTest(unittest.TestCase):
    def test_exact_rc6_digest_and_pinned_certificate(self):
        with tempfile.TemporaryDirectory() as directory:
            apk = Path(directory) / "rc6.apk"
            apk.write_bytes(b"synthetic RC6 fixture")
            digest = migration.apk_hash(apk)
            commands = []

            def tools(args):
                commands.append(args)
                if args[0] == "apksigner":
                    return "Number of signers: 1\nSigner #1 certificate SHA-256 digest: " + PIN
                return f"package: name='{migration.PACKAGE}' versionCode='162' versionName='0.8.3-rc.6'"

            with self.assertRaisesRegex(Mismatch, "rc6_digest_mismatch"):
                migration.check_rc6(apk, "apksigner", "aapt", tools)
            self.assertEqual(commands, [])
            with patch.object(migration, "RC6_SHA256", digest):
                migration.check_rc6(apk, "apksigner", "aapt", tools)
                self.assertEqual([call[0] for call in commands], ["apksigner", "aapt"])
                with self.assertRaisesRegex(Mismatch, "signer_mismatch"):
                    migration.check_rc6(apk, "apksigner", "aapt", lambda _: "wrong certificate")

    def make_apk(self, path, extra=(), bad_digest=False):
        with zipfile.ZipFile(path, "w") as archive:
            for name in sorted(migration.REQUIRED_ASSETS):
                archive.writestr(name, "synthetic notice")
            for helper in ("pidfd", "socket"):
                base = f"assets/root-{helper}/arm64-v8a/helper"
                data = f"synthetic {helper} fixture".encode()
                archive.writestr(base + ".bin", data)
                digest = "0" * 64 if bad_digest else hashlib.sha256(data).hexdigest()
                archive.writestr(base + ".sha256", digest + "\n")
            for entry in extra:
                archive.writestr(entry, "synthetic legacy entry")
        return migration.apk_hash(path)

    def test_inventories_retired_binaries_across_abis(self):
        with tempfile.TemporaryDirectory() as directory:
            apk = Path(directory) / "candidate.apk"
            digest = self.make_apk(apk, LEGACY + ("assets/byedpi/LICENSE.txt",))
            self.assertEqual(migration.candidate_inventory(apk, digest), list(LEGACY))
            digest = self.make_apk(apk)
            self.assertEqual(migration.candidate_inventory(apk, digest), [])

    def test_rejects_bad_helper_duplicate_and_replaced_candidate(self):
        with tempfile.TemporaryDirectory() as directory:
            apk = Path(directory) / "candidate.apk"
            digest = self.make_apk(apk, bad_digest=True)
            with self.assertRaisesRegex(Mismatch, "root_pidfd_digest_mismatch"):
                migration.candidate_inventory(apk, digest)
            good = self.make_apk(apk)
            with self.assertRaisesRegex(Mismatch, "candidate_changed_during_inventory"):
                migration.candidate_inventory(apk, digest)
            with warnings.catch_warnings():
                warnings.filterwarnings("ignore", message="Duplicate name:", category=UserWarning)
                dupe = self.make_apk(apk, ("assets/localdpi/LICENSE.txt",))
            self.assertNotEqual(good, dupe)
            with self.assertRaisesRegex(Mismatch, "candidate_has_duplicate_entries"):
                migration.candidate_inventory(apk, dupe)

    def test_retirement_check_and_inventory_have_distinct_results(self):
        apk = Path("candidate.apk")
        bundle = VerifiedBundle(apk, CANDIDATE_CODE, "0.9.0-rc.1", CANDIDATE_SHA256)
        args = ["rc6.apk", "bundle", "--expected-commit", "b" * 40]
        with patch.object(migration, "check_rc6"), patch.object(migration, "verified_bundle", return_value=bundle), \
                patch.object(migration, "candidate_inventory", return_value=list(LEGACY)) as inventory, \
                contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(migration.main(args), 1)
            self.assertIn("legacy_apk_entries_present", err.getvalue())
            self.assertIn("SIGNED_UPGRADE_PAIR_MATCH", out.getvalue())
            self.assertEqual(migration.main(args + ["--inventory"]), 0)
            self.assertNotIn("APK_CUTOVER_CONTENTS_MATCH", out.getvalue())
            inventory.assert_called_with(apk, CANDIDATE_SHA256)

    def test_older_and_newer_android_formats_observe_same_installation(self):
        device = Device()
        migration.observe_upgrade(device.prefix, CANDIDATE_CODE, CANDIDATE_SHA256, device.update, device)
        self.assertEqual(sum(call[-2:] == ["sha256sum", device.path] for call in device.calls), 2)
        self.assertTrue(all(call[3] == "shell" for call in device.calls))

    def test_rejects_reinstallation_data_reset_and_different_uid(self):
        for changes in ({"first": LATER}, {"inode": 1234}, {"app_id": 20480}):
            with self.subTest(changes=changes):
                device = Device()
                with self.assertRaisesRegex(Mismatch, "installation_not_preserved"):
                    migration.observe_upgrade(device.prefix, CANDIDATE_CODE, CANDIDATE_SHA256,
                                              lambda: device.update(**changes), device)

    def test_refuses_wrong_baseline_and_wrong_user_after_update(self):
        device = Device()
        device.digest = "f" * 64
        with self.assertRaisesRegex(Mismatch, "installed_apk_digest_mismatch"):
            migration.observe_upgrade(device.prefix, CANDIDATE_CODE, CANDIDATE_SHA256,
                                      lambda: self.fail("prompted without verified RC6"), device)
        device = Device()
        with self.assertRaisesRegex(Mismatch, "android_user_changed"):
            migration.observe_upgrade(device.prefix, CANDIDATE_CODE, CANDIDATE_SHA256,
                                      lambda: setattr(device, "user", 11), device)

    def test_rejects_missing_or_ambiguous_installed_user(self):
        data = package_record(migration.RC6_CODE, FIRST, user=10)
        with self.assertRaisesRegex(Mismatch, "installed_user_record_missing_or_ambiguous"):
            migration.read_installation(data, 0)
        with self.assertRaisesRegex(Mismatch, "package_record_missing_or_ambiguous"):
            migration.read_installation(data + data, 10)
        with self.assertRaisesRegex(Mismatch, "package_not_installed_for_user"):
            migration.read_installation(data.replace("installed=true", "installed=false"), 10)


if __name__ == "__main__":
    unittest.main()

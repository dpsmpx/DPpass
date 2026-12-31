#!/usr/bin/env python3
import csv
import hashlib
import io
from pathlib import Path
import subprocess
import tempfile
import unittest
import zipfile

import verify_installed_candidate as v


def fixture():
    jni = b"local synthetic JNI fixture"
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(v.JNI, jni)
    raw = buffer.getvalue()
    manifest = "\n".join([
        "commit=" + "a" * 40,
        "native_localdpi=enabled",
        "applicationId=" + v.PACKAGE,
        "apk_sha256=" + hashlib.sha256(raw).hexdigest(),
        "jni_sha256=" + hashlib.sha256(jni).hexdigest(),
        "go_build_tag=localdpi_native",
        "physical_acceptance=pending",
    ])
    return raw, manifest


def csv_fixture(manifest, version="0.8.3-rc.9"):
    from verify_acceptance_report import CSV_HEADER, CASES, manifest_fields
    m = manifest_fields(manifest)
    stream = io.StringIO(newline="")
    writer = csv.writer(stream)
    writer.writerow(CSV_HEADER)
    for index, (label, applied) in enumerate(CASES, 1):
        group, method = label.split(" / ")
        target = {"HTTP": "local_http_hostcase", "TLS 1.2": "local_tls12",
                  "TLS 1.3": "local_tls13"}[group]
        outcome = "local_http_verified" if group == "HTTP" else "local_tls_verified"
        writer.writerow(["dpts_local1", "ACCEPTANCE", "completed", "", "60000", "0", "PASS",
                         "false", "not_measured", version, "0", m["apk_sha256"], m["jni_sha256"],
                         "true", index, label, method, target, outcome, "observed", outcome,
                         applied, "0", "10", "true"])
    return stream.getvalue()


def report_fixture(manifest):
    from verify_acceptance_report import CASES, manifest_fields
    m = manifest_fields(manifest)
    return "\n".join([
        "=== DPpass local HTTP/TLS self-test ===",
        "BUILD: version=0.8.3-rc.9; split_count=0; base_apk_sha256=" + m["apk_sha256"] +
        "; apk_arm64_jni_sha256=" + m["jni_sha256"] +
        "; single_apk_identity=true; physical_network_acceptance=not_measured",
        "budget_ms=60000", "RUN: completed; training_eligible=false",
        "Executed: 12/12; missing=0; extra=0",
        *[f"{label}: verified; applied={applied}; skipped=0; elapsed_ms=10"
          for label, applied in CASES],
        "Verified: 12/12", "HTTP: 4/4", "TLS 1.2: 4/4", "TLS 1.3: 4/4",
        "ACCEPTANCE: PASS",
    ])

ARCHIVE_ID = "00000000-0000-4000-8000-000000000001"


def archive_fixture(report, matrix):
    from read_dpts_archive import HEADER, NOTICE
    report, matrix = report.encode("utf-8"), matrix.encode("utf-8")
    return (HEADER + b"records=1 damaged=0 blocked=0\n" + NOTICE +
            f"\n=== RECORD {ARCHIVE_ID} saved_epoch_ms=1 ===\nreport_utf8_bytes={len(report)}\n".encode() +
            report + f"\ncsv_utf8_bytes={len(matrix)}\n".encode() + matrix + b"\n=== END RECORD ===\n")


def change_csv(text, field, value, row=None):
    rows = list(csv.reader(io.StringIO(text)))
    column = rows[0].index(field)
    for index, fields in enumerate(rows[1:], 1):
        if row is None or index == row:
            fields[column] = value
    stream = io.StringIO(newline="")
    csv.writer(stream).writerows(rows)
    return stream.getvalue()


class FakeDevice:
    path = "/data/app/~~aB9_=/com.dpsmpx.dppass-XyZ/base.apk"

    def __init__(self, raw, code=165, version="0.8.3-rc.9"):
        self.raw = raw
        self.paths = [self.path] * 4
        self.digests = [hashlib.sha256(raw).hexdigest()] * 2
        self.digest_output = None
        self.signer = "Number of signers: 1\nSigner #1 certificate SHA-256 digest: " + v.PIN
        self.badging = f"package: name='{v.PACKAGE}' versionCode='{code}' versionName='{version}'"
        self.size = len(raw)
        self.calls = []
        self.local = None

    def __call__(self, args, timeout=30):
        self.calls.append(args)
        cmd = args[3:] if args[1:3] == ["-s", "test-device"] else args[1:]
        if args[0] == "apksigner":
            return self.signer
        if args[0] == "aapt":
            return self.badging
        if cmd == ["get-serialno"]:
            return "test-device\n"
        if cmd == ["get-state"]:
            return "device\n"
        if cmd == ["shell", "pm", "path", v.PACKAGE]:
            return "package:" + self.paths.pop(0) + "\n"
        if cmd == ["shell", "stat", "-c", "%s", self.path]:
            return str(self.size)
        if cmd == ["shell", "sha256sum", self.path]:
            if self.digest_output is not None:
                return self.digest_output
            return self.digests.pop(0) + "  " + self.path + "\n"
        if cmd[:2] == ["pull", self.path]:
            self.local = Path(cmd[2])
            self.local.write_bytes(self.raw)
            return ""
        raise AssertionError("unexpected command")


class VerifyInstalledTest(unittest.TestCase):
    def test_build_tools_36_and_37_require_one_pinned_signer(self):
        count = "Number of signers: 1\n"
        old = "Signer #1 certificate SHA-256 digest: " + v.PIN
        new = "V3.0 Signer: certificate SHA-256 digest: " + v.PIN
        for line in (old, new):
            v.check_signer("Verifies\n" + count + line + "\n")
        for invalid in (
            new, count + count + new, "Number of signers: 2\n" + new,
            count + old + "\n" + new, count + new + "\n" + new,
            count + new[:-1], count + new.replace(v.PIN, "0" * 64),
            count + new.replace("V3.0", "V3.1"), count + old.replace("#1", "#2"),
            count + new.replace("certificate", "public key"),
        ):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(v.Mismatch, "signer_mismatch"):
                v.check_signer(invalid)

    def test_exact_candidate_and_read_only_commands(self):
        raw, manifest = fixture()
        device = FakeDevice(raw)
        self.assertEqual(v.verify(manifest, "165\n0.8.3-rc.9\n", serial="test-device", command=device),
                         (165, "0.8.3-rc.9"))
        self.assertFalse(device.local.exists())
        self.assertEqual(sum("pull" in call for call in device.calls), 1)
        self.assertFalse(any(token in call for token in ["install", "uninstall", "root", "clear", "run-as"]
                             for call in device.calls))

    def test_implicit_device_is_resolved_once_and_pinned(self):
        raw, manifest = fixture()
        device = FakeDevice(raw)
        v.verify(manifest, "165\n0.8.3-rc.9\n", command=device)
        adb_calls = [call for call in device.calls if call[0] == "adb"]
        self.assertEqual(adb_calls[0], ["adb", "get-serialno"])
        self.assertTrue(all(call[1:3] == ["-s", "test-device"] for call in adb_calls[1:]))

    def test_invalid_device_selection(self):
        raw, manifest = fixture()
        for value in ("", "unknown", "-invalid", "two devices", "a\nb"):
            calls = []
            def command(args, timeout=30):
                calls.append(args)
                return value
            with self.assertRaisesRegex(ValueError, "invalid adb device selection"):
                v.verify(manifest, "165\n0.8.3-rc.9\n", command=command)
            self.assertEqual(calls, [["adb", "get-serialno"]])

    def test_combined_report_and_installed_identity(self):
        from verify_acceptance_report import manifest_fields
        raw, manifest = fixture()
        m = manifest_fields(manifest)
        report = report_fixture(manifest)
        version = "165\n0.8.3-rc.9\n"
        self.assertEqual(v.verify(manifest, version, command=FakeDevice(raw), report=report),
                         (165, "0.8.3-rc.9"))
        for bad, reason in [
            (report.replace("version=0.8.3-rc.9", "version=0.8.3-rc.8"), "candidate_version_mismatch"),
            (report.replace("ACCEPTANCE: PASS", "ACCEPTANCE: NOT_VERIFIED"), "aggregate_not_verified"),
            (report.replace(m["apk_sha256"], "b" * 64), "candidate_digest_mismatch"),
        ]:
            device = FakeDevice(raw)
            with self.assertRaisesRegex(v.Mismatch, reason):
                v.verify(manifest, version, command=device, report=bad)
            self.assertEqual(device.calls, [])
        device = FakeDevice(raw)
        device.signer = "invalid"
        with self.assertRaisesRegex(v.Mismatch, "signer_mismatch"):
            v.verify(manifest, version, command=device, report=report)

    def test_local_csv_matches_installed_candidate(self):
        raw, manifest = fixture()
        local = csv_fixture(manifest)
        device = FakeDevice(raw)
        self.assertEqual(v.verify(manifest, "165\n0.8.3-rc.9\n", command=device, local_csv=local),
                         (165, "0.8.3-rc.9"))
        self.assertTrue(any("pull" in call for call in device.calls))

    def test_local_csv_rejects_mismatched_metadata_before_adb(self):
        raw, manifest = fixture()
        local = csv_fixture(manifest)
        for field, value, reason in [
            ("version", "0.8.3-rc.8", "candidate_version_mismatch"),
            ("base_apk_sha256", "b" * 64, "candidate_digest_mismatch"),
            ("apk_arm64_jni_sha256", "b" * 64, "candidate_digest_mismatch"),
            ("split_count", "1", "single_apk_identity_required"),
            ("physical_network_acceptance", "PASS", "single_apk_identity_required"),
            ("training_eligible", "true", "run_not_completed"),
            ("run_state", "interrupted", "run_not_completed"),
            ("extra_rows", "1", "unexpected_case_budget_or_count"),
            ("acceptance", "NOT_VERIFIED", "aggregate_not_verified"),
            ("suite", "TLS", "combined_local_csv_required"),
        ]:
            with self.subTest(field=field):
                device = FakeDevice(raw)
                with self.assertRaisesRegex(v.Mismatch, reason):
                    v.verify(manifest, "165\n0.8.3-rc.9\n", command=device,
                             local_csv=change_csv(local, field, value))
                self.assertEqual(device.calls, [])

    def test_local_csv_rejects_incomplete_or_wrong_case(self):
        raw, manifest = fixture()
        local = csv_fixture(manifest)
        for field, value in [("case_index", "2"), ("method", "plain"),
                             ("target", "local_tls13"), ("expected_outcome", "ok"),
                             ("observation", "missing"), ("outcome", "ok"),
                             ("applied_delta", "0"), ("skipped_delta", "1"),
                             ("elapsed_ms", "-1"), ("verified", "false")]:
            with self.subTest(field=field):
                device = FakeDevice(raw)
                with self.assertRaisesRegex(v.Mismatch, "case_not_verified"):
                    v.verify(manifest, "165\n0.8.3-rc.9\n", command=device,
                             local_csv=change_csv(local, field, value, row=3))
                self.assertEqual(device.calls, [])
        lines = local.splitlines()
        for bad in ("\n".join(lines[:-1]), local + lines[-1] + "\n"):
            with self.assertRaisesRegex(v.Mismatch, "unexpected_case_rows"):
                v.verify(manifest, "165\n0.8.3-rc.9\n", command=FakeDevice(raw), local_csv=bad)

    def test_local_report_and_csv_enforce_the_same_sequential_deadline(self):
        _, manifest = fixture()
        version = "0.8.3-rc.9"
        report = report_fixture(manifest)
        matrix = csv_fixture(manifest)
        for first, last, accepted in [(59999, 5000, True), (60000, 0, False),
                                      (59999, 5001, False), (0, 99999999, False)]:
            times = [first] + [0] * 10 + [last]
            pieces = report.split("elapsed_ms=10")
            text = pieces[0] + "".join(f"elapsed_ms={t}{tail}" for t, tail in zip(times, pieces[1:]))
            local = change_csv(matrix, "elapsed_ms", "0")
            local = change_csv(local, "elapsed_ms", str(first), row=1)
            local = change_csv(local, "elapsed_ms", str(last), row=12)
            if accepted:
                v.check_reports(manifest, version, text, local)
            else:
                for evidence in (dict(report=text), dict(local_csv=local)):
                    with self.subTest(first=first, last=last), self.assertRaisesRegex(v.Mismatch, "case_budget_expired"):
                        v.check_reports(manifest, version, **evidence)

    def test_local_csv_rejects_mixed_metadata(self):
        raw, manifest = fixture()
        local = change_csv(csv_fixture(manifest), "version", "0.8.3", row=2)
        with self.assertRaisesRegex(v.Mismatch, "mixed_csv_metadata"):
            v.verify(manifest, "165\n0.8.3-rc.9\n", command=FakeDevice(raw), local_csv=local)

    def test_mismatch_paths_size_hash_signer_and_version(self):
        raw, manifest = fixture()
        for field, value, reason in [
            ("paths", [FakeDevice.path + "\npackage:/data/app/split.apk"], "single_base_apk_required"),
            ("paths", ["/data/app/../base.apk"], "unexpected_base_apk_path"),
            ("paths", [FakeDevice.path, "/data/app/new/base.apk"], "installed_package_changed"),
            ("size", v.MAX_APK + 1, "apk_size_limit"),
            ("size", len(raw) + 1, "installed_apk_size_changed"),
            ("raw", b"x" * len(raw), "apk_digest_mismatch"),
            ("signer", "Number of signers: 1\nSigner #1 certificate SHA-256 digest: " + "b" * 64, "signer_mismatch"),
            ("signer", "Number of signers: 1\nSigner #1 certificate SHA-256 digest: " + v.PIN + "\nSigner #2 certificate SHA-256 digest: " + v.PIN, "signer_mismatch"),
            ("badging", "package: name='com.example.other' versionCode='165' versionName='0.8.3-rc.9'", "package_or_version_mismatch"),
        ]:
            with self.subTest(field=field, reason=reason):
                device = FakeDevice(raw)
                setattr(device, field, value)
                with self.assertRaisesRegex(v.Mismatch, reason):
                    v.verify(manifest, "165\n0.8.3-rc.9\n", command=device)
                if device.local is not None:
                    self.assertFalse(device.local.exists())

    def test_expected_commit_rejects_wrong_candidate_before_adb(self):
        raw, manifest = fixture()
        for expected, error in (("b" * 40, v.Mismatch), ("bad", ValueError)):
            device = FakeDevice(raw)
            with self.assertRaises(error):
                v.verify(manifest, "165\n0.8.3-rc.9\n", expected_commit=expected, command=device)
            self.assertEqual(device.calls, [])
        self.assertEqual(v.verify(manifest, "165\n0.8.3-rc.9\n", expected_commit="a" * 40,
                                  command=FakeDevice(raw)), (165, "0.8.3-rc.9"))

    def test_remote_digest_before_pull_and_after_verification(self):
        raw, manifest = fixture()
        correct = hashlib.sha256(raw).hexdigest()
        for digests, reason, pulled in [
            (["b" * 64], "installed_apk_digest_mismatch", False),
            ([correct, "b" * 64], "installed_apk_changed_during_verification", True),
        ]:
            device = FakeDevice(raw)
            device.digests = digests
            with self.assertRaisesRegex(v.Mismatch, reason):
                v.verify(manifest, "165\n0.8.3-rc.9\n", command=device)
            self.assertEqual(any("pull" in call for call in device.calls), pulled)
            if device.local is not None:
                self.assertFalse(device.local.exists())

    def test_remote_digest_output_must_refer_to_exact_path(self):
        raw, manifest = fixture()
        correct = hashlib.sha256(raw).hexdigest()
        for output in ("", correct, correct + "  /data/app/other/base.apk",
                       correct + "  " + FakeDevice.path + "\nextra"):
            device = FakeDevice(raw)
            device.digest_output = output
            with self.assertRaisesRegex(v.Mismatch, "installed_apk_digest_unavailable"):
                v.verify(manifest, "165\n0.8.3-rc.9\n", command=device)
            self.assertFalse(any("pull" in call for call in device.calls))

    def test_local_apk_same_size_mutation_during_badging_is_rejected(self):
        raw, manifest = fixture()
        device = FakeDevice(raw)
        def mutate(args, timeout=30):
            result = device(args, timeout)
            if args[0] == "aapt":
                device.local.write_bytes(b"x" * len(raw))
            return result
        with self.assertRaisesRegex(v.Mismatch, "apk_changed_during_verification"):
            v.verify(manifest, "165\n0.8.3-rc.9\n", command=mutate)
        self.assertFalse(device.local.exists())

    def test_jni_digest_mismatch(self):
        raw, manifest = fixture()
        manifest = "\n".join("jni_sha256=" + "b" * 64 if line.startswith("jni_sha256=") else line
                             for line in manifest.splitlines())
        with self.assertRaisesRegex(v.Mismatch, "jni_digest_mismatch"):
            v.verify(manifest, "165\n0.8.3-rc.9\n", command=FakeDevice(raw))

    def test_invalid_metadata_before_adb(self):
        raw, manifest = fixture()
        for text in ("0\n0.8.3-rc.9", "165\nwrong", "169\n0.8.3-dev",
                     "165\n0.8.3-rc.9\nextra", "2147483648\n0.8.3-rc.9", "2147483648\n0.8.3"):
            device = FakeDevice(raw)
            with self.assertRaises(ValueError):
                v.verify(manifest, text, command=device)
            self.assertEqual(device.calls, [])

    def test_bounded_stream_and_command_failure(self):
        with self.assertRaisesRegex(v.Mismatch, "file_size_limit"):
            v.hash_stream(io.BytesIO(b"12345"), 4)
        raw, manifest = fixture()
        def fail(args, timeout=30):
            raise subprocess.TimeoutExpired(args, timeout)
        with self.assertRaises(subprocess.TimeoutExpired):
            v.verify(manifest, "165\n0.8.3-rc.9\n", command=fail)


class VerifyBundleTest(unittest.TestCase):
    def make_bundle(self, directory, code=165, version="0.8.3-rc.9"):
        raw, manifest = fixture()
        digest = hashlib.sha256(raw).hexdigest()
        name = f"DPpass-update-{code}-{digest}-arm64-v8a.apk"
        (directory / name).write_bytes(raw)
        for file, value in {
            "NATIVE_CANDIDATE.txt": manifest,
            "UPDATE_VERSION.txt": f"{code}\n{version}\n",
            "SHA256SUMS.txt": f"{digest}  {name}\n",
            "BUILD_SOURCE.txt": "Commit: " + "a" * 40 + "\nActions run: https://github.com/dpsmpx/DPpass/actions/runs/123\n",
            "CERTIFICATE.txt": "# pinned\nalias: dev\ncertificate-sha256: " + v.PIN +
                "\npackage: " + v.PACKAGE + "\nlabel: DPpass\n",
        }.items():
            (directory / file).write_text(value, encoding="utf-8")
        return raw, name

    def test_archive_record_checks_both_fields_before_external_tools(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            bundle = directory / "bundle"
            bundle.mkdir()
            raw, _ = self.make_bundle(bundle)
            manifest = v.read_text(bundle / "NATIVE_CANDIDATE.txt")
            path = directory / "archive.txt"
            report = report_fixture(manifest)
            matrix = csv_fixture(manifest)
            path.write_bytes(archive_fixture(report, matrix))
            evidence = v.archive_evidence(path, ARCHIVE_ID)
            self.assertEqual(evidence, dict(report=report, local_csv=matrix))
            device = FakeDevice(raw)
            self.assertEqual(v.verify_bundle(bundle, "a" * 40, command=device, **evidence),
                             (165, "0.8.3-rc.9"))
            self.assertEqual([call[0] for call in device.calls], ["apksigner", "aapt"])
            for bad_report, bad_csv in [(report.replace("ACCEPTANCE: PASS", "ACCEPTANCE: NOT_VERIFIED"), matrix),
                                        (report, change_csv(matrix, "version", "0.8.3")),
                                        (report, change_csv(matrix, "elapsed_ms", "11", row=8))]:
                path.write_bytes(archive_fixture(bad_report, bad_csv))
                device = FakeDevice(raw)
                with self.assertRaises(v.Mismatch):
                    v.verify_bundle(bundle, "a" * 40, command=device, **v.archive_evidence(path, ARCHIVE_ID))
                self.assertEqual(device.calls, [])

    def test_archive_requires_exact_record_and_both_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "archive.txt"
            path.write_bytes(archive_fixture("report", "csv"))
            with self.assertRaises(ValueError):
                v.archive_evidence(path, "missing")
            for raw in (archive_fixture("report", ""), archive_fixture("report", "csv") + b"tail",
                        b"invalid archive"):
                path.write_bytes(raw)
                with self.assertRaises(ValueError):
                    v.archive_evidence(path, ARCHIVE_ID)

    def test_bundle_without_adb(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            raw, _ = self.make_bundle(directory)
            device = FakeDevice(raw)
            self.assertEqual(v.verify_bundle(directory, "a" * 40, command=device),
                             (165, "0.8.3-rc.9"))
            self.assertEqual([call[0] for call in device.calls], ["apksigner", "aapt"])

    def test_bundle_and_csv_without_adb(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            raw, _ = self.make_bundle(directory)
            manifest = v.read_text(directory / "NATIVE_CANDIDATE.txt")
            local = csv_fixture(manifest)
            device = FakeDevice(raw)
            self.assertEqual(v.verify_bundle(directory, "a" * 40, command=device, local_csv=local),
                             (165, "0.8.3-rc.9"))
            self.assertEqual([call[0] for call in device.calls], ["apksigner", "aapt"])
            bad = change_csv(local, "version", "0.8.3")
            device = FakeDevice(raw)
            with self.assertRaisesRegex(v.Mismatch, "candidate_version_mismatch"):
                v.verify_bundle(directory, "a" * 40, command=device, local_csv=bad)
            self.assertEqual(device.calls, [])

    def test_stable_bundle_metadata_verifies_the_same_installed_apk(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            code, version = 169, "0.8.3"
            raw, _ = self.make_bundle(directory, code, version)
            manifest = v.read_text(directory / "NATIVE_CANDIDATE.txt")
            update_version = v.read_text(directory / "UPDATE_VERSION.txt")
            self.assertEqual(v.verify_bundle(directory, "a" * 40, command=FakeDevice(raw, code, version)),
                             (code, version))
            self.assertEqual(v.verify(manifest, update_version, command=FakeDevice(raw, code, version)),
                             (code, version))
            with self.assertRaisesRegex(v.Mismatch, "package_or_version_mismatch"):
                v.verify(manifest, update_version, command=FakeDevice(raw, code, "0.8.3-rc.13"))

    def test_bundle_metadata_and_bytes_fail_closed(self):
        for case, reason in [
            ("commit", "candidate_commit_mismatch"),
            ("source", "bundle_source_mismatch"),
            ("checksum", "bundle_checksum_mismatch"),
            ("certificate", "bundle_certificate_mismatch"),
            ("extra", "bundle_members_mismatch"),
            ("missing", "bundle_metadata_missing"),
            ("symlink", "regular_bundle_files_required"),
            ("rename", "bundle_members_mismatch"),
            ("tamper", "apk_digest_mismatch"),
            ("signer", "signer_mismatch"),
            ("version", "package_or_version_mismatch"),
        ]:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                directory = Path(tmp)
                raw, name = self.make_bundle(directory)
                device = FakeDevice(raw)
                commit = "a" * 40
                if case == "commit":
                    commit = "b" * 40
                elif case == "source":
                    (directory / "BUILD_SOURCE.txt").write_text("wrong")
                elif case == "checksum":
                    (directory / "SHA256SUMS.txt").write_text("wrong")
                elif case == "certificate":
                    (directory / "CERTIFICATE.txt").write_text("wrong")
                elif case == "extra":
                    (directory / "extra").touch()
                elif case == "missing":
                    (directory / "BUILD_SOURCE.txt").unlink()
                elif case == "symlink":
                    (directory / "BUILD_SOURCE.txt").unlink()
                    (directory / "BUILD_SOURCE.txt").symlink_to(directory / "UPDATE_VERSION.txt")
                elif case == "rename":
                    (directory / name).rename(directory / "wrong.apk")
                elif case == "tamper":
                    (directory / name).write_bytes(b"x" * len(raw))
                elif case == "signer":
                    device.signer = "wrong"
                elif case == "version":
                    device.badging = device.badging.replace("rc.9", "rc.8")
                with self.assertRaisesRegex(v.Mismatch, reason):
                    v.verify_bundle(directory, commit, command=device)


if __name__ == "__main__":
    unittest.main()

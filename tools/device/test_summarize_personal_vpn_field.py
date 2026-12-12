import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from summarize_personal_vpn_field import (
    ARTIFACT_KEYS, CASES, RECOVERY, STATUSES, artifact_digest, check_artifacts,
    distinct_journal_paths, load, prepared_template, summarize, summarize_matrix, template,
)


class PersonalVpnFieldTest(unittest.TestCase):
    def setUp(self):
        self.value = template()
        for key in ("client_apk_sha256", "server_apk_sha256", "relay_distribution_sha256"):
            self.value[key] = "a" * 64
        self.value["client_android_sdk"] = 35
        self.value["server_android_sdk"] = 31

    def test_initial_incomplete_and_failure_precedence(self):
        report = summarize(self.value)
        self.assertEqual("INCOMPLETE", report["result"])
        self.assertEqual(sum(map(len, CASES.values())), report["counts"]["not_tested"])
        self.value["observations"]["wan_relay"]["trusted_tls"] = "fail"
        report = summarize(self.value)
        self.assertEqual("FAIL", report["result"])
        self.assertEqual(["wan_relay/trusted_tls"], report["failed"])

    def test_all_reported_pass_never_release(self):
        for row in self.value["observations"].values():
            for case in row:
                row[case] = "pass"
        self.value["recovery_ms"] = dict.fromkeys(RECOVERY, 123)
        self.value["soak_minutes"] = 60
        report = summarize(self.value)
        self.assertEqual("ALL_REPORTED_PASS", report["result"])
        self.assertFalse(report["release_ready"])
        self.assertEqual(0, report["counts"]["not_tested"])

    def test_recovery_requires_numeric_measurement(self):
        self.value["observations"]["roaming"]["wifi_to_mobile"] = "pass"
        for invalid in (None, True, -1, 3600001, "123"):
            self.value["recovery_ms"]["wifi_to_mobile"] = invalid
            with self.assertRaises(ValueError):
                summarize(self.value)
        self.value["recovery_ms"]["wifi_to_mobile"] = 123
        self.assertEqual(123, summarize(self.value)["recovery_ms"]["wifi_to_mobile"])
        self.value["observations"]["roaming"]["wifi_to_mobile"] = "fail"
        with self.assertRaises(ValueError):
            summarize(self.value)

    def test_soak_requires_duration_and_rejects_unexpected_data(self):
        self.value["observations"]["lifecycle"]["soak"] = "pass"
        with self.assertRaises(ValueError):
            summarize(self.value)
        self.value["soak_minutes"] = 120
        self.assertEqual(120, summarize(self.value)["soak_minutes"])
        self.value["notes"] = "secret"
        with self.assertRaises(ValueError):
            summarize(self.value)

    def test_invalid_identity_and_missing_case(self):
        self.value["client_android_sdk"] = True
        with self.assertRaises(ValueError):
            summarize(self.value)
        self.value["client_android_sdk"] = 35
        self.value["client_apk_sha256"] = "not-a-digest"
        with self.assertRaises(ValueError):
            summarize(self.value)
        self.value["client_apk_sha256"] = "a" * 64
        del self.value["observations"]["lan_direct"]["tcp"]
        with self.assertRaises(ValueError):
            summarize(self.value)

    def test_prepared_template_hashes_each_role_without_claiming_acceptance(self):
        with tempfile.TemporaryDirectory() as temp:
            paths = [Path(temp) / name for name in ("client.apk", "server.apk", "relay.zip")]
            for index, path in enumerate(paths):
                path.write_bytes(bytes([index + 1]) * (1024 * 1024 + index + 1))
            value = prepared_template(paths, 35, 31)
            for key, path in zip(ARTIFACT_KEYS, paths):
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), value[key])
            self.assertEqual("INCOMPLETE", summarize(value)["result"])
            check_artifacts(value, paths)
            with self.assertRaises(ValueError):
                check_artifacts(value, [paths[1], paths[0], paths[2]])
            paths[2].write_bytes(b"replacement")
            with self.assertRaises(ValueError):
                check_artifacts(value, paths)

    def test_invalid_artifact_and_partial_roles(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            empty = directory / "empty"
            empty.touch()
            with self.assertRaises(ValueError):
                artifact_digest(empty)
            with self.assertRaises(ValueError):
                artifact_digest(directory)
            with self.assertRaises(ValueError):
                prepared_template([empty], 35, 31)

    def test_cli_preparation_and_mismatch_have_explicit_result(self):
        script = Path(__file__).with_name("summarize_personal_vpn_field.py")
        with tempfile.TemporaryDirectory() as temp:
            paths = [Path(temp) / name for name in ("client.apk", "server.apk", "relay.zip")]
            for index, path in enumerate(paths):
                path.write_bytes(bytes([index + 1]))
            artifacts = ["--artifacts", *map(str, paths)]
            def cli(*args):
                return subprocess.run([sys.executable, str(script), *args],
                                      capture_output=True, text=True, check=False)
            prepared = cli("--template", *artifacts, "--client-sdk", "35", "--server-sdk", "31")
            self.assertEqual(0, prepared.returncode, prepared.stderr)
            journal = Path(temp) / "journal.json"
            journal.write_text(prepared.stdout, encoding="utf-8")
            self.assertNotIn(temp, prepared.stdout)
            self.assertEqual(2, cli("--template", *artifacts).returncode)
            unchecked = cli("--journal", str(journal))
            self.assertEqual(1, unchecked.returncode)
            self.assertEqual("NOT_CHECKED", json.loads(unchecked.stdout)["local_artifact_bytes"])
            checked = cli("--journal", str(journal), *artifacts)
            self.assertEqual(1, checked.returncode)
            report = json.loads(checked.stdout)
            self.assertEqual("MATCH", report["local_artifact_bytes"])
            self.assertFalse(report["release_ready"])
            self.assertEqual("INCOMPLETE", report["result"])
            paths[0].write_bytes(b"new")
            mismatch = cli("--journal", str(journal), *artifacts)
            self.assertEqual(2, mismatch.returncode)
            self.assertEqual("", mismatch.stdout)
            self.assertNotIn(temp, mismatch.stderr)

    def test_matrix_does_not_merge_partial_journals(self):
        a, b = copy.deepcopy(self.value), copy.deepcopy(self.value)
        b["client_android_sdk"] = 36
        for index, context in enumerate(CASES):
            if context in ("roaming", "lifecycle"):
                continue
            row = (a if index % 2 == 0 else b)["observations"][context]
            for case in row:
                row[case] = "pass"
        actual = {key: a[key] for key in ARTIFACT_KEYS}
        report = summarize_matrix([a, b], actual)
        self.assertEqual("INCOMPLETE", report["result"])
        self.assertFalse(report["release_ready"])
        self.assertFalse(report["independent_devices_verified"])
        self.assertEqual([35, 36], [r["artifacts"]["client_android_sdk"] for r in report["journals"]])
        b["observations"]["wan_relay"]["trusted_tls"] = "fail"
        self.assertEqual("FAIL", summarize_matrix([a, b], actual)["result"])
        b["relay_distribution_sha256"] = "b" * 64
        with self.assertRaises(ValueError):
            summarize_matrix([a, b], actual)
        with self.assertRaises(ValueError):
            summarize_matrix([a] * 17, actual)

    def test_matrix_all_pass_is_not_release(self):
        for row in self.value["observations"].values():
            for case in row:
                row[case] = "pass"
        self.value["recovery_ms"] = dict.fromkeys(RECOVERY, 123)
        self.value["soak_minutes"] = 60
        actual = {key: self.value[key] for key in ARTIFACT_KEYS}
        report = summarize_matrix([self.value, self.value], actual)
        self.assertEqual("ALL_REPORTED_PASS", report["result"])
        self.assertFalse(report["release_ready"])

    def test_matrix_measurements_keep_missing_distinct_from_zero(self):
        a, b, c = (copy.deepcopy(self.value) for _ in range(3))
        for value, elapsed in ((a, 0), (b, 321)):
            value["observations"]["roaming"]["wifi_to_mobile"] = "pass"
            value["recovery_ms"]["wifi_to_mobile"] = elapsed
        b["observations"]["lifecycle"]["soak"] = "pass"
        b["soak_minutes"] = 120
        actual = {key: a[key] for key in ARTIFACT_KEYS}
        report = summarize_matrix([a, b, c], actual)
        measurements = report["measurements"]
        self.assertEqual({"measured": 2, "minimum": 0, "maximum": 321},
                         measurements["recovery_ms"]["wifi_to_mobile"])
        self.assertEqual({"measured": 0, "minimum": None, "maximum": None},
                         measurements["recovery_ms"]["mobile_to_wifi"])
        self.assertEqual({"measured": 1, "minimum": 120, "maximum": 120},
                         measurements["soak_minutes"])
        self.assertEqual("INCOMPLETE", report["result"])
        self.assertFalse(report["release_ready"])
        c["observations"]["roaming"]["wifi_to_mobile"] = "fail"
        failed = summarize_matrix([a, b, c], actual)
        self.assertEqual("FAIL", failed["result"])
        self.assertEqual(measurements, failed["measurements"])

    def test_matrix_rejects_unexpected_artifact_fields(self):
        actual = {key: self.value[key] for key in ARTIFACT_KEYS}
        actual["unexpected"] = "not a permitted field"
        with self.assertRaises(ValueError):
            summarize_matrix([self.value], actual)
        del actual["unexpected"]
        del actual[ARTIFACT_KEYS[0]]
        with self.assertRaises(ValueError):
            summarize_matrix([self.value], actual)

    def test_matrix_cli(self):
        script = Path(__file__).with_name("summarize_personal_vpn_field.py")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            paths = [root / name for name in ("client.apk", "server.apk", "relay.zip")]
            for index, path in enumerate(paths):
                path.write_bytes(bytes([index + 1]))
            value = prepared_template(paths, 35, 31)
            a, b = root / "a.json", root / "b.json"
            a.write_text(json.dumps(value), encoding="utf-8")
            b.write_text(json.dumps(value), encoding="utf-8")
            artifacts = ["--artifacts", *map(str, paths)]

            def cli(*args):
                return subprocess.run([sys.executable, str(script), *map(str, args)],
                                      capture_output=True, text=True, timeout=10)

            result = cli("--matrix", a, b, *artifacts)
            self.assertEqual(1, result.returncode, result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual("MATCH", report["local_artifact_bytes"])
            self.assertEqual(2, len(report["journals"]))
            self.assertNotIn(temp, result.stdout)
            for args in (("--matrix", a, b), ("--matrix", a, a, *artifacts),
                         ("--matrix", a, b, *artifacts, "--client-sdk", 35)):
                bad = cli(*args)
                self.assertEqual(2, bad.returncode)
                self.assertEqual("", bad.stdout)
            paths[2].write_bytes(b"changed")
            bad = cli("--matrix", a, b, *artifacts)
            self.assertEqual(2, bad.returncode)
            self.assertEqual("", bad.stdout)

    def test_journal_requires_nonempty_regular_file(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "empty.json"
            path.touch()
            with self.assertRaises(ValueError):
                load(path)
            with self.assertRaises((OSError, ValueError)):
                load(Path(temp))

    def test_file_bounds_and_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "journal.json"
            path.write_text(json.dumps(self.value), encoding="utf-8")
            self.assertEqual(self.value, load(path))
            for invalid in (b'{"schema":"one","schema":"two"}', b'\xff', b' ' * 65537):
                path.write_bytes(invalid)
                with self.assertRaises(ValueError):
                    load(path)

    def test_matrix_case_coverage_includes_every_named_case(self):
        actual = {key: self.value[key] for key in ARTIFACT_KEYS}
        result = summarize_matrix([self.value], actual)
        coverage = result["case_coverage"]
        self.assertEqual(set(CASES), set(coverage))
        for context, cases in CASES.items():
            self.assertEqual(set(cases), set(coverage[context]))
            for counts in coverage[context].values():
                self.assertEqual({"pass": 0, "fail": 0, "not_tested": 1}, counts)

    def test_matrix_case_coverage_preserves_conflicting_observations(self):
        a, b, c = (copy.deepcopy(self.value) for _ in range(3))
        a["observations"]["cgnat_relay"]["tcp"] = "pass"
        b["observations"]["cgnat_relay"]["tcp"] = "fail"
        actual = {key: a[key] for key in ARTIFACT_KEYS}
        report = summarize_matrix([a, b, c], actual)
        self.assertEqual({"pass": 1, "fail": 1, "not_tested": 1},
                         report["case_coverage"]["cgnat_relay"]["tcp"])
        self.assertEqual("FAIL", report["result"])
        self.assertFalse(report["release_ready"])

    def test_matrix_coverage_does_not_promote_complementary_journals(self):
        a, b = copy.deepcopy(self.value), copy.deepcopy(self.value)
        for index, context in enumerate(CASES):
            for case in CASES[context]:
                value = a if index % 2 == 0 else b
                value["observations"][context][case] = "pass"
        for value in (a, b):
            for case in RECOVERY:
                if value["observations"]["roaming"][case] == "pass":
                    value["recovery_ms"][case] = 100
            if value["observations"]["lifecycle"]["soak"] == "pass":
                value["soak_minutes"] = 60
        actual = {key: a[key] for key in ARTIFACT_KEYS}
        report = summarize_matrix([a, b], actual)
        for cases in report["case_coverage"].values():
            for counts in cases.values():
                self.assertEqual({"pass": 1, "fail": 0, "not_tested": 1}, counts)
        self.assertEqual("INCOMPLETE", report["result"])
        self.assertFalse(report["independent_devices_verified"])
        self.assertFalse(report["release_ready"])

    def test_matrix_coverage_counts_sum_to_number_of_journals(self):
        actual = {key: self.value[key] for key in ARTIFACT_KEYS}
        report = summarize_matrix([self.value] * 16, actual)
        for cases in report["case_coverage"].values():
            for counts in cases.values():
                self.assertEqual(set(STATUSES), set(counts))
                self.assertEqual(16, sum(counts.values()))

    def test_distinct_paths_reject_same_file_and_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            a, b = root / "a.json", root / "b.json"
            a.write_text(json.dumps(self.value), encoding="utf-8")
            b.write_text(json.dumps(self.value), encoding="utf-8")
            distinct_journal_paths([a, b])
            for paths in ([a, a], [a, root], [], [a] * 17):
                with self.assertRaises(ValueError):
                    distinct_journal_paths(paths)

    def test_distinct_paths_reject_hardlink_alias(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            a, alias = root / "a.json", root / "alias.json"
            a.write_text(json.dumps(self.value), encoding="utf-8")
            try:
                os.link(a, alias)
            except (OSError, NotImplementedError):
                self.skipTest("hardlinks unavailable")
            with self.assertRaises(ValueError):
                distinct_journal_paths([a, alias])

    def test_distinct_paths_reject_symlink_alias(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            a, alias = root / "a.json", root / "alias.json"
            a.write_text(json.dumps(self.value), encoding="utf-8")
            try:
                alias.symlink_to(a)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable")
            with self.assertRaises(ValueError):
                distinct_journal_paths([a, alias])

    def test_matrix_cli_rejects_duplicate_inode_without_report(self):
        script = Path(__file__).with_name("summarize_personal_vpn_field.py")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            paths = [root / name for name in ("client.apk", "server.apk", "relay.zip")]
            for index, path in enumerate(paths):
                path.write_bytes(bytes([index + 1]))
            a, alias = root / "a.json", root / "alias.json"
            a.write_text(json.dumps(prepared_template(paths, 35, 31)), encoding="utf-8")
            try:
                os.link(a, alias)
            except (OSError, NotImplementedError):
                self.skipTest("hardlinks unavailable")
            result = subprocess.run(
                [sys.executable, str(script), "--matrix", str(a), str(alias),
                 "--artifacts", *map(str, paths)],
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(2, result.returncode)
            self.assertEqual("", result.stdout)
            self.assertNotIn(temp, result.stderr)


if __name__ == "__main__":
    unittest.main()

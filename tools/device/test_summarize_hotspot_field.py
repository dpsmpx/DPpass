import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import summarize_hotspot_field as field


class HotspotFieldTest(unittest.TestCase):
    def journal(self):
        value = field.template()
        value["candidate_sha256"] = "a" * 64
        value["android_sdk"] = 35
        return value

    def test_incomplete_is_not_success(self):
        report = field.summarize(self.journal())
        self.assertIn("INCOMPLETE", report)
        self.assertIn("vpn_wifi/udp", report)
        self.assertIn("local_mobile/unsupported_protocol_blocked", report)

    def test_fail_has_precedence_over_missing(self):
        value = self.journal()
        value["observations"]["vpn_mobile"]["executor_failure_no_leak"] = "fail"
        report = field.summarize(value)
        self.assertIn("Итог наблюдений: FAIL", report)
        self.assertIn("vpn_mobile/executor_failure_no_leak", report)

    def test_all_pass_does_not_authorize_activation(self):
        value = self.journal()
        for row in value["observations"].values():
            for case in row:
                row[case] = "pass"
        report = field.summarize(value)
        self.assertIn("Итог наблюдений: ALL_REPORTED_PASS", report)
        self.assertIn("не разрешает включение режима", report)

    def test_contexts_cannot_substitute_for_each_other(self):
        value = self.journal()
        value["observations"]["vpn_wifi"] = value["observations"]["local_wifi"]
        with self.assertRaises(ValueError):
            field.validate(value)

    def test_wrong_version_digest_sdk_and_status(self):
        for key, invalid in (("schema", "v2"), ("candidate_sha256", "wrong"),
                             ("android_sdk", True), ("android_sdk", 25)):
            with self.subTest(key=key):
                value = self.journal()
                value[key] = invalid
                with self.assertRaises(ValueError):
                    field.validate(value)
        value = self.journal()
        value["observations"]["vpn_wifi"]["tcp"] = 1
        with self.assertRaises(ValueError):
            field.validate(value)

    def test_private_or_unknown_fields_rejected(self):
        value = self.journal()
        value["ssid"] = "private"
        with self.assertRaises(ValueError):
            field.validate(value)
        value = self.journal()
        value["observations"]["vpn_wifi"]["unknown"] = "pass"
        with self.assertRaises(ValueError):
            field.validate(value)

    def test_candidate_preparation_and_binding(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "candidate.apk"
            apk.write_bytes(b"synthetic APK bytes, not a package")
            value = field.prepared_template(apk, 35)
            self.assertEqual(hashlib.sha256(apk.read_bytes()).hexdigest(), value["candidate_sha256"])
            self.assertTrue(all(status == "not_tested"
                                for row in value["observations"].values() for status in row.values()))
            field.check_candidate(value, apk, 35)
            self.assertIn("Локальный файл APK: MATCH", field.summarize(value, candidate_checked=True))
            self.assertIn("Локальный файл APK: NOT_CHECKED", field.summarize(value))
            with self.assertRaises(ValueError):
                field.check_candidate(value, apk, 34)
            apk.write_bytes(b"another build")
            with self.assertRaises(ValueError):
                field.check_candidate(value, apk)
            for invalid in (Path(tmp), apk):
                if invalid == apk:
                    apk.write_bytes(b"")
                with self.assertRaises(ValueError):
                    field.prepared_template(invalid, 35)

    def test_candidate_cli_never_prints_a_report_on_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "candidate.apk"
            apk.write_bytes(b"fixture")
            script = Path(field.__file__)
            def run(*args):
                return subprocess.run([sys.executable, str(script), *map(str, args)],
                                      capture_output=True, text=True, timeout=10)
            legacy = run("--template")
            self.assertEqual(0, legacy.returncode)
            self.assertEqual(field.template(), json.loads(legacy.stdout))
            created = run("--template", "--apk", apk, "--sdk", 35)
            self.assertEqual(0, created.returncode, created.stderr)
            journal = Path(tmp) / "journal.json"
            journal.write_text(created.stdout, encoding="utf-8")
            unverified = run("--journal", journal)
            self.assertEqual(0, unverified.returncode)
            self.assertIn("NOT_CHECKED", unverified.stdout)
            checked = run("--journal", journal, "--apk", apk, "--sdk", 35)
            self.assertEqual(0, checked.returncode, checked.stderr)
            self.assertIn("Локальный файл APK: MATCH", checked.stdout)
            self.assertIn("Указанный SDK: MATCH", checked.stdout)
            self.assertIn("INCOMPLETE", checked.stdout)
            for args in (("--template", "--apk", apk), ("--template", "--sdk", 35),
                         ("--journal", journal, "--sdk", 35),
                         ("--journal", journal, "--apk", apk, "--sdk", 34)):
                bad = run(*args)
                self.assertEqual(2, bad.returncode)
                self.assertEqual("", bad.stdout)
            apk.write_bytes(b"changed")
            bad = run("--journal", journal, "--apk", apk)
            self.assertEqual(2, bad.returncode)
            self.assertEqual("", bad.stdout)

    def test_matrix_never_combines_partial_journals(self):
        a, b = self.journal(), self.journal()
        b["android_sdk"] = 36
        for index, context in enumerate(field.CONTEXTS):
            row = (a if index % 2 == 0 else b)["observations"][context]
            for case in row:
                row[case] = "pass"
        report, result = field.summarize_matrix([a, b], "a" * 64)
        self.assertEqual("INCOMPLETE", result)
        self.assertIn("| 1 | 35 |", report)
        self.assertIn("| 2 | 36 |", report)
        self.assertIn("не объединяются", report)
        b["observations"]["vpn_wifi"]["tcp"] = "fail"
        report, result = field.summarize_matrix([a, b], "a" * 64)
        self.assertEqual("FAIL", result)
        self.assertIn("vpn_wifi — FAIL: tcp", report)
        with self.assertRaises(ValueError):
            field.summarize_matrix([a, b], "b" * 64)
        with self.assertRaises(ValueError):
            field.summarize_matrix([a] * (field.MAX_JOURNALS + 1), "a" * 64)

    def test_matrix_all_pass_is_not_activation(self):
        value = self.journal()
        for row in value["observations"].values():
            for case in row:
                row[case] = "pass"
        report, result = field.summarize_matrix([value, value], "a" * 64)
        self.assertEqual("ALL_REPORTED_PASS", result)
        self.assertIn("число независимых устройств не подтверждено", report)
        self.assertIn("не разрешает включение режима", report)

    def test_matrix_cli_identity_and_completion(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            apk = root / "candidate.apk"
            apk.write_bytes(b"fixture")
            a, b = root / "a.json", root / "b.json"
            value = field.prepared_template(apk, 35)
            a.write_text(json.dumps(value), encoding="utf-8")
            value["android_sdk"] = 36
            b.write_text(json.dumps(value), encoding="utf-8")

            def run(*args):
                return subprocess.run([sys.executable, str(Path(field.__file__)), *map(str, args)],
                                      capture_output=True, text=True, timeout=10)

            report = run("--matrix", a, b, "--apk", apk)
            self.assertEqual(0, report.returncode, report.stderr)
            self.assertIn("INCOMPLETE", report.stdout)
            self.assertEqual(1, run("--matrix", a, b, "--apk", apk, "--require-complete").returncode)
            self.assertEqual(1, run("--journal", a, "--require-complete").returncode)
            for args in (("--matrix", a, b), ("--matrix", a, a, "--apk", apk),
                         ("--matrix", a, b, "--apk", apk, "--sdk", 35)):
                bad = run(*args)
                self.assertEqual(2, bad.returncode)
                self.assertEqual("", bad.stdout)
            value["candidate_sha256"] = "a" * 64
            b.write_text(json.dumps(value), encoding="utf-8")
            bad = run("--matrix", a, b, "--apk", apk)
            self.assertEqual(2, bad.returncode)
            self.assertEqual("", bad.stdout)

    def test_journal_requires_nonempty_regular_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "empty.json"
            path.touch()
            with self.assertRaises(ValueError):
                field.load(path)
            with self.assertRaises((OSError, ValueError)):
                field.load(Path(tmp))

    def test_bounded_strict_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "journal.json"
            path.write_text(json.dumps(self.journal()), encoding="utf-8")
            self.assertEqual(self.journal(), field.load(path))
            for raw in (b" " * (field.LIMIT + 1), b"\xff", b'{"schema":1,"schema":2}'):
                path.write_bytes(raw)
                with self.assertRaises(ValueError):
                    field.load(path)


if __name__ == "__main__":
    unittest.main()

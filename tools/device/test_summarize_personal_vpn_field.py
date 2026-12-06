import json
import tempfile
import unittest
from pathlib import Path

from summarize_personal_vpn_field import CASES, RECOVERY, load, summarize, template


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

    def test_file_bounds_and_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "journal.json"
            path.write_text(json.dumps(self.value), encoding="utf-8")
            self.assertEqual(self.value, load(path))
            for invalid in (b'{"schema":"one","schema":"two"}', b'\xff', b' ' * 65537):
                path.write_bytes(invalid)
                with self.assertRaises(ValueError):
                    load(path)


if __name__ == "__main__":
    unittest.main()

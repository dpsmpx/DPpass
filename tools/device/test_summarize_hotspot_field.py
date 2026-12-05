import json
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

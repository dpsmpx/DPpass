import contextlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import check_build_telemetry as telemetry


class BuildTelemetryTest(unittest.TestCase):
    def test_reads_missing_implicit_and_explicit_consent(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "analytics.settings"
            self.assertIsNone(telemetry.analytics_opt_in(path))
            for content, expected in (("{}", False), ('{"hasOptedIn":false}', False), ('{"hasOptedIn":true}', True)):
                path.write_text(content, encoding="utf-8")
                self.assertIs(telemetry.analytics_opt_in(path), expected)

    def test_rejects_ambiguous_malformed_or_oversized_settings(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "analytics.settings"
            invalid = (
                b"[]",
                b"null",
                b"{",
                b'{"hasOptedIn":"false"}',
                b'{"hasOptedIn":null}',
                b'{"hasOptedIn":true,"hasOptedIn":false}',
                b'{"extra":NaN}',
                '{"hasOptedIn":false}'.encode("utf-16"),
                b" " * (telemetry.MAX_ANALYTICS_BYTES + 1),
            )
            for raw in invalid:
                with self.subTest(raw=raw[:64]):
                    path.write_bytes(raw)
                    with self.assertRaises(ValueError):
                        telemetry.analytics_opt_in(path)
            with self.assertRaises(ValueError):
                telemetry.analytics_opt_in(Path(directory))

    def test_cli_reports_failure_and_omits_contents(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "analytics.settings"
            for data in ('["synthetic private value"]', '{"hasOptedIn":true}'):
                path.write_text(data, encoding="utf-8")
                output = io.StringIO()
                with patch.object(telemetry, "android_settings", return_value=path), contextlib.redirect_stdout(output):
                    self.assertEqual(telemetry.main(), 1)
                self.assertIn("✗", output.getvalue())
                self.assertNotIn("synthetic private value", output.getvalue())


if __name__ == "__main__":
    unittest.main()

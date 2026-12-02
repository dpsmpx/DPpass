import contextlib
import io
from pathlib import Path
import tempfile
import unittest

import summarize_root_socket as v
from summarize_server_auto import CURRENT_SESSION, EXPORT_TITLE, ROTATION_BOUNDARY


def event(**changes):
    fields = dict(network="MOBILE", generation=1, family=4, transport="TLS", method="pass",
                  delivered=3, first_reply_timeout=1, model_present="true")
    fields.update(changes)
    return "2026-11-29T10:00:00Z INFO app root_socket_observations " + " ".join(
        f"{key}={value}" for key, value in fields.items())


class SummaryTests(unittest.TestCase):
    def test_comparison_uses_only_observed_outcomes(self):
        totals, notes = v.parse_log("\n".join([event(), event(method="split", delivered=1,
                                                              first_reply_timeout=3)]))
        output = v.render(totals, notes)
        self.assertIn("3/4 (75.0%) | 1 | 1/4 (25.0%) | 3 | -50.0 | 1 / 1", output)
        self.assertIn("не подтверждение содержимого", output)

    def test_context_and_model_presence_are_separate(self):
        rows = [event(), event(network="WIFI"), event(family=6), event(transport="HTTP"),
                event(model_present="false"), event(method="split")]
        totals, _ = v.parse_log("\n".join(rows))
        self.assertEqual(len(totals), 6)
        self.assertIn("IPv6", v.render(totals))
        self.assertIn("нет | 3/4", v.render(totals))

    def test_missing_comparison_not_zero(self):
        totals, _ = v.parse_log(event())
        self.assertIn("3/4 (75.0%) | 1 | — | — | — | 1 / —", v.render(totals))

    def test_rotation_and_previous_session_excluded(self):
        log = "\n".join([EXPORT_TITLE, event(), CURRENT_SESSION, event(),
                         ROTATION_BOUNDARY, event(), event()])
        totals, notes = v.parse_log(log)
        self.assertEqual(list(totals.values()), [[6, 2, 2]])
        self.assertEqual(len(notes), 1)

    def test_explicit_session_start_excludes_partial_previous_run(self):
        start = "2026-11-29T10:00:00Z INFO app session_start version=0.8.3"
        totals, notes = v.parse_log("\n".join((event(delivered=1, first_reply_timeout=7),
                                               start, event(), event(method="split"))))
        self.assertEqual(len(totals), 2)
        self.assertTrue(all(values == [3, 1, 1] for values in totals.values()))
        self.assertIn("строки до начала выбранного сеанса исключены", notes)

    def test_multiple_generations_keep_counts_without_exporting_ids(self):
        totals, _ = v.parse_log("\n".join([event(generation=123456), event(generation=123457)]))
        self.assertEqual(list(totals.values()), [[6, 2, 2]])
        self.assertNotIn("123456", v.render(totals))

    def test_rejects_invalid_events_without_echoing_data(self):
        bad = [event(method="secret"), event(network="unknown"), event(family=5),
               event(transport="QUIC"), event(generation=0), event(generation="01"),
               event(delivered=64, first_reply_timeout=1), event(delivered=0, first_reply_timeout=0),
               event(model_present="1"), event() + " method=pass", event() + " address=secret",
               event().replace(" INFO ", " WARNING "), event().replace(" delivered=3", "")]
        for line in bad:
            with self.subTest(line=line), self.assertRaisesRegex(ValueError, "^некорректное событие ROOT Socket, строка 1$"):
                v.parse_log(line)

    def test_cli_bounds_and_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "log.txt"
            for raw, expected in [(b"unrelated", 1), (b"\xff", 2), (b"x" * (v.MAX_INPUT + 1), 2),
                                  (event().encode("utf-8"), 0)]:
                file.write_bytes(raw)
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(expected, v.main([str(file)]))


if __name__ == "__main__":
    unittest.main()

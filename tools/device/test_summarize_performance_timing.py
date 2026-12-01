import contextlib
import io
from pathlib import Path
import tempfile
import unittest

import summarize_performance_timing as v
from summarize_server_auto import CURRENT_SESSION, EXPORT_TITLE, ROTATION_BOUNDARY


def event(name, fields):
    return f"2026-11-30T04:00:00Z INFO app {name} {fields}"


def startup(phase="ACTIVITY_SHELL", elapsed=10, restore="null"):
    return event("startup_phase", f"phase={phase} elapsed_ms={elapsed} restore_requested={restore}")


def ready(mode="SUBSCRIPTION", elapsed=100):
    return event("connection_ready_timing", f"mode={mode} elapsed_ms={elapsed}")


def downstream(mode="SUBSCRIPTION", elapsed=200, ready_ms=100, after=100):
    return event("connection_downstream_timing",
                 f"mode={mode} elapsed_ms={elapsed} ready_ms={ready_ms} after_ready_ms={after}")


class TimingTests(unittest.TestCase):
    def test_median_and_distinct_modes(self):
        samples, notes = v.parse_log("\n".join([ready(elapsed=100), ready(elapsed=101),
                                               ready("LOCAL_VPN", 500), downstream()]))
        report = v.render(samples, notes)
        self.assertIn("| SUBSCRIPTION | ready | 2 | 100 | 100.5 | 101 |", report)
        self.assertIn("| LOCAL_VPN | ready | 1 | 500 | 500 | 500 |", report)
        self.assertIn("| SUBSCRIPTION | after_ready | 1 | 100 | 100 | 100 |", report)
        self.assertIn("| LOCAL_VPN | downstream | — | — | — | — |", report)

    def test_restore_skip_is_separate_from_requested(self):
        samples, _ = v.parse_log("\n".join([startup("ACTIVITY_RESTORE", 500, "true"),
                                           startup("ACTIVITY_RESTORE", 0, "false"), startup()]))
        report = v.render(samples)
        self.assertIn("| ACTIVITY_RESTORE | да | 1 | 500 | 500 | 500 |", report)
        self.assertIn("| ACTIVITY_RESTORE | нет | 1 | 0 | 0 | 0 |", report)
        self.assertIn("Вложенные этапы запуска не суммируются", report)

    def test_root_ready_only(self):
        samples, _ = v.parse_log(ready("ROOT_SOCKET_AUTO"))
        report = v.render(samples)
        self.assertIn("| ROOT_SOCKET_AUTO | ready", report)
        self.assertNotIn("| ROOT_SOCKET_AUTO | downstream", report)

    def test_no_fabricated_ready_from_downstream(self):
        samples, _ = v.parse_log(downstream())
        report = v.render(samples)
        self.assertIn("| SUBSCRIPTION | ready | — | — | — | — |", report)
        self.assertIn("доля успешных подключений не вычисляется", report)

    def test_rotation_and_duplicates(self):
        log = "\n".join([EXPORT_TITLE, startup(), CURRENT_SESSION, startup(),
                         ROTATION_BOUNDARY, startup(elapsed=20), startup(elapsed=20)])
        samples, notes = v.parse_log(log)
        self.assertEqual(list(samples.values()), [[20, 20]])
        self.assertEqual(len(notes), 1)

    def test_invalid_events(self):
        invalid = [startup("UNKNOWN"), startup(elapsed=-1), startup(elapsed=3_600_001),
                   startup(restore="false"), startup("ACTIVITY_RESTORE"), ready("UNKNOWN"),
                   downstream("ROOT_PACKET"), downstream(after=101), ready() + " mode=RELAY",
                   ready() + " profile=private", ready().replace(" INFO ", " WARNING ")]
        for line in invalid:
            with self.subTest(line=line), self.assertRaisesRegex(ValueError, "^некорректное измерение времени, строка 1$"):
                v.parse_log(line)

    def test_activation_phases_and_outcomes(self):
        prefix = "2026-11-30T04:00:00Z INFO core activation_timing "
        samples, _ = v.parse_log("\n".join([
            prefix + "phase=TOTAL elapsed_ms=123 outcome=ACTIVATED",
            prefix + "phase=TOTAL elapsed_ms=7 outcome=REJECTED",
            prefix + "phase=WAIT_LOCK elapsed_ms=0 outcome=RETURNED",
            prefix + "phase=COMPILE elapsed_ms=3 outcome=RETURNED"]))
        report = v.render(samples)
        self.assertIn("| TOTAL | ACTIVATED | 1 | 123 | 123 | 123 |", report)
        self.assertIn("| TOTAL | REJECTED | 1 | 7 | 7 | 7 |", report)
        self.assertIn("| WAIT_LOCK | RETURNED | 1 | 0 | 0 | 0 |", report)
        for fields in ["phase=TOTAL elapsed_ms=3 outcome=RETURNED",
                       "phase=COMPILE elapsed_ms=3 outcome=ACTIVATED",
                       "phase=UNKNOWN elapsed_ms=3 outcome=RETURNED",
                       "phase=TOTAL elapsed_ms=-1 outcome=REJECTED"]:
            with self.assertRaises(ValueError):
                v.parse_log(prefix + fields)

    def test_first_frame_metrics_are_separate(self):
        samples, _ = v.parse_log("\n".join([
            startup("APPLICATION_CREATE", 15),
            startup("ACTIVITY_FIRST_FRAME_CALLBACK", 50),
            startup("ACTIVITY_FIRST_FRAME_DURATION", 16),
            startup("PROCESS_FIRST_ACTIVITY_FRAME_CALLBACK", 140)]))
        report = v.render(samples)
        self.assertIn("| ACTIVITY_FIRST_FRAME_CALLBACK | — | 1 | 50 | 50 | 50 |", report)
        self.assertIn("| ACTIVITY_FIRST_FRAME_DURATION | — | 1 | 16 | 16 | 16 |", report)
        self.assertIn("| PROCESS_FIRST_ACTIVITY_FRAME_CALLBACK | — | 1 | 140 | 140 | 140 |", report)
        self.assertIn("не доказывает холодный запуск", report)

    def test_comparison_exact_metrics_and_missing_baseline(self):
        base = v.parse_log("\n".join([ready(elapsed=100), ready(elapsed=200),
                                     startup("ACTIVITY_RESTORE", 20, "true")]))
        candidate = v.parse_log("\n".join([ready(elapsed=120), ready("LOCAL_VPN", 40),
                                          startup("ACTIVITY_RESTORE", 0, "false")]))
        report = v.render_comparison([base, candidate, ({}, ("fixture limitation",))])
        self.assertIn("| 2 | connection | SUBSCRIPTION | ready | 1 | 120 | 120 | 120 | -30 |", report)
        self.assertIn("| 2 | connection | LOCAL_VPN | ready | 1 | 40 | 40 | 40 | — |", report)
        self.assertIn("| 1 | connection | LOCAL_VPN | ready | — | — | — | — | — |", report)
        self.assertIn("| 2 | startup | ACTIVITY_RESTORE | false | 1 | 0 | 0 | 0 | — |", report)
        self.assertIn("Серия #3: нет записанных измерений", report)
        self.assertIn("fixture limitation", report)
        self.assertNotIn("ROOT_PACKET | downstream", report)
        for invalid in ([], [base], [base] * (v.MAX_LOGS + 1)):
            with self.assertRaises(ValueError):
                v.render_comparison(invalid)

    def test_comparison_cli_and_distinct_paths(self):
        with tempfile.TemporaryDirectory() as folder:
            first = Path(folder) / "baseline.txt"
            second = Path(folder) / "candidate.txt"
            first.write_text(ready(elapsed=100), encoding="utf-8")
            second.write_text(ready(elapsed=130), encoding="utf-8")
            for paths, code in (([first, second], 0), ([first, first], 2)):
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(code, v.main(["--compare-baseline", *map(str, paths)]))
                if code == 0:
                    self.assertIn("| +30 |", out.getvalue())
                    self.assertNotIn(str(first), out.getvalue())
            second.write_text("no events", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(0, v.main(["--compare-baseline", str(first), str(second)]))

    def test_bounds_and_cli(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "log.txt"
            for data, expected in [(b"x", 1), (b"\xff", 2), (b"x" * (v.MAX_INPUT + 1), 2),
                                   (startup().encode("utf-8"), 0)]:
                path.write_bytes(data)
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(v.main([str(path)]), expected)


if __name__ == "__main__":
    unittest.main()

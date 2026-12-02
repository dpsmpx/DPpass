import json
from pathlib import Path
import tempfile
import unittest

import summarize_device_resources as v


def series(scenario="idle", sdk=35, pss=1024):
    return {"format": "dppass_device_resources_v1", "scenario_user_label": scenario,
            "scenario_verified": False, "android_sdk": sdk, "interval_seconds": 300,
            "samples": [
                {"elapsed_ms": 1000, "pss_kib": pss, "rss_kib": 2048, "swap_pss_kib": 0,
                 "battery_level": 80, "battery_scale": 100, "external_power": False,
                 "device_charge_uah": 4000000},
                {"elapsed_ms": 301000, "pss_kib": pss, "rss_kib": 2048, "swap_pss_kib": 0,
                 "battery_level": 79, "battery_scale": 100, "external_power": False,
                 "device_charge_uah": 3950000}],
            "pss_kib": {"min": pss, "median": pss, "max": pss},
            "battery_attribution": "whole_device_only", "physical_network_acceptance": "not_measured",
            "process_restart": "not_observed_at_sample_boundaries"}


def modern_series():
    data = series()
    data["format"] = "dppass_device_resources_v2"
    data["cpu_attribution"] = "main_process_interval_one_core_100_percent"
    data["process_restart"] = "pid_and_start_time_checked"
    data["samples"][0]["cpu_percent"] = None
    data["samples"][1]["cpu_percent"] = 150.25
    return data


def thermal_series():
    data = modern_series()
    data["format"] = "dppass_device_resources_v3"
    data["thermal_attribution"] = "whole_device_sampled_only"
    data["samples"][0].update(battery_temperature_deci_c=320, thermal_status=0)
    data["samples"][1].update(battery_temperature_deci_c=380, thermal_status=3)
    return data


def bound_series(digest="a" * 64):
    data = thermal_series()
    data.update(format="dppass_device_resources_v4", apk_sha256=digest,
                apk_identity="matched_at_series_boundaries")
    return data


class SummaryTests(unittest.TestCase):
    def test_coverage_distinguishes_missing_wrong_build_and_duplicate(self):
        first = bound_series()
        second = bound_series()
        second["samples"][1]["cpu_percent"] = 12
        other = bound_series("b" * 64)
        other["scenario_user_label"] = "subscription"
        unknown = thermal_series()
        unknown["scenario_user_label"] = "local-vpn"
        wrong_sdk = bound_series()
        wrong_sdk["android_sdk"] = 34
        rows = [first, first, second, other, unknown, wrong_sdk]
        matrix = v.coverage_matrix(rows, "a" * 64, 35)
        self.assertEqual(4, matrix["idle"]["supplied"])
        self.assertEqual(3, matrix["idle"]["matching"])
        self.assertEqual(1, matrix["idle"]["duplicate"])
        self.assertEqual(2, matrix["idle"]["memory"])
        self.assertEqual(1, matrix["subscription"]["supplied"])
        self.assertEqual(0, matrix["subscription"]["matching"])
        self.assertEqual(0, matrix["local-vpn"]["matching"])
        self.assertEqual(0, matrix["root-socket"]["supplied"])
        report = v.render(rows, coverage=("a" * 64, 35, 300, 2))
        self.assertIn("| root-packet | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |", report)
        self.assertIn("not performance thresholds", report)

    def test_coverage_short_and_optional_metrics(self):
        short = bound_series()
        short["samples"][1]["elapsed_ms"] = 2000
        partial = bound_series()
        partial["samples"][1].update(cpu_percent=None, thermal_status=None,
                                     external_power=True)
        complete = bound_series()
        matrix = v.coverage_matrix([short, partial, complete], "a" * 64, 35)
        row = matrix["idle"]
        self.assertEqual(1, row["short"])
        self.assertEqual(2, row["memory"])
        self.assertEqual(1, row["cpu"])
        self.assertEqual(1, row["battery"])
        self.assertEqual(1, row["thermal"])

    def test_coverage_validates_target_and_explicit_thresholds(self):
        for digest, sdk, seconds, repeats in [
                ("bad", 35, 300, 2), ("a" * 64, 25, 300, 2),
                ("a" * 64, 35, 0, 2), ("a" * 64, 35, 3601, 2),
                ("a" * 64, 35, 300, 0), ("a" * 64, 35, 300, 21)]:
            with self.assertRaises(ValueError):
                v.coverage_matrix([bound_series()], digest, sdk, seconds, repeats)
        report = v.render([bound_series()], coverage=("a" * 64, 35, 301, 3))
        self.assertIn("| idle | 1 | 1 | 0 | 1 | 0 | 0 | 0 | 0 | 3 |", report)
        self.assertNotIn("Resource evidence coverage", v.render([bound_series()]))

    def test_candidate_groups_separate_builds_and_unbound_runs(self):
        data = [bound_series(), bound_series(), bound_series("b" * 64), thermal_series()]
        groups = v.grouped_summaries([v.summarize(v.validate(row)) for row in data])
        self.assertEqual([2, 1, 1], [row["runs"] for row in groups])
        self.assertEqual(["a" * 64, "b" * 64, None], [row["apk_sha256"] for row in groups])
        report = v.render(data, group_scenarios=True)
        self.assertIn("Candidate identity", report)
        self.assertIn("a" * 64, report)
        self.assertIn("b" * 64, report)
        self.assertIn("unknown", report)
        self.assertIn("Device thermal context", report)

    def test_invalid_candidate_identity_rejected(self):
        for key, value in [("apk_sha256", "bad"), ("apk_sha256", None),
                           ("apk_identity", "verified_signature")]:
            data = bound_series()
            data[key] = value
            with self.assertRaises(ValueError):
                v.validate(data)
        data = thermal_series()
        data["apk_sha256"] = "a" * 64
        with self.assertRaises(ValueError):
            v.validate(data)

    def test_thermal_context_and_missing_coverage(self):
        data = thermal_series()
        row = v.summarize(v.validate(data))
        self.assertEqual(32, row["temperature_min"])
        self.assertEqual(35, row["temperature_median"])
        self.assertEqual(38, row["temperature_max"])
        self.assertEqual(3, row["thermal_max"])
        self.assertEqual(1, row["thermal_elevated"])
        self.assertIn("32.0 / 35.0 / 38.0 | 2 / 2 | 3 | 2 / 2 | 1 / 2", v.render([data]))
        data["samples"][1].update(battery_temperature_deci_c=None, thermal_status=None)
        self.assertIn("32.0 / 32.0 / 32.0 | 1 / 2 | 0 | 1 / 2 | 0 / 1", v.render([data]))
        self.assertIn("— | 0 / 2 | — | 0 / 2 | —", v.render([data, modern_series(), series()]))
        self.assertNotIn("Device thermal context", v.render([modern_series()]))

    def test_invalid_thermal_fields_and_schema(self):
        for key, value in (("battery_temperature_deci_c", True), ("battery_temperature_deci_c", 1001),
                           ("battery_temperature_deci_c", -401), ("thermal_status", 7),
                           ("thermal_status", -1), ("thermal_status", 1.0)):
            data = thermal_series()
            data["samples"][0][key] = value
            with self.assertRaises(ValueError):
                v.validate(data)
        data = thermal_series()
        data["android_sdk"] = 28
        with self.assertRaises(ValueError):
            v.validate(data)
        for row in data["samples"]:
            row["thermal_status"] = None
        v.validate(data)
        del data["thermal_attribution"]
        with self.assertRaises(ValueError):
            v.validate(data)

    def test_cpu_summary_and_legacy_series(self):
        data = modern_series()
        result = v.summarize(v.validate(data))
        self.assertEqual(150.25, result["cpu_median"])
        self.assertEqual(150.25, result["cpu_max"])
        self.assertIn("150.25 / 150.25", v.render([data, series()]))
        self.assertIsNone(v.summarize(v.validate(series()))["cpu_median"])
        data["samples"][1]["cpu_percent"] = None
        self.assertIsNone(v.summarize(v.validate(data))["cpu_max"])
        data["samples"][1]["cpu_percent"] = 0
        self.assertEqual(0, v.summarize(v.validate(data))["cpu_median"])

    def test_weighted_cpu_uses_observed_intervals_and_reports_coverage(self):
        data = modern_series()
        data["samples"][1]["cpu_percent"] = 100
        extra = dict(data["samples"][1], elapsed_ms=901000, cpu_percent=10)
        data["samples"].append(extra)
        result = v.summarize(v.validate(data))
        self.assertEqual(55, result["cpu_median"])
        self.assertEqual(40, result["cpu_weighted"])
        self.assertEqual(2, result["cpu_available"])
        self.assertEqual(2, result["cpu_expected"])
        self.assertEqual(600, result["cadence_max_s"])
        self.assertIn("40.00 | 2 / 2 | 600.0", v.render([data]))
        self.assertIn("-110.25 |", v.render([modern_series(), data], True))
        extra["cpu_percent"] = None
        result = v.summarize(v.validate(data))
        self.assertIsNone(result["cpu_weighted"])
        self.assertEqual(1, result["cpu_available"])
        self.assertEqual(2, result["cpu_expected"])
        self.assertIn("— | 1 / 2", v.render([data]))
        self.assertIn("CPU weighted Δ", v.render([series(), data], True))

    def test_invalid_cpu_contract(self):
        for value in (True, -1, 100001, float("nan"), float("inf"), "50"):
            data = modern_series()
            data["samples"][1]["cpu_percent"] = value
            with self.assertRaises(ValueError):
                v.validate(data)
        data = modern_series()
        data["samples"][0]["cpu_percent"] = 0
        with self.assertRaises(ValueError):
            v.validate(data)
        data = modern_series()
        del data["cpu_attribution"]
        with self.assertRaises(ValueError):
            v.validate(data)


    def test_summary_and_baseline(self):
        data = series()
        row = v.summarize(v.validate(data))
        self.assertEqual(300, row["seconds"])
        self.assertEqual(-1, row["level_change_pp"])
        self.assertEqual(-50, row["charge_change_mah"])
        report = v.render([data, series("local-vpn", pss=2048)], True)
        self.assertIn("+1.00 |", report)
        self.assertIn("not app consumption", report)
        self.assertIn("Network acceptance is not measured", report)

    def test_baseline_sdk_mismatch(self):
        with self.assertRaises(ValueError):
            v.render([series(), series(sdk=34)], True)
        self.assertIn("34", v.render([series(), series(sdk=34)]))

    def test_powered_unknown_short_and_scale_change_suppress_battery(self):
        for key, value in [("external_power", True), ("external_power", None),
                           ("elapsed_ms", 2000), ("battery_scale", 200)]:
            data = series()
            data["samples"][1][key] = value
            result = v.summarize(v.validate(data))
            self.assertIsNone(result["charge_change_mah"])
            self.assertIsNone(result["level_change_pp"])

    def test_missing_optional_metrics_not_zero(self):
        data = series()
        data["samples"][1]["rss_kib"] = None
        data["samples"][1]["device_charge_uah"] = 0
        result = v.summarize(v.validate(data))
        self.assertIsNone(result["rss_median"])
        self.assertIsNone(result["charge_change_mah"])
        self.assertEqual(0, result["swap_median"])

    def test_invalid_metadata_rejected(self):
        for key, value in [("scenario_verified", True), ("scenario_user_label", "| injected"),
                           ("physical_network_acceptance", "PASS"), ("android_sdk", True),
                           ("interval_seconds", 301)]:
            data = series()
            data[key] = value
            with self.assertRaises(ValueError):
                v.validate(data)

    def test_inconsistent_summary_and_timestamps(self):
        for key, value in [("elapsed_ms", 1000), ("pss_kib", 1), ("external_power", 0),
                           ("battery_level", 101), ("rss_kib", -1)]:
            data = series()
            data["samples"][1][key] = value
            with self.assertRaises(ValueError):
                v.validate(data)
        data = series()
        data["pss_kib"]["median"] = True
        with self.assertRaises(ValueError):
            v.validate(data)

    def test_bounded_files_duplicate_keys_and_valid_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            path.write_text(json.dumps(series()), encoding="utf-8")
            self.assertEqual(series(), v.read_series(path))
            path.write_text('{"format":"a","format":"b"}', encoding="utf-8")
            with self.assertRaises(ValueError):
                v.read_series(path)
            path.write_bytes(b"x" * (v.MAX_BYTES + 1))
            with self.assertRaises(ValueError):
                v.read_series(path)

    def test_group_repeats_are_not_pooled_or_mixed_by_sdk(self):
        first = series(pss=1024)
        second = series(pss=3072)
        second["samples"].extend([
            dict(second["samples"][-1], elapsed_ms=601000),
            dict(second["samples"][-1], elapsed_ms=901000)])
        third = series(sdk=34, pss=8192)
        fourth = series("subscription", pss=4096)
        rows = [v.summarize(v.validate(item)) for item in (first, second, third, fourth)]
        groups = v.grouped_summaries(rows)
        self.assertEqual(3, len(groups))
        self.assertEqual((2, 1024, 2048, 3072), groups[0]["pss"])
        self.assertEqual((2, 300, 600, 900), groups[0]["seconds"])
        self.assertEqual(34, groups[1]["sdk"])
        self.assertEqual("subscription", groups[2]["scenario"])
        report = v.render([first, second, third, fourth], group_scenarios=True)
        self.assertIn("1.00 / 2.00 / 3.00", report)
        self.assertIn("Repeat series by scenario and SDK", report)
        self.assertNotIn("Repeat series by scenario and SDK", v.render([first]))

    def test_group_optional_metrics_show_coverage_and_real_zero(self):
        first, second = modern_series(), modern_series()
        first["samples"][1]["cpu_percent"] = 0
        second["samples"][1]["cpu_percent"] = None
        second["samples"][1]["rss_kib"] = None
        rows = [v.summarize(v.validate(item)) for item in (first, second)]
        group = v.grouped_summaries(rows)[0]
        self.assertEqual((1, 0, 0, 0), group["cpu"])
        self.assertEqual((1, 2048, 2048, 2048), group["rss"])
        self.assertEqual((2, 0, 0, 0), group["swap"])
        report = v.render([first, second], group_scenarios=True)
        self.assertIn("0.00 / 0.00 / 0.00 (1 / 2)", report)
        self.assertIn("— (0 / 1)", v.render([series()], group_scenarios=True))

    def test_series_limit_and_single_sample(self):
        with self.assertRaises(ValueError):
            v.render([series()] * (v.MAX_SERIES + 1))
        data = series()
        data["samples"] = data["samples"][:1]
        result = v.summarize(v.validate(data))
        self.assertEqual(0, result["seconds"])
        self.assertIsNone(result["charge_change_mah"])


if __name__ == "__main__":
    unittest.main()

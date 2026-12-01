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


class SummaryTests(unittest.TestCase):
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

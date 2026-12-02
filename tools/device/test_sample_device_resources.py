#!/usr/bin/env python3
import unittest

import sample_device_resources as v


def memory(pid=42, pss=1234, name=v.PACKAGE):
    return f"""** MEMINFO in pid {pid} [{name}] **
 App Summary
                       Pss(KB)                        Rss(KB)
 TOTAL PSS: {pss} TOTAL RSS: 2345 TOTAL SWAP PSS: 0
 Objects
"""


BATTERY = """Current Battery Service state:
  AC powered: false
  USB powered: false
  Wireless powered: false
  Charge counter: 4000000
  level: 80
  scale: 100
"""


class Fake:
    def __init__(self):
        self.calls = []
        self.pids = iter(["42"] * 6)
        self.t = 0
        self.mem = memory()
        self.power = BATTERY
        self.stat_enabled = False
        self.starts = None
        self.sdk = 35
        self.thermal = None
        self.apk_path = "/data/app/~~fake/com.dpsmpx.dppass-example/base.apk"
        self.apk_digests = iter(["a" * 64] * 2)
        self.apk_paths = None

    def clock(self):
        return self.t

    def sleep(self, seconds):
        self.t += seconds

    def __call__(self, args):
        self.calls.append(args)
        if args == ["adb", "get-serialno"]:
            return "test-device\n"
        if args[:3] != ["adb", "-s", "test-device"]:
            raise AssertionError("device not pinned")
        cmd = args[3:]
        if cmd == ["get-state"]:
            return "device"
        if cmd == ["shell", "getprop", "ro.build.version.sdk"]:
            return str(self.sdk)
        if cmd == ["shell", "pm", "path", v.PACKAGE]:
            return "package:" + (next(self.apk_paths) if self.apk_paths else self.apk_path) + "\n"
        if cmd == ["shell", "sha256sum", self.apk_path]:
            return next(self.apk_digests) + "  " + self.apk_path + "\n"
        if cmd == ["shell", "pidof", v.PACKAGE]:
            return next(self.pids)
        if cmd == ["shell", "dumpsys", "meminfo", "42"]:
            return self.mem
        if cmd == ["shell", "dumpsys", "battery"]:
            return self.power
        if cmd == ["shell", "dumpsys", "thermalservice"]:
            if self.thermal is None:
                raise OSError("not available")
            return self.thermal
        if cmd == ["shell", "getconf", "CLK_TCK"]:
            if self.stat_enabled:
                return "100"
            raise OSError("not available")
        if cmd == ["shell", "cat", "/proc/42/stat"]:
            if self.stat_enabled:
                return stat(start=next(self.starts) if self.starts else 123,
                            user=int(self.t * 25), system=int(self.t * 25))
            raise OSError("denied")
        raise AssertionError("unexpected command")


def stat(start=123, user=0, system=0, pid=42):
    fields = ["S"] + ["0"] * 19
    fields[11], fields[12], fields[19] = str(user), str(system), str(start)
    return f"{pid} (a process ) name) " + " ".join(fields) + "\n"


class ResourceTests(unittest.TestCase):
    def test_cpu_intervals_and_same_pid_restart(self):
        fake = Fake()
        fake.stat_enabled = True
        result = v.collect("idle", 3, 10, command=fake, clock=fake.clock, sleep=fake.sleep)
        self.assertEqual("dppass_device_resources_v3", result["format"])
        self.assertEqual("pid_and_start_time_checked", result["process_restart"])
        self.assertEqual([None, 50.0, 50.0], [row["cpu_percent"] for row in result["samples"]])
        for starts in ([123, 124], [123, 123, 124, 124]):
            fake = Fake()
            fake.stat_enabled = True
            fake.starts = iter(starts)
            with self.assertRaisesRegex(ValueError, "process changed"):
                v.collect("idle", 2, 5, command=fake, clock=fake.clock, sleep=fake.sleep)

    def test_proc_stat_exact_identity_and_fields(self):
        self.assertEqual((123, 30), v.process_stat(stat(user=10, system=20), 42))
        for bad in (stat(pid=43), "42 (x) S 0", stat(start=0), stat(user=-1),
                    stat() + stat()):
            with self.assertRaises(ValueError):
                v.process_stat(bad, 42)


    def test_complete_read_only_series(self):
        fake = Fake()
        result = v.collect("local-vpn", 3, 10, command=fake, clock=fake.clock, sleep=fake.sleep)
        self.assertEqual([0, 10000, 20000], [row["elapsed_ms"] for row in result["samples"]])
        self.assertEqual({"min": 1234, "median": 1234, "max": 1234}, result["pss_kib"])
        self.assertEqual(35, result["android_sdk"])
        self.assertFalse(result["scenario_verified"])
        self.assertEqual("whole_device_only", result["battery_attribution"])
        self.assertEqual([None, None, None], [row["cpu_percent"] for row in result["samples"]])
        self.assertEqual("not_observed_at_sample_boundaries", result["process_restart"])
        self.assertNotIn("serial", result)
        self.assertNotIn("pid", result["samples"][0])
        self.assertEqual("not_measured", result["physical_network_acceptance"])

    def test_legacy_memory_total(self):
        legacy = memory().replace("TOTAL PSS: 1234 TOTAL RSS: 2345 TOTAL SWAP PSS: 0",
                                  "TOTAL: 1234")
        self.assertEqual({"pss_kib": 1234, "rss_kib": None, "swap_pss_kib": None},
                         v.meminfo(legacy, 42))

    def test_bad_memory_is_not_zero(self):
        for bad in (memory(pid=43), memory(name="other"), memory(pss=0),
                    memory().replace("TOTAL PSS:", "OTHER:"),
                    memory().replace("TOTAL PSS: 1234", "TOTAL PSS: 1234 TOTAL PSS: 1234"),
                    memory() + memory()):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                v.meminfo(bad, 42)

    def test_battery_reports_device_wide_and_missing(self):
        self.assertFalse(v.battery(BATTERY)["external_power"])
        self.assertTrue(v.battery(BATTERY.replace("USB powered: false", "USB powered: true"))["external_power"])
        self.assertIsNone(v.battery(BATTERY.replace("Charge counter: 4000000", "Charge counter: -1"))["device_charge_uah"])
        self.assertIsNone(v.battery("level: 80\nscale: 100")["external_power"])
        for bad in ("level: 101\nscale: 100", BATTERY + "level: 80\n",
                    BATTERY.replace("USB powered: false", "USB powered: unknown")):
            with self.assertRaises(ValueError):
                v.battery(bad)

    def test_temperature_and_global_thermal_status(self):
        for raw, expected in (("325", 325), ("-30", -30), ("0", 0), ("1001", None),
                              ("-401", None), ("bad", None), ("12.5", None)):
            self.assertEqual(expected, v.battery(BATTERY + "temperature: " + raw + "\n")[
                "battery_temperature_deci_c"])
        self.assertIsNone(v.battery(BATTERY)["battery_temperature_deci_c"])
        for status in range(7):
            self.assertEqual(status, v.thermal_status(f"Thermal Status: {status}\n"))
        for raw in (None, "", "Thermal Status: 7", "Thermal Status: -1",
                    "Thermal Status: 1\nThermal Status: 1", "Sensor Status: 2",
                    "Thermal Status: 1.5"):
            self.assertIsNone(v.thermal_status(raw))

    def test_thermal_collection_optional_and_sdk_gated(self):
        fake = Fake()
        fake.power += "temperature: 321\n"
        fake.thermal = "Thermal Status: 2\nTemperature{mName=private_sensor}\n"
        result = v.collect("idle", 2, 5, command=fake, clock=fake.clock, sleep=fake.sleep)
        self.assertEqual("whole_device_sampled_only", result["thermal_attribution"])
        self.assertEqual([321, 321], [r["battery_temperature_deci_c"] for r in result["samples"]])
        self.assertEqual([2, 2], [r["thermal_status"] for r in result["samples"]])
        self.assertNotIn("private_sensor", str(result))
        fake = Fake()
        fake.sdk = 28
        result = v.collect("idle", 1, 5, command=fake, clock=fake.clock, sleep=fake.sleep)
        self.assertIsNone(result["samples"][0]["thermal_status"])
        self.assertFalse(any("thermalservice" in call for call in fake.calls))
        fake = Fake()
        result = v.collect("idle", 1, 5, command=fake, clock=fake.clock, sleep=fake.sleep)
        self.assertIsNone(result["samples"][0]["thermal_status"])
        self.assertIsNone(result["samples"][0]["battery_temperature_deci_c"])

    def test_restart_between_or_during_samples_rejected(self):
        for pids in (["42", "43"], ["42", "42", "43"]):
            fake = Fake()
            fake.pids = iter(pids)
            with self.assertRaisesRegex(ValueError, "process changed"):
                v.collect("idle", 2, 5, command=fake, clock=fake.clock, sleep=fake.sleep)

    def test_missing_or_ambiguous_pid_rejected(self):
        for value in ("", "42 43", "-1", "0", "bad"):
            with self.assertRaises(ValueError):
                v.pid(value)

    def test_candidate_bound_series_contains_digest_not_device_path(self):
        fake = Fake()
        data = v.collect("subscription", 2, 5, command=fake, clock=fake.clock,
                         sleep=fake.sleep, expected_apk_sha256="a" * 64)
        self.assertEqual("dppass_device_resources_v4", data["format"])
        self.assertEqual("a" * 64, data["apk_sha256"])
        self.assertEqual("matched_at_series_boundaries", data["apk_identity"])
        self.assertEqual(2, sum("sha256sum" in call for call in fake.calls))
        self.assertNotIn(fake.apk_path, str(data))

    def test_candidate_digest_mismatch_before_and_after_samples(self):
        for digests, sampled in [(["b" * 64], False), (["a" * 64, "b" * 64], True)]:
            fake = Fake()
            fake.apk_digests = iter(digests)
            with self.assertRaisesRegex(ValueError, "does not match"):
                v.collect("idle", 2, 5, command=fake, clock=fake.clock, sleep=fake.sleep,
                          expected_apk_sha256="a" * 64)
            self.assertEqual(sampled, any("meminfo" in call for call in fake.calls))

    def test_candidate_change_and_invalid_expected_digest(self):
        fake = Fake()
        fake.apk_paths = iter([fake.apk_path, fake.apk_path + ".other"])
        with self.assertRaises(ValueError):
            v.collect("idle", 1, 5, command=fake, clock=fake.clock, sleep=fake.sleep,
                      expected_apk_sha256="a" * 64)
        fake = Fake()
        with self.assertRaises(ValueError):
            v.collect("idle", 1, 5, command=fake, expected_apk_sha256="bad")
        self.assertEqual([], fake.calls)

    def test_bounds_and_device_validation_before_sampling(self):
        for samples, interval in ((0, 5), (121, 5), (2, 4), (2, 301), (120, 300)):
            fake = Fake()
            with self.assertRaises(ValueError):
                v.collect("idle", samples, interval, command=fake)
            self.assertEqual([], fake.calls)
        fake = Fake()
        with self.assertRaises(ValueError):
            v.collect("idle", 1, 5, serial="-bad", command=fake)
        self.assertEqual([], fake.calls)


if __name__ == "__main__":
    unittest.main()

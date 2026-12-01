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
            return "35"
        if cmd == ["shell", "pidof", v.PACKAGE]:
            return next(self.pids)
        if cmd == ["shell", "dumpsys", "meminfo", "42"]:
            return self.mem
        if cmd == ["shell", "dumpsys", "battery"]:
            return self.power
        raise AssertionError("unexpected command")


class ResourceTests(unittest.TestCase):
    def test_complete_read_only_series(self):
        fake = Fake()
        result = v.collect("local-vpn", 3, 10, command=fake, clock=fake.clock, sleep=fake.sleep)
        self.assertEqual([0, 10000, 20000], [row["elapsed_ms"] for row in result["samples"]])
        self.assertEqual({"min": 1234, "median": 1234, "max": 1234}, result["pss_kib"])
        self.assertEqual(35, result["android_sdk"])
        self.assertFalse(result["scenario_verified"])
        self.assertEqual("whole_device_only", result["battery_attribution"])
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

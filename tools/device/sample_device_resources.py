#!/usr/bin/env python3
"""Read-only, bounded Android resource sampling for ROADMAP stage 3."""
import argparse
import json
import re
import statistics
import subprocess
import sys
import time

PACKAGE = "com.dpsmpx.dppass"
SCENARIOS = ("idle", "subscription", "local-vpn", "root-socket", "root-packet")
MAX_OUTPUT = 1024 * 1024
SERIAL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:\[\]%-]{0,255}")


def run(args):
    result = subprocess.run(args, check=True, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=15)
    if len(result.stdout) > MAX_OUTPUT:
        raise ValueError("unexpected command output size")
    return result.stdout.decode("utf-8", errors="strict")


def integer(text, low, high):
    if not re.fullmatch(r"[0-9]{1,12}", text):
        raise ValueError("invalid integer")
    number = int(text)
    if not low <= number <= high:
        raise ValueError("integer outside expected bounds")
    return number


def pid(text):
    # Never choose a process from an ambiguous or missing pidof response.
    return integer(text.strip(), 1, 2147483647)


def meminfo(text, expected_pid):
    headers = re.findall(r"(?m)^\s*\*\* MEMINFO in pid ([0-9]+) \[([^\]\r\n]+)\] \*\*\s*$", text)
    if headers != [(str(expected_pid), PACKAGE)]:
        raise ValueError("unexpected process memory identity")
    # Modern Android emits named totals. Older releases emit TOTAL within
    # the App Summary; do not guess from the heap or process table.
    summaries = text.split("App Summary")
    if len(summaries) != 2:
        raise ValueError("missing or ambiguous app memory summary")
    summary = summaries[1].split("Objects", 1)[0]
    pss_rows = re.findall(r"\bTOTAL PSS:\s*([0-9]+)\b", summary)
    legacy = re.findall(r"(?m)^\s*TOTAL:\s*([0-9]+)\b", summary)
    if len(pss_rows) + len(legacy) != 1:
        raise ValueError("missing or ambiguous total PSS")
    def optional(label):
        rows = re.findall(r"\b" + label + r":\s*([0-9]+)\b", summary)
        if len(rows) > 1:
            raise ValueError("ambiguous memory total")
        return integer(rows[0], 0, 2147483647) if rows else None
    return {"pss_kib": integer((pss_rows or legacy)[0], 1, 2147483647),
            "rss_kib": optional("TOTAL RSS"),
            "swap_pss_kib": optional("TOTAL SWAP PSS")}


def battery(text):
    values = {}
    keys = {"level", "scale", "Charge counter", "AC powered", "USB powered",
            "Wireless powered", "Dock powered"}
    for line in text.splitlines():
        key, sep, value = line.strip().partition(":")
        if not sep or key not in keys:
            continue
        if key in values:
            raise ValueError("duplicate battery field")
        values[key] = value.strip()
    level = integer(values.get("level", ""), 0, 100000)
    scale = integer(values.get("scale", ""), 1, 100000)
    if level > scale:
        raise ValueError("invalid battery level")
    flags = [values[key] for key in ("AC powered", "USB powered", "Wireless powered", "Dock powered")
             if key in values]
    if any(flag not in ("true", "false") for flag in flags):
        raise ValueError("invalid battery power state")
    powered = True if "true" in flags else False if all(key in values for key in
               ("AC powered", "USB powered", "Wireless powered")) else None
    charge = values.get("Charge counter")
    # HAL may omit this measurement or expose a negative sentinel.
    charge_uah = integer(charge, 0, 2147483647) if charge and re.fullmatch(r"[0-9]{1,10}", charge) else None
    return {"battery_level": level, "battery_scale": scale,
            "external_power": powered, "device_charge_uah": charge_uah}


def bounds(samples, interval):
    if not 1 <= samples <= 120 or not 5 <= interval <= 300 or (samples - 1) * interval > 3600:
        raise ValueError("sampling exceeds bounds (120 samples, 5–300 s, max 1 hour)")


def collect(scenario, samples, interval, serial=None, adb="adb",
            command=run, clock=time.monotonic, sleep=time.sleep):
    bounds(samples, interval)
    if scenario not in SCENARIOS:
        raise ValueError("invalid scenario")
    if serial is None:
        serial = command([adb, "get-serialno"]).strip()
    if not SERIAL.fullmatch(serial) or serial == "unknown":
        raise ValueError("invalid adb device selection")
    prefix = [adb, "-s", serial]
    if command(prefix + ["get-state"]).strip() != "device":
        raise ValueError("adb device unavailable")
    def shell(*args):
        return command(prefix + ["shell", *args])
    sdk = integer(shell("getprop", "ro.build.version.sdk").strip(), 26, 1000)
    records = []
    started = clock()
    first_pid = None
    for index in range(samples):
        if index:
            delay = started + index * interval - clock()
            if delay > 0:
                sleep(delay)
        current = pid(shell("pidof", PACKAGE))
        if first_pid is None:
            first_pid = current
        if first_pid != current:
            raise ValueError("app process changed; start a new series")
        memory = meminfo(shell("dumpsys", "meminfo", str(current)), current)
        power = battery(shell("dumpsys", "battery"))
        if pid(shell("pidof", PACKAGE)) != current:
            raise ValueError("app process changed during measurement")
        records.append({"elapsed_ms": round((clock() - started) * 1000), **memory, **power})
    # Do not export serial, PID, device model, addresses or other raw dumps.
    pss = [row["pss_kib"] for row in records]
    return {
        "format": "dppass_device_resources_v1",
        "scenario_user_label": scenario,
        "scenario_verified": False,
        "android_sdk": sdk,
        "interval_seconds": interval,
        "samples": records,
        "pss_kib": {"min": min(pss), "median": statistics.median(pss), "max": max(pss)},
        "battery_attribution": "whole_device_only",
        "physical_network_acceptance": "not_measured",
        "process_restart": "not_observed_at_sample_boundaries",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", choices=SCENARIOS, required=True)
    parser.add_argument("--samples", type=int, default=6)
    parser.add_argument("--interval", type=int, default=10)
    parser.add_argument("--serial")
    parser.add_argument("--adb", default="adb")
    args = parser.parse_args()
    try:
        data = collect(args.scenario, args.samples, args.interval, args.serial, args.adb)
    except (OSError, ValueError, subprocess.SubprocessError):
        # Raw ADB output can contain unrelated device information.
        print("RESOURCE_SAMPLE_ERROR: invalid input, changed/unavailable process or tool failure", file=sys.stderr)
        return 2
    print(json.dumps(data, ensure_ascii=True, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Read-only, bounded Android resource sampling for ROADMAP stage 3."""
import argparse
import json
import re
import statistics
import subprocess
import sys
import time

from verify_installed_candidate import base_path, Mismatch

PACKAGE = "com.dpsmpx.dppass"
SCENARIOS = ("idle", "subscription", "local-vpn", "root-socket", "root-packet")
MAX_OUTPUT = 1024 * 1024
# BatteryService temperature is in tenths of a degree Celsius.
TEMPERATURE_MIN = -400
TEMPERATURE_MAX = 1000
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


def process_stat(text, expected_pid):
    # The comm field can contain spaces or parentheses. Everything after its
    # final closing parenthesis follows the fixed Linux procfs stat layout.
    prefix = f"{expected_pid} ("
    if not text.startswith(prefix) or "\n" in text.strip():
        raise ValueError("unexpected process stat identity")
    end = text.rfind(")")
    if end < len(prefix) or text[end + 1:end + 2] != " ":
        raise ValueError("invalid process stat")
    fields = text[end + 2:].split()
    if len(fields) < 20 or not re.fullmatch(r"[A-Za-z]", fields[0]):
        raise ValueError("invalid process stat fields")
    # fields 14, 15, 22 in proc(5); fields[0] is field 3.
    user = integer(fields[11], 0, 999999999999)
    system = integer(fields[12], 0, 999999999999)
    start = integer(fields[19], 1, 999999999999)
    return start, user + system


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
            "Wireless powered", "Dock powered", "temperature"}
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
    raw_temp = values.get("temperature", "")
    temp = int(raw_temp) if re.fullmatch(r"-?[0-9]{1,4}", raw_temp) else None
    if temp is not None and not TEMPERATURE_MIN <= temp <= TEMPERATURE_MAX:
        temp = None
    return {"battery_level": level, "battery_scale": scale,
            "external_power": powered, "device_charge_uah": charge_uah,
            "battery_temperature_deci_c": temp}


def thermal_status(text):
    """Read only the global Android thermal severity; ignore named sensors."""
    if text is None:
        return None
    matches = re.findall(r"(?m)^[ \t]*Thermal Status:[ \t]*([^\r\n]*)$", text)
    if len(matches) != 1:
        return None
    value = matches[0].strip()
    return int(value) if re.fullmatch(r"[0-6]", value) else None


def bounds(samples, interval):
    if not 1 <= samples <= 120 or not 5 <= interval <= 300 or (samples - 1) * interval > 3600:
        raise ValueError("sampling exceeds bounds (120 samples, 5–300 s, max 1 hour)")


def collect(scenario, samples, interval, serial=None, adb="adb",
            command=run, clock=time.monotonic, sleep=time.sleep, expected_apk_sha256=None):
    bounds(samples, interval)
    if scenario not in SCENARIOS:
        raise ValueError("invalid scenario")
    if expected_apk_sha256 is not None and not re.fullmatch(r"[0-9a-f]{64}", expected_apk_sha256):
        raise ValueError("invalid expected APK SHA-256")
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
    def optional_shell(*args):
        try:
            return shell(*args)
        except (OSError, ValueError, subprocess.SubprocessError):
            return None

    raw_hz = optional_shell("getconf", "CLK_TCK")
    try:
        hz = integer(raw_hz.strip(), 1, 100000) if raw_hz is not None else None
    except ValueError:
        hz = None

    def stat(current):
        raw = optional_shell("cat", f"/proc/{current}/stat")
        if raw is None:
            return None
        try:
            return process_stat(raw, current)
        except ValueError:
            return None

    def candidate_path():
        try:
            return base_path(shell("pm", "path", PACKAGE))
        except Mismatch:
            raise ValueError("single installed base APK required") from None

    def candidate_snapshot():
        path = candidate_path()
        rows = shell("sha256sum", path).splitlines()
        match = re.fullmatch(r"([0-9a-f]{64}) [ *](.+)", rows[0]) if len(rows) == 1 else None
        if (match is None or match.group(2) != path or match.group(1) != expected_apk_sha256
                or candidate_path() != path):
            raise ValueError("installed APK does not match expected candidate")
        return path

    initial_path = candidate_snapshot() if expected_apk_sha256 is not None else None
    records = []
    started = clock()
    first_pid = None
    first_start = None
    previous_cpu = None
    previous_cpu_time = None
    identity_complete = True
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
        before = stat(current)
        memory = meminfo(shell("dumpsys", "meminfo", str(current)), current)
        power = battery(shell("dumpsys", "battery"))
        thermal = thermal_status(optional_shell("dumpsys", "thermalservice")) if sdk >= 29 else None
        after = stat(current)
        now = round((clock() - started) * 1000)
        if pid(shell("pidof", PACKAGE)) != current:
            raise ValueError("app process changed during measurement")
        for value in (before, after):
            if value is not None:
                if first_start is None:
                    first_start = value[0]
                if value[0] != first_start:
                    raise ValueError("app process changed (start time)")
        cpu_percent = None
        if before is None or after is None:
            identity_complete = False
            previous_cpu = previous_cpu_time = None
        else:
            if after[1] < before[1] or (previous_cpu is not None and before[1] < previous_cpu):
                raise ValueError("app CPU counter regressed")
            if hz is not None and previous_cpu is not None and now > previous_cpu_time:
                cpu_percent = round(100000 * (after[1] - previous_cpu) /
                                    (hz * (now - previous_cpu_time)), 2)
                if cpu_percent > 100000:
                    raise ValueError("implausible CPU utilization")
            previous_cpu, previous_cpu_time = after[1], now
        records.append({"elapsed_ms": now, **memory, **power, "cpu_percent": cpu_percent,
                        "thermal_status": thermal})
    if initial_path is not None:
        if candidate_snapshot() != initial_path or pid(shell("pidof", PACKAGE)) != first_pid:
            raise ValueError("installed APK or app process changed during series")
        final_stat = stat(first_pid)
        if final_stat is None:
            identity_complete = False
        elif first_start is not None and final_stat[0] != first_start:
            raise ValueError("app process changed (start time)")

    # Do not export serial, PID, device model, addresses or other raw dumps.
    pss = [row["pss_kib"] for row in records]
    result = {
        "format": "dppass_device_resources_v3",
        "scenario_user_label": scenario,
        "scenario_verified": False,
        "android_sdk": sdk,
        "interval_seconds": interval,
        "samples": records,
        "pss_kib": {"min": min(pss), "median": statistics.median(pss), "max": max(pss)},
        "battery_attribution": "whole_device_only",
        "physical_network_acceptance": "not_measured",
        "process_restart": ("pid_and_start_time_checked" if identity_complete
                            else "not_observed_at_sample_boundaries"),
        "cpu_attribution": "main_process_interval_one_core_100_percent",
        "thermal_attribution": "whole_device_sampled_only",
    }
    if expected_apk_sha256 is not None:
        result.update(format="dppass_device_resources_v4",
                      apk_sha256=expected_apk_sha256,
                      apk_identity="matched_at_series_boundaries")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", choices=SCENARIOS, required=True)
    parser.add_argument("--samples", type=int, default=6)
    parser.add_argument("--interval", type=int, default=10)
    parser.add_argument("--expected-apk-sha256", help="require installed single APK digest before and after sampling")
    parser.add_argument("--serial")
    parser.add_argument("--adb", default="adb")
    args = parser.parse_args()
    try:
        data = collect(args.scenario, args.samples, args.interval, args.serial, args.adb,
                       expected_apk_sha256=args.expected_apk_sha256)
    except (OSError, ValueError, subprocess.SubprocessError):
        # Raw ADB output can contain unrelated device information.
        print("RESOURCE_SAMPLE_ERROR: invalid input, changed/unavailable process or tool failure", file=sys.stderr)
        return 2
    print(json.dumps(data, ensure_ascii=True, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

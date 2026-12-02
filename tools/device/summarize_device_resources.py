#!/usr/bin/env python3
"""Summarize DPpass resource series offline; never infer network acceptance."""
import argparse
import json
import re
from pathlib import Path
import statistics
import sys

from sample_device_resources import SCENARIOS, TEMPERATURE_MIN, TEMPERATURE_MAX, bounds

MAX_BYTES = 256 * 1024
MAX_SERIES = 20
ROW_KEYS = {"elapsed_ms", "pss_kib", "rss_kib", "swap_pss_kib", "battery_level",
            "battery_scale", "external_power", "device_charge_uah"}
KEYS = {"format", "scenario_user_label", "scenario_verified", "android_sdk",
        "interval_seconds", "samples", "pss_kib", "battery_attribution",
        "physical_network_acceptance", "process_restart"}


def checked_int(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError("invalid integer")
    return value


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def read_series(path):
    with Path(path).open("rb") as file:
        raw = file.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("series too large")
    return validate(json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object))


def validate(data):
    if not isinstance(data, dict):
        raise ValueError("invalid resource series")
    bound = data.get("format") == "dppass_device_resources_v4"
    thermal = bound or data.get("format") == "dppass_device_resources_v3"
    modern = thermal or data.get("format") == "dppass_device_resources_v2"
    expected_keys = KEYS | {"cpu_attribution"} if modern else KEYS
    expected_rows = ROW_KEYS | {"cpu_percent"} if modern else ROW_KEYS
    if thermal:
        expected_keys |= {"thermal_attribution"}
        expected_rows |= {"battery_temperature_deci_c", "thermal_status"}
    if bound:
        expected_keys |= {"apk_sha256", "apk_identity"}
    if (set(data) != expected_keys
            or data["format"] not in ("dppass_device_resources_v1", "dppass_device_resources_v2", "dppass_device_resources_v3", "dppass_device_resources_v4")
            or data["scenario_user_label"] not in SCENARIOS
            or data["scenario_verified"] is not False
            or data["battery_attribution"] != "whole_device_only"
            or data["physical_network_acceptance"] != "not_measured"
            or data["process_restart"] not in (
                ("not_observed_at_sample_boundaries", "pid_and_start_time_checked") if modern
                else ("not_observed_at_sample_boundaries",))
            or (modern and data["cpu_attribution"] != "main_process_interval_one_core_100_percent")
            or (thermal and data["thermal_attribution"] != "whole_device_sampled_only")):
        raise ValueError("invalid resource series contract")
    if bound and (not isinstance(data["apk_sha256"], str)
                  or not re.fullmatch(r"[0-9a-f]{64}", data["apk_sha256"])
                  or data["apk_identity"] != "matched_at_series_boundaries"):
        raise ValueError("invalid candidate resource identity")
    checked_int(data["android_sdk"], 26, 1000)
    interval = checked_int(data["interval_seconds"], 5, 300)
    rows = data["samples"]
    if not isinstance(rows, list):
        raise ValueError("invalid samples")
    bounds(len(rows), interval)
    previous = -1
    for index, row in enumerate(rows):
        if not isinstance(row, dict) or set(row) != expected_rows:
            raise ValueError("invalid sample fields")
        elapsed = checked_int(row["elapsed_ms"], 0, 12_000_000)
        if elapsed <= previous:
            raise ValueError("non-increasing sample timestamps")
        previous = elapsed
        checked_int(row["pss_kib"], 1, 2147483647)
        for key in ("rss_kib", "swap_pss_kib", "device_charge_uah"):
            if row[key] is not None:
                checked_int(row[key], 0, 2147483647)
        scale = checked_int(row["battery_scale"], 1, 100000)
        checked_int(row["battery_level"], 0, scale)
        if row["external_power"] is not None and type(row["external_power"]) is not bool:
            raise ValueError("invalid external power")
        if modern and row["cpu_percent"] is not None:
            value = row["cpu_percent"]
            if index == 0 or type(value) not in (int, float) or not 0 <= value <= 100000:
                raise ValueError("invalid CPU interval")
        if thermal:
            if row["battery_temperature_deci_c"] is not None:
                checked_int(row["battery_temperature_deci_c"], TEMPERATURE_MIN, TEMPERATURE_MAX)
            if row["thermal_status"] is not None:
                if data["android_sdk"] < 29:
                    raise ValueError("thermal status unsupported on this SDK")
                checked_int(row["thermal_status"], 0, 6)
    pss = [row["pss_kib"] for row in rows]
    expected = {"min": min(pss), "median": statistics.median(pss), "max": max(pss)}
    saved = data["pss_kib"]
    if (not isinstance(saved, dict) or set(saved) != set(expected)
            or any(type(saved[k]) not in (int, float) or saved[k] != v for k, v in expected.items())):
        raise ValueError("inconsistent PSS summary")
    return data


def summarize(data):
    rows = data["samples"]
    elapsed = rows[-1]["elapsed_ms"] - rows[0]["elapsed_ms"]
    def median(key):
        values = [row[key] for row in rows]
        return statistics.median(values) if all(v is not None for v in values) else None
    power = [row["external_power"] for row in rows]
    power_status = ("external" if any(v is True for v in power) else
                    "unplugged_at_samples" if all(v is False for v in power) else "unknown")
    scales = {row["battery_scale"] for row in rows}
    charges = [row["device_charge_uah"] for row in rows]
    # Endpoint change only. Never extrapolate a rate or attribute to DPpass.
    charge_change = None
    level_change = None
    if elapsed >= 300_000 and power_status == "unplugged_at_samples" and len(scales) == 1:
        level_change = 100 * (rows[-1]["battery_level"] - rows[0]["battery_level"]) / rows[0]["battery_scale"]
        if all(value is not None and value > 0 for value in charges):
            charge_change = (charges[-1] - charges[0]) / 1000
    cpu = [row.get("cpu_percent") for row in rows[1:]]
    complete_cpu = bool(cpu) and all(value is not None for value in cpu)
    intervals = [b["elapsed_ms"] - a["elapsed_ms"] for a, b in zip(rows, rows[1:])]
    # Samples carry interval-average utilization rounded to two decimals.
    # Weight by observed elapsed time, not the configured sampling cadence.
    weighted_cpu = (sum(value * duration for value, duration in zip(cpu, intervals)) / elapsed
                    if complete_cpu and elapsed > 0 else None)
    temperatures = [row["battery_temperature_deci_c"] for row in rows
                    if row.get("battery_temperature_deci_c") is not None]
    thermal_states = [row["thermal_status"] for row in rows if row.get("thermal_status") is not None]
    return {"scenario": data["scenario_user_label"], "sdk": data["android_sdk"],
            "apk_sha256": data.get("apk_sha256"),
            "temperature_min": min(temperatures) / 10 if temperatures else None,
            "temperature_median": statistics.median(temperatures) / 10 if temperatures else None,
            "temperature_max": max(temperatures) / 10 if temperatures else None,
            "temperature_available": len(temperatures),
            "thermal_max": max(thermal_states) if thermal_states else None,
            "thermal_available": len(thermal_states),
            "thermal_elevated": sum(value >= 3 for value in thermal_states),
            "cpu_median": statistics.median(cpu) if complete_cpu else None,
            "cpu_max": max(cpu) if complete_cpu else None,
            "cpu_weighted": weighted_cpu,
            "cpu_available": sum(value is not None for value in cpu),
            "cpu_expected": len(cpu),
            "cadence_max_s": max(intervals) / 1000 if intervals else None,
            "samples": len(rows), "seconds": elapsed / 1000,
            "pss_min": data["pss_kib"]["min"], "pss_median": data["pss_kib"]["median"],
            "pss_max": data["pss_kib"]["max"], "rss_median": median("rss_kib"),
            "swap_median": median("swap_pss_kib"), "power": power_status,
            "level_change_pp": level_change, "charge_change_mah": charge_change}


def grouped_summaries(summaries):
    """Treat each run as one observation; never pool its individual samples."""
    groups = {}
    for row in summaries:
        groups.setdefault((row["scenario"], row["sdk"], row["apk_sha256"]), []).append(row)
    result = []
    for (scenario, sdk, apk_sha256), rows in groups.items():
        def stats(key):
            values = [row[key] for row in rows if row[key] is not None]
            return (len(values), min(values), statistics.median(values), max(values)) if values else (0, None, None, None)
        result.append({"scenario": scenario, "sdk": sdk, "apk_sha256": apk_sha256, "runs": len(rows),
                       "seconds": stats("seconds"), "pss": stats("pss_median"),
                       "rss": stats("rss_median"), "swap": stats("swap_median"),
                       "cpu": stats("cpu_weighted")})
    return result


def render_groups(summaries):
    def metric(stats, divisor=1):
        count, low, middle, high = stats
        return "—" if count == 0 else " / ".join(f"{value / divisor:.2f}" for value in (low, middle, high))
    lines = ["", "## Repeat series by scenario and SDK", "",
             "Known APK digests form separate groups; unbound series remain a separate unknown group.",
             "Each series contributes one value; ranges and medians are across series, not pooled samples.",
             "Optional metrics show contributing runs / all runs. CPU uses only runs with complete interval coverage.",
             "Groups do not establish comparable hardware, workload, sampling cadence or physical acceptance.", "",
             "| Scenario | SDK | APK SHA-256 | Runs | Duration min / median / max s | Run PSS median min / median / max MiB | Run RSS median min / median / max MiB (coverage) | Run swap PSS median min / median / max MiB (coverage) | Run weighted CPU min / median / max % (coverage) |",
             "|---|---:|---|---:|---:|---:|---:|---:|---:|"]
    for row in grouped_summaries(summaries):
        def optional(key, divisor=1):
            return f"{metric(row[key], divisor)} ({row[key][0]} / {row['runs']})"
        lines.append(f"| {row['scenario']} | {row['sdk']} | {row['apk_sha256'] or 'unknown'} | {row['runs']} | "
                     f"{metric(row['seconds'])} | {metric(row['pss'], 1024)} | "
                     f"{optional('rss', 1024)} | {optional('swap', 1024)} | {optional('cpu')} |")
    return lines


def render_thermal(summaries):
    lines = ["", "## Device thermal context", "",
             "Battery temperature is not CPU temperature. Thermal status is Android's device-wide severity (0–6); "
             "3+ means severe or higher. These are sampled observations, not proof of throttling or its cause.",
             "Ranges and counts describe available observations only; missing samples are not normal readings.", "",
             "| Series | Battery temperature min / median / max °C | Temperature coverage | Maximum thermal status | Status coverage | Severe or higher samples |",
             "|---:|---:|---:|---:|---:|---:|"]
    for index, row in enumerate(summaries, 1):
        temps = "—" if row["temperature_min"] is None else " / ".join(
            f"{row[key]:.1f}" for key in ("temperature_min", "temperature_median", "temperature_max"))
        status = "—" if row["thermal_max"] is None else str(row["thermal_max"])
        severe = "—" if not row["thermal_available"] else f"{row['thermal_elevated']} / {row['thermal_available']}"
        lines.append(f"| {index} | {temps} | {row['temperature_available']} / {row['samples']} | "
                     f"{status} | {row['thermal_available']} / {row['samples']} | {severe} |")
    return lines


def coverage_matrix(series, expected_digest, sdk, min_seconds=300, min_repeats=2):
    """Inventory evidence only: never claim that the labelled mode actually ran."""
    if not isinstance(expected_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_digest):
        raise ValueError("invalid coverage APK digest")
    checked_int(sdk, 26, 1000)
    checked_int(min_seconds, 1, 3600)
    checked_int(min_repeats, 1, MAX_SERIES)
    if not 1 <= len(series) <= MAX_SERIES:
        raise ValueError("invalid number of series")
    matrix = {scenario: dict(supplied=0, matching=0, duplicate=0, short=0,
                             memory=0, cpu=0, battery=0, thermal=0) for scenario in SCENARIOS}
    seen = set()
    for data in series:
        row = summarize(validate(data))
        entry = matrix[row["scenario"]]
        entry["supplied"] += 1
        if row["apk_sha256"] != expected_digest or row["sdk"] != sdk:
            continue
        entry["matching"] += 1
        # Copies with identical parsed content cannot provide independent repeats.
        fingerprint = json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False)
        if fingerprint in seen:
            entry["duplicate"] += 1
            continue
        seen.add(fingerprint)
        if row["seconds"] < min_seconds:
            entry["short"] += 1
            continue
        entry["memory"] += 1
        entry["cpu"] += int(row["cpu_weighted"] is not None)
        entry["battery"] += int(row["charge_change_mah"] is not None)
        entry["thermal"] += int(row["thermal_available"] == row["samples"])
    return matrix


def render_coverage(series, expected_digest, sdk, min_seconds=300, min_repeats=2):
    matrix = coverage_matrix(series, expected_digest, sdk, min_seconds, min_repeats)
    lines = ["", "## Resource evidence coverage", "",
             f"Target APK SHA-256: {expected_digest}; SDK: {sdk}.",
             f"Operator-selected evidence target: {min_repeats} distinct series per scenario, "
             f"each spanning at least {min_seconds} seconds.",
             "Counts are inventory only, not performance thresholds or verified scenario execution. "
             "Identical parsed reports count once; distinct reports do not prove independent runs.",
             "CPU requires complete intervals, battery requires a usable whole-device charge change, "
             "thermal requires all status samples. Missing metrics never count as zero measurements.", "",
             "| Scenario label | Supplied | Matching build/SDK | Duplicate copies | Too short | Memory | CPU | Battery | Thermal | Memory repeats missing |",
             "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for scenario, row in matrix.items():
        counts = [row[key] for key in ("supplied", "matching", "duplicate", "short", "memory",
                                      "cpu", "battery", "thermal")]
        lines.append("| " + scenario + " | " + " | ".join(map(str, counts)) +
                     f" | {max(0, min_repeats - row['memory'])} |")
    return lines


def render(series, compare_baseline=False, group_scenarios=False, coverage=None):
    if not 1 <= len(series) <= MAX_SERIES:
        raise ValueError("invalid number of series")
    summaries = [summarize(validate(data)) for data in series]
    baseline = summaries[0]
    if compare_baseline and any(row["sdk"] != baseline["sdk"] for row in summaries):
        raise ValueError("baseline comparison requires identical Android SDK")
    def mib(value):
        return "—" if value is None else f"{value / 1024:.2f}"
    def signed(value):
        return "—" if value is None else f"{value:+.2f}"
    lines = ["# DPpass — resource measurement summary", "",
             "Scenario labels are operator supplied; device identity and workload are not verified.",
             "Memory and CPU are the main app process only. Battery changes are whole-device endpoints, not app consumption.",
             "CPU: 100% is one logical core. Time-weighted mean uses observed durations and rounded interval values; "
             "summary CPU metrics require all intervals. Coverage is available / expected intervals.",
             "Network acceptance is not measured. External power is observed only at sample boundaries.", "",
             "| Series | Scenario | SDK | Samples | Duration s | PSS min / median / max MiB | "
             "RSS median MiB | Swap PSS median MiB | CPU median / max % | CPU weighted % | CPU coverage | "
             "Max interval s | Power | Battery Δ p.p. | Charge Δ mAh |"
             + (" PSS median Δ vs #1 MiB | CPU weighted Δ vs #1 p.p. |" if compare_baseline else ""),
             "|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|"
             + ("---:|---:|" if compare_baseline else "")]
    for index, row in enumerate(summaries, 1):
        lines.append(f"| {index} | {row['scenario']} | {row['sdk']} | {row['samples']} | {row['seconds']:.1f} | "
                     f"{mib(row['pss_min'])} / {mib(row['pss_median'])} / {mib(row['pss_max'])} | "
                     f"{mib(row['rss_median'])} | {mib(row['swap_median'])} | "
                     + ("—" if row["cpu_median"] is None else f"{row['cpu_median']:.2f} / {row['cpu_max']:.2f}")
                     + (" | —" if row["cpu_weighted"] is None else f" | {row['cpu_weighted']:.2f}")
                     + f" | {row['cpu_available']} / {row['cpu_expected']} | "
                     + ("—" if row["cadence_max_s"] is None else f"{row['cadence_max_s']:.1f}")
                     + f" | {row['power']} | "
                     f"{signed(row['level_change_pp'])} | {signed(row['charge_change_mah'])} |"
                     + (f" {signed((row['pss_median'] - baseline['pss_median']) / 1024)} | "
                        + signed(row["cpu_weighted"] - baseline["cpu_weighted"]
                                 if row["cpu_weighted"] is not None and baseline["cpu_weighted"] is not None
                                 else None) + " |" if compare_baseline else ""))
    if compare_baseline:
        lines += ["", "Baseline deltas requested by operator; identical SDK does not prove comparable hardware or workload."]
    lines += ["", "Battery endpoint changes require at least five minutes, consistent scale, and all sampled power states unplugged. "
              "Unavailable measurements remain blank (—). No rates are extrapolated."]
    if any(data["format"] in ("dppass_device_resources_v3", "dppass_device_resources_v4") for data in series):
        lines.extend(render_thermal(summaries))
    if any(row["apk_sha256"] is not None for row in summaries):
        lines += ["", "## Candidate identity", "",
                  "Reported single APK digest matched before and after sampling. "
                  "This is not signature verification, atomic attestation or evidence of workload equivalence.",
                  "", "| Series | APK SHA-256 |", "|---:|---|"]
        for index, row in enumerate(summaries, 1):
            lines.append(f"| {index} | {row['apk_sha256'] or 'unknown'} |")
    if group_scenarios:
        lines.extend(render_groups(summaries))
    if coverage is not None:
        lines.extend(render_coverage(series, *coverage))
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("series", nargs="+", help="JSON files from sample_device_resources.py, in display order")
    parser.add_argument("--compare-baseline", action="store_true", help="show PSS median difference from first series")
    parser.add_argument("--group-scenarios", action="store_true", help="summarize repeat series separately by scenario and SDK")
    parser.add_argument("--coverage-apk", help="trusted expected APK SHA-256 for evidence inventory")
    parser.add_argument("--coverage-sdk", type=int, help="Android SDK for evidence inventory")
    parser.add_argument("--coverage-min-seconds", type=int, default=300)
    parser.add_argument("--coverage-min-repeats", type=int, default=2)
    args = parser.parse_args()
    if (args.coverage_apk is None) != (args.coverage_sdk is None):
        parser.error("--coverage-apk and --coverage-sdk must be supplied together")
    coverage = None if args.coverage_apk is None else (
        args.coverage_apk, args.coverage_sdk, args.coverage_min_seconds, args.coverage_min_repeats)
    try:
        if len(args.series) > MAX_SERIES:
            raise ValueError("too many series")
        if (args.group_scenarios or coverage is not None) and len({Path(path).resolve() for path in args.series}) != len(args.series):
            raise ValueError("duplicate series path")
        print(render([read_series(path) for path in args.series], args.compare_baseline, args.group_scenarios, coverage))
    except (OSError, ValueError, RecursionError):
        print("RESOURCE_SUMMARY_ERROR: invalid, inconsistent or unreadable series", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

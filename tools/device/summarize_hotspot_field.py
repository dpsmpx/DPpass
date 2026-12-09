#!/usr/bin/env python3
"""D-120/B4: локальная сводка ручной приёмки Wi-Fi-раздачи.

Не запускает adb, не меняет сеть и не удостоверяет подлинность наблюдений.
"""
import argparse
import json
import re
from pathlib import Path

from device_artifact_digest import artifact_digest

SCHEMA = "dppass-hotspot-field-v1"
LIMIT = 64 * 1024
MAX_JOURNALS = 16
# Проверяем отдельно два uplink; локальный режим не выдаёт себя за VPN.
CONTEXTS = ("vpn_wifi", "vpn_mobile", "local_wifi", "local_mobile")
COMMON = (
    "client_without_proxy", "phone_traffic_unchanged", "tcp", "dns",
    "ipv6_no_direct_leak", "offload_no_bypass", "executor_failure_no_leak",
    "uplink_change_no_leak", "stop_cleanup", "reboot_cleanup",
)
VPN = ("vpn_exit_ip", "udp", "dns_through_vpn")
LOCAL = ("local_egress", "unsupported_protocol_blocked")
STATUSES = ("pass", "fail", "not_tested")


def cases(context):
    return COMMON + (VPN if context.startswith("vpn_") else LOCAL)


def template():
    return {
        "schema": SCHEMA,
        "candidate_sha256": "",
        "android_sdk": None,
        "observations": {
            context: {case: "not_tested" for case in cases(context)}
            for context in CONTEXTS
        },
    }


def prepared_template(apk, sdk):
    value = template()
    value["candidate_sha256"] = artifact_digest(apk)
    value["android_sdk"] = sdk
    return validate(value)


def check_candidate(value, apk, sdk=None):
    validate(value)
    if sdk is not None and (type(sdk) is not int or sdk != value["android_sdk"]):
        raise ValueError("Android SDK does not match journal")
    if artifact_digest(apk) != value["candidate_sha256"]:
        raise ValueError("candidate SHA-256 does not match journal")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def exact_keys(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError("unexpected or missing fields")


def validate(value):
    exact_keys(value, ("schema", "candidate_sha256", "android_sdk", "observations"))
    if value["schema"] != SCHEMA:
        raise ValueError("unsupported schema")
    digest = value["candidate_sha256"]
    if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise ValueError("candidate SHA-256 required")
    sdk = value["android_sdk"]
    if type(sdk) is not int or not 26 <= sdk <= 99:
        raise ValueError("Android SDK required")
    observations = value["observations"]
    exact_keys(observations, CONTEXTS)
    for context in CONTEXTS:
        row = observations[context]
        exact_keys(row, cases(context))
        if any(not isinstance(status, str) or status not in STATUSES for status in row.values()):
            raise ValueError("invalid observation status")
    return value


def load(path):
    with Path(path).open("rb") as source:
        raw = source.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError("journal exceeds size limit")
    return validate(json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object))


def observation_result(value):
    validate(value)
    statuses = [status for row in value["observations"].values() for status in row.values()]
    return "FAIL" if "fail" in statuses else ("INCOMPLETE" if "not_tested" in statuses else "ALL_REPORTED_PASS")


def summarize(value, *, candidate_checked=False, sdk_checked=False):
    validate(value)
    lines = [
        "# B4: наблюдения приёмки ROOT Wi-Fi",
        "",
        "Кандидат SHA-256: " + value["candidate_sha256"],
        "Android SDK: " + str(value["android_sdk"]),
        "Локальный файл APK: " + ("MATCH" if candidate_checked else "NOT_CHECKED"),
        "Указанный SDK: " + ("MATCH" if sdk_checked else "NOT_CHECKED"),
        "",
        "| Контекст | PASS | FAIL | Не проверено | Всего |",
        "|---|---:|---:|---:|---:|",
    ]
    failed = []
    missing = []
    for context in CONTEXTS:
        row = value["observations"][context]
        statuses = list(row.values())
        counts = [statuses.count(status) for status in STATUSES]
        lines.append(f"| {context} | {counts[0]} | {counts[1]} | {counts[2]} | {len(row)} |")
        failed.extend(f"{context}/{case}" for case in cases(context) if row[case] == "fail")
        missing.extend(f"{context}/{case}" for case in cases(context) if row[case] == "not_tested")
    lines += ["", "Отказы: " + (", ".join(failed) or "нет записанных")]
    lines += ["", "Не проверено: " + (", ".join(missing) or "нет")]
    result = observation_result(value)
    lines += ["", "Итог наблюдений: " + result,
              "", "Ручной журнал не доказывает происхождение APK или сетевой захват. "
              "ALL_REPORTED_PASS не разрешает включение режима и не закрывает B4 автоматически."]
    return "\n".join(lines) + "\n"


def summarize_matrix(values, candidate_sha256):
    """Separate reports, never a union of observations or proof of distinct devices."""
    if not 1 <= len(values) <= MAX_JOURNALS:
        raise ValueError("invalid number of journals")
    for value in values:
        validate(value)
        if value["candidate_sha256"] != candidate_sha256:
            raise ValueError("candidate SHA-256 does not match journal")
    results = [observation_result(value) for value in values]
    lines = [
        "# B4: матрица полевых журналов",
        "",
        "Кандидат SHA-256: " + candidate_sha256,
        "Локальный файл APK: MATCH",
        "SDK указан оператором; число независимых устройств не подтверждено.",
        "",
        "| Журнал | Android SDK | PASS | FAIL | Не проверено | Итог |",
        "|---|---:|---:|---:|---:|---|",
    ]
    for index, (value, result) in enumerate(zip(values, results), 1):
        statuses = [status for row in value["observations"].values() for status in row.values()]
        counts = [statuses.count(status) for status in STATUSES]
        lines.append(f"| {index} | {value['android_sdk']} | {counts[0]} | {counts[1]} | {counts[2]} | {result} |")
    for index, value in enumerate(values, 1):
        lines += ["", f"## Журнал {index}", ""]
        for context in CONTEXTS:
            row = value["observations"][context]
            for status, label in (("fail", "FAIL"), ("not_tested", "Не проверено")):
                pending = [case for case in cases(context) if row[case] == status]
                if pending:
                    lines.append(f"- {context} — {label}: " + ", ".join(pending))
    result = "FAIL" if "FAIL" in results else ("INCOMPLETE" if "INCOMPLETE" in results else "ALL_REPORTED_PASS")
    lines += ["", "Итог наблюдений: " + result,
              "", "Результаты журналов не объединяются. ALL_REPORTED_PASS не разрешает включение режима "
              "и не закрывает B4 автоматически."]
    return "\n".join(lines) + "\n", result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--template", action="store_true")
    modes.add_argument("--journal", type=Path)
    modes.add_argument("--matrix", type=Path, nargs="+", help="separate journals of one local APK, max 16")
    parser.add_argument("--require-complete", action="store_true", help="exit 1 for FAIL or INCOMPLETE, not an activation gate")
    parser.add_argument("--apk", type=Path, help="local candidate file; never unpacked or executed")
    parser.add_argument("--sdk", type=int, help="operator-reported Android SDK")
    args = parser.parse_args()
    if args.template and ((args.apk is None) != (args.sdk is None)):
        parser.error("--template requires both --apk and --sdk, or neither")
    if args.journal and args.sdk is not None and args.apk is None:
        parser.error("--sdk verification requires --apk")
    if args.matrix and (args.apk is None or args.sdk is not None or len(args.matrix) > MAX_JOURNALS):
        parser.error("--matrix requires --apk, no --sdk and at most 16 journals")
    if args.template and args.require_complete:
        parser.error("--require-complete requires --journal or --matrix")
    result = None
    try:
        if args.template:
            value = prepared_template(args.apk, args.sdk) if args.apk is not None else template()
            print(json.dumps(value, ensure_ascii=False, indent=2))
        elif args.matrix:
            digest = artifact_digest(args.apk)
            if len({path.resolve() for path in args.matrix}) != len(args.matrix):
                raise ValueError("duplicate journal path")
            report, result = summarize_matrix([load(path) for path in args.matrix], digest)
            print(report, end="")
        else:
            value = load(args.journal)
            if args.apk is not None:
                check_candidate(value, args.apk, args.sdk)
            print(summarize(value, candidate_checked=args.apk is not None, sdk_checked=args.sdk is not None), end="")
            result = observation_result(value)
    except (OSError, ValueError, RecursionError):
        parser.exit(2, "invalid or unreadable B4 journal/candidate, or identity mismatch\n")
    return 1 if args.require_complete and result != "ALL_REPORTED_PASS" else 0


if __name__ == "__main__":
    raise SystemExit(main())

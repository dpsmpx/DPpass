#!/usr/bin/env python3
"""D-120/B4: локальная сводка ручной приёмки Wi-Fi-раздачи.

Не запускает adb, не меняет сеть и не удостоверяет подлинность наблюдений.
"""
import argparse
import json
import re
from pathlib import Path

SCHEMA = "dppass-hotspot-field-v1"
LIMIT = 64 * 1024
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


def summarize(value):
    validate(value)
    lines = [
        "# B4: наблюдения приёмки ROOT Wi-Fi",
        "",
        "Кандидат SHA-256: " + value["candidate_sha256"],
        "Android SDK: " + str(value["android_sdk"]),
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
    result = "FAIL" if failed else ("INCOMPLETE" if missing else "ALL_REPORTED_PASS")
    lines += ["", "Итог наблюдений: " + result,
              "", "Ручной журнал не доказывает происхождение APK или сетевой захват. "
              "ALL_REPORTED_PASS не разрешает включение режима и не закрывает B4 автоматически."]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--template", action="store_true")
    modes.add_argument("--journal", type=Path)
    args = parser.parse_args()
    if args.template:
        print(json.dumps(template(), ensure_ascii=False, indent=2))
        return 0
    try:
        print(summarize(load(args.journal)), end="")
    except (OSError, ValueError, RecursionError):
        parser.exit(2, "invalid or unreadable B4 journal\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

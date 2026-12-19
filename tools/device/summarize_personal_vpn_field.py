"""B5: строгая локальная сводка ручной приёмки персонального VPN.

Не подключается к сети, не принимает адреса, ключи или произвольные заметки.
"""
import argparse
import json
import re
import stat
from pathlib import Path

from device_artifact_digest import artifact_digest, read_bounded_file

SCHEMA = "dppass-personal-vpn-field-v1"
LIMIT = 64 * 1024
MAX_JOURNALS = 16
STATUSES = ("pass", "fail", "not_tested")
PAYLOAD = ("authenticated_handshake", "tcp", "udp", "dns", "expected_egress",
           "ipv6_no_direct_leak", "client_isolation")
CASES = {
    "lan_direct": PAYLOAD + ("exact_listener", "stop_cleanup"),
    "wan_direct": PAYLOAD,
    "wan_relay": PAYLOAD + ("trusted_tls", "role_isolation"),
    "cgnat_relay": PAYLOAD + ("no_inbound_mapping",),
    "symmetric_nat_relay": PAYLOAD,
    "udp_filtered_relay": PAYLOAD,
    "roaming": ("wifi_to_mobile", "mobile_to_wifi", "same_keys", "direct_to_relay",
                "relay_to_direct", "tcp_recovery", "udp_recovery", "no_direct_leak"),
    "admission": ("client_qr_camera", "server_qr_camera", "wrong_password_refused",
                  "wrong_tls_hostname_refused", "invalid_code_refused",
                  "expired_token_refused", "revoked_client_refused"),
    "lifecycle": ("process_restart", "stop_cleanup", "reboot_cleanup", "soak",
                  "battery_observed", "load_observed"),
}
RECOVERY = ("wifi_to_mobile", "mobile_to_wifi", "direct_to_relay", "relay_to_direct")
ARTIFACT_KEYS = ("client_apk_sha256", "server_apk_sha256", "relay_distribution_sha256")


def template():
    return {
        "schema": SCHEMA,
        "client_apk_sha256": "",
        "server_apk_sha256": "",
        "relay_distribution_sha256": "",
        "client_android_sdk": None,
        "server_android_sdk": None,
        "observations": {context: dict.fromkeys(cases, "not_tested")
                         for context, cases in CASES.items()},
        "recovery_ms": dict.fromkeys(RECOVERY),
        "soak_minutes": None,
    }


def artifact_digests(paths):
    if len(paths) != len(ARTIFACT_KEYS):
        raise ValueError("all three artifact roles required")
    return dict(zip(ARTIFACT_KEYS, map(artifact_digest, paths)))


def prepared_template(paths, client_sdk, server_sdk):
    value = template()
    value.update(artifact_digests(paths))
    value["client_android_sdk"] = client_sdk
    value["server_android_sdk"] = server_sdk
    return validate(value)


def check_artifacts(value, paths):
    validate(value)
    actual = artifact_digests(paths)
    if any(value[key] != actual[key] for key in ARTIFACT_KEYS):
        raise ValueError("artifact SHA-256 mismatch")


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


def bounded_int(value, low, high):
    return type(value) is int and low <= value <= high


def validate(value):
    exact_keys(value, template())
    if value["schema"] != SCHEMA:
        raise ValueError("unsupported schema")
    for key in ARTIFACT_KEYS:
        digest = value[key]
        if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
            raise ValueError("artifact SHA-256 required")
    for key in ("client_android_sdk", "server_android_sdk"):
        if not bounded_int(value[key], 26, 99):
            raise ValueError("Android SDK required")
    obs = value["observations"]
    exact_keys(obs, CASES)
    for context, cases in CASES.items():
        exact_keys(obs[context], cases)
        if any(status not in STATUSES for status in obs[context].values()):
            raise ValueError("invalid status")
    exact_keys(value["recovery_ms"], RECOVERY)
    for case, elapsed in value["recovery_ms"].items():
        if obs["roaming"][case] == "pass":
            if not bounded_int(elapsed, 0, 3600000):
                raise ValueError("successful recovery requires elapsed ms")
        elif elapsed is not None:
            raise ValueError("elapsed ms requires successful recovery")
    soak = value["soak_minutes"]
    if obs["lifecycle"]["soak"] == "pass":
        if not bounded_int(soak, 1, 10080):
            raise ValueError("successful soak requires measured minutes")
    elif soak is not None:
        raise ValueError("soak duration requires successful soak")
    return value


def load(path):
    raw = read_bounded_file(path, LIMIT)
    return validate(json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object))


def summarize(value):
    validate(value)
    failed, missing = [], []
    counts = dict.fromkeys(STATUSES, 0)
    for context, cases in CASES.items():
        for case in cases:
            status = value["observations"][context][case]
            counts[status] += 1
            if status == "fail":
                failed.append(context + "/" + case)
            elif status == "not_tested":
                missing.append(context + "/" + case)
    return {
        "schema": SCHEMA + "-summary",
        "scope": "operator_reported_observations_only",
        "artifacts": {key: value[key] for key in (
            "client_apk_sha256", "server_apk_sha256", "relay_distribution_sha256",
            "client_android_sdk", "server_android_sdk")},
        "counts": counts,
        "failed": failed,
        "not_tested": missing,
        "recovery_ms": value["recovery_ms"],
        "soak_minutes": value["soak_minutes"],
        "result": "FAIL" if failed else "INCOMPLETE" if missing else "ALL_REPORTED_PASS",
        "release_ready": False,
    }


def measurement_summary(samples):
    """Descriptive counts and range; missing measurements are never zero."""
    return {
        "measured": len(samples),
        "minimum": min(samples) if samples else None,
        "maximum": max(samples) if samples else None,
    }


def case_coverage(values):
    """Count reports per case, not combined acceptance or independent devices."""
    return {
        context: {
            case: {
                status: sum(value["observations"][context][case] == status
                            for value in values)
                for status in STATUSES
            }
            for case in cases
        }
        for context, cases in CASES.items()
    }


def distinct_journal_paths(paths):
    """Reject repeated paths and aliases of the same regular file."""
    if not 1 <= len(paths) <= MAX_JOURNALS:
        raise ValueError("invalid number of journals")
    resolved = set()
    identities = set()
    for path in paths:
        canonical = path.resolve(strict=True)
        info = canonical.stat()
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("journal must be a regular file")
        identity = (info.st_dev, info.st_ino)
        if canonical in resolved or identity in identities:
            raise ValueError("duplicate journal file")
        resolved.add(canonical)
        identities.add(identity)


def summarize_matrix(values, actual):
    """Report each journal independently; never merge partial observations."""
    if not 1 <= len(values) <= MAX_JOURNALS:
        raise ValueError("invalid number of journals")
    exact_keys(actual, ARTIFACT_KEYS)
    reports = []
    for value in values:
        validate(value)
        if any(value[key] != actual[key] for key in ARTIFACT_KEYS):
            raise ValueError("artifact SHA-256 mismatch")
        reports.append(summarize(value))
    results = [report["result"] for report in reports]
    result = "FAIL" if "FAIL" in results else "INCOMPLETE" if "INCOMPLETE" in results else "ALL_REPORTED_PASS"
    return {
        "schema": SCHEMA + "-matrix",
        "scope": "separate_operator_reported_journals_only",
        "local_artifact_bytes": "MATCH",
        "artifacts": dict(actual),
        "independent_devices_verified": False,
        "journals": reports,
        "case_coverage": case_coverage(values),
        "measurements": {
            "recovery_ms": {
                case: measurement_summary([value["recovery_ms"][case] for value in values
                                           if value["recovery_ms"][case] is not None])
                for case in RECOVERY
            },
            "soak_minutes": measurement_summary([value["soak_minutes"] for value in values
                                                  if value["soak_minutes"] is not None]),
        },
        "result": result,
        "release_ready": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--template", action="store_true")
    modes.add_argument("--journal", type=Path)
    modes.add_argument("--matrix", type=Path, nargs="+", help="separate journals of the same three artifacts, max 16")
    parser.add_argument("--artifacts", nargs=3, type=Path,
                        metavar=("CLIENT_APK", "SERVER_APK", "RELAY_DISTRIBUTION"))
    parser.add_argument("--client-sdk", type=int)
    parser.add_argument("--server-sdk", type=int)
    args = parser.parse_args()
    sdk_given = args.client_sdk is not None or args.server_sdk is not None
    if args.template:
        if bool(args.artifacts) != sdk_given or (
                args.artifacts and (args.client_sdk is None or args.server_sdk is None)):
            parser.error("prepared template requires all artifacts and both SDKs")
        try:
            value = (prepared_template(args.artifacts, args.client_sdk, args.server_sdk)
                     if args.artifacts else template())
        except (OSError, ValueError, RecursionError):
            parser.exit(2, "invalid or unreadable B5 candidate artifacts\n")
        print(json.dumps(value, indent=2))
        return 0
    if sdk_given:
        parser.error("SDK options belong to --template; journal SDKs are not overwritten")
    if args.matrix and (not args.artifacts or len(args.matrix) > MAX_JOURNALS):
        parser.error("--matrix requires all three artifacts and at most 16 journals")
    try:
        if args.matrix:
            distinct_journal_paths(args.matrix)
            actual = artifact_digests(args.artifacts)
            report = summarize_matrix([load(path) for path in args.matrix], actual)
        else:
            value = load(args.journal)
            if args.artifacts:
                check_artifacts(value, args.artifacts)
            report = summarize(value)
    except (OSError, ValueError, RecursionError):
        parser.exit(2, "invalid or unreadable B5 journal/artifacts, or SHA-256 mismatch\n")
    report["local_artifact_bytes"] = "MATCH" if args.artifacts else "NOT_CHECKED"
    print(json.dumps(report, indent=2))
    return 0 if report["result"] == "ALL_REPORTED_PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())

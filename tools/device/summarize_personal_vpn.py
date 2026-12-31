"""Allowlisted synthetic personal VPN acceptance evidence. No raw logs in report."""
import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

JVM = {
    "client_bundle": ("connection", "PersonalVpnClientBundleTest", "encryptedClientOnlyTransferRequiresIndependentIdentity"),
    "server_bundle": ("connection", "PersonalVpnServerBundleTest", "roleSeparationAndExactLiveRoster"),
    "qr_roundtrip": ("cli", "RelayBundleQrTest", "encryptedEnvelopeQrRoundTripAndNoOverwrite"),
    "pair_isolation": ("connection", "PersonalVpnRelayApiTest", "remoteAdmissionIsOneShotAndCannotSelectAnotherPair"),
    "probe_no_consumption": ("cli", "RelayTlsServerTest", "remoteProbeAuthenticatesWithoutConsumingInitialAttach"),
    "native_wg_https": ("connection", "PersonalVpnRelayWireGuardTest", "realWireGuardHandshakeAndPayloadThroughHttpsRelay"),
    "native_wg_cli": ("cli", "RelayTlsServerTest", "nativeWireGuardPayloadThroughActualCliListener"),
    "native_wg_persistent": ("cli", "RelayTlsServerTest", "nativeWireGuardPayloadThroughPersistentCliListener"),
    "recovery_tls": ("cli", "RelayTlsServerTest", "recoveryThroughActualTlsRetiresOnlyOldRole"),
    "long_lifetime": ("connection", "PersonalVpnRelayTest", "explicitLongLifetimeDoesNotExtendUnusedAttachOrDefaultPairs"),
    "tls_deadline": ("cli", "RelayTlsServerTest", "stalledHandshakeAndBodyAreRetired"),
    "batch_payload": ("cli", "RelayTlsServerTest", "measuresPersistentBurstBatchAgainstDuplex"),
}
GO = {
    "direct_relay_direct": "TestDualIngressRoaming",
    "single_ingress_contract": "TestDualIngressContract",
    "egress_policy": "TestEgressPolicy",
}
METRIC = re.compile(
    r"^CLI_WIREGUARD(?P<persistent>_PERSISTENT)? RELAY_METRICS "
    r"tcp_connect_echo_ms=(?P<tcp>[0-9]{1,9}) udp_echo_ms=(?P<udp>[0-9]{1,9}) "
    r"dns_ms=(?P<dns>[0-9]{1,9}) forwarded=(?P<forwarded>[0-9]{1,9}) "
    r"handshakes=(?P<handshakes>[0-9]{1,9})$"
)
DIRECT = re.compile(r"DUAL_UDP_METRIC phase=(direct_initial|local_bridge|direct_return) elapsed_ms=([0-9]{1,9})\s*$")
MAX_INPUT = 16 * 1024 * 1024


def read_bounded(path):
    with path.open("rb") as stream:
        data = stream.read(MAX_INPUT + 1)
    if len(data) > MAX_INPUT:
        raise ValueError("evidence too large")
    return data


def single(values):
    return values[0] if len(values) == 1 else "MISSING" if not values else "AMBIGUOUS"


def jvm_evidence(root):
    cases = {key: [] for key in JVM}
    metrics = {"https": [], "persistent": []}
    for module in ("connection", "cli"):
        directory = root / module / "build/test-results/test"
        classes = {cls for mod, cls, _ in JVM.values() if mod == module}
        for path in sorted(directory.glob("TEST-*.xml")):
            if not any(path.name.endswith("." + cls + ".xml") for cls in classes):
                continue
            suite = ET.fromstring(read_bounded(path))
            for case in suite.findall(".//testcase"):
                name = case.get("name", "").removesuffix("()")
                cls = case.get("classname", "").rsplit(".", 1)[-1]
                for key, (mod, wanted_cls, wanted_name) in JVM.items():
                    if (module, cls, name) == (mod, wanted_cls, wanted_name):
                        result = ("FAIL" if case.find("failure") is not None or case.find("error") is not None
                                  else "SKIP" if case.find("skipped") is not None else "PASS")
                        cases[key].append(result)
            if module == "cli" and path.name.endswith(".RelayTlsServerTest.xml"):
                for out in suite.findall(".//system-out"):
                    for line in (out.text or "").splitlines():
                        match = METRIC.fullmatch(line.strip())
                        if match:
                            mode = "persistent" if match["persistent"] else "https"
                            metrics[mode].append({key: int(match[key]) for key in
                                                  ("tcp", "udp", "dns", "forwarded", "handshakes")})
    return {key: single(values) for key, values in cases.items()}, metrics


def go_evidence(path):
    cases = {key: [] for key in GO}
    metrics = {phase: [] for phase in ("direct_initial", "local_bridge", "direct_return")}
    if not path.is_file():
        return {key: "MISSING" for key in GO}, metrics
    for line in read_bounded(path).decode("utf-8").splitlines():
        event = json.loads(line)
        test = event.get("Test")
        for key, name in GO.items():
            if test == name and event.get("Action") in ("pass", "fail", "skip"):
                cases[key].append(event["Action"].upper())
        if test == GO["direct_relay_direct"] and event.get("Action") == "output":
            match = DIRECT.search(event.get("Output", ""))
            if match:
                metrics[match[1]].append(int(match[2]))
    return {key: single(values) for key, values in cases.items()}, metrics


def summarize(root, go_json):
    jvm, relay = jvm_evidence(root)
    go, direct = go_evidence(go_json)
    checks = jvm | go
    for mode, values in relay.items():
        key = "native_wg_cli" if mode == "https" else "native_wg_persistent"
        checks["metrics_" + mode] = ("PASS" if checks[key] == "PASS" and len(values) == 1
                                     and values[0]["forwarded"] >= 4 and values[0]["handshakes"] >= 1
                                     else "MISSING_OR_INVALID")
    checks["metrics_direct"] = ("PASS" if checks["direct_relay_direct"] == "PASS"
                                and all(len(v) == 1 for v in direct.values()) else "MISSING_OR_INVALID")
    passed = all(value == "PASS" for value in checks.values())
    return {
        "schema": "dppass.personal-vpn-host-acceptance.v1",
        "scope": "synthetic_linux_host_only",
        "host_pass": passed,
        "release_ready": False,
        "checks": checks,
        "relay_https_ms": {mode: values[0] for mode, values in relay.items()
                           if checks["metrics_" + mode] == "PASS"},
        "dual_ingress_udp_ms": {phase: values[0] for phase, values in direct.items()
                                if checks["metrics_direct"] == "PASS"},
        "limitations": [
            "DIRECT/local-bridge UDP and CLI TLS measurements use different fixtures; no speedup ratio",
            "Android physical device, real CGNAT, public WAN relay, camera and long soak not verified",
            "No raw test output, endpoints, keys, tokens or user payload in this report",
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--go-json", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = summarize(args.root, args.go_json)
    except (OSError, ValueError, ET.ParseError, TypeError, AttributeError):
        report = {"schema": "dppass.personal-vpn-host-acceptance.v1",
                  "scope": "synthetic_linux_host_only", "host_pass": False,
                  "release_ready": False, "error": "invalid or unreadable test evidence"}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print("Personal VPN synthetic host acceptance:", "PASS" if report["host_pass"] else "FAIL")
    return 0 if report["host_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())

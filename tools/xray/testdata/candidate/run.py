"""Проверка Xray 26.12.22 без изменения зависимостей приложения. Linux, Go 1.27.1."""
import argparse
import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
MODULE = HERE.parents[1]
sys.path.insert(0, str(MODULE))
import check_xray  # noqa: E402

VERSION = "26.12.22"
XRAY = "github.com/xtls/xray-core"
PIN = "v1.260327.1-0.20261222153708-cb0b20ee851d"
# Учитываем изменения транзитивных зависимостей до компиляции.
MANIFEST = {
    "go.mod": "f14445e068308f42063dccfc4fac79ffe5a9361decb0f7e66260eb314f56a71e",
    "go.sum": "02d324ba00a6aa103684f52f8b0a4183c93da5cb94167afd3a490b8bd9dcf2c8",
}


def verify_manifest(work):
    for name, digest in MANIFEST.items():
        if hashlib.sha256((work / name).read_bytes()).hexdigest() != digest:
            raise SystemExit(f"Изменился {name} стенда Xray {VERSION}. Требуется сверка зависимостей.")


def run(work, repeat):
    env = dict(check_xray.go_env(), GOWORK="off", CGO_ENABLED="1")

    def go(*args, **opts):
        subprocess.run(["go", *args], cwd=work, env=env, check=True, **opts)

    # Только подготовка временной копии может изменить её go.mod и go.sum.
    for name in MANIFEST:
        shutil.copyfile(MODULE / name, work / name)
    go("mod", "edit", f"-require={XRAY}@{PIN}")
    go("list", "-mod=mod", "-deps", XRAY + "/main", "github.com/apernet/hysteria/core/v2/server",
       stdout=subprocess.DEVNULL)
    verify_manifest(work)
    go("mod", "verify")
    shutil.copyfile(MODULE / "main.go", work / "main.go")
    shutil.copyfile(HERE / "route_components.go", work / "route_components.go")
    exchange = work / "exchange"
    exchange.mkdir()
    for name in ("conntrack.go", "conntrack_test.go", "service_admission.go", "service_flows.go",
                 "service_admission_test.go", "service_flows_test.go", "service_udp_test.go",
                 "session_activity.go", "session_activity_test.go", "session_dns.go", "mixed_dns_fixture_test.go",
                 "hysteria_upstream.go", "probe.go", "proxy_config.go", "proxy_config_test.go",
                 "service_domain.go", "socks4_client.go", "socks4_outbound.go", "socks4_fixture_test.go",
                 "loopback_fixture_test.go", "http3_payload_linux_test.go", "proxy_dns_fixture_test.go"):
        shutil.copyfile(MODULE / "bridge" / name, exchange / name)
    shutil.copyfile(MODULE.parents[1] / "tests/data/network/socks4-echo.json", work / "socks4-echo.json")
    shutil.copyfile(MODULE.parents[1] / "tests/data/xray/dns/mixed-udp-system/reality-1.json",
                    work / "mixed-dns.json")
    for name in ("session_test.go", "dispatcher_xray.go", "outbound_xray.go", "candidate_test.go", "hysteria_test.go"):
        shutil.copyfile(HERE / "exchange" / name, exchange / name)

    xray = work / "xray"
    probe = work / "probe"
    go("build", "-mod=readonly", "-trimpath", "-o", xray, XRAY + "/main")
    go("build", "-mod=readonly", "-trimpath", "-o", probe, ".")
    if check_xray.verify_corpus(str(xray), str(probe), VERSION, work):
        raise SystemExit(1)

    test = work / "outbounds.test"
    go("test", "-mod=readonly", "-trimpath", "-race", "-vet=all", "-c", "-o", test, "./exchange")
    listed = subprocess.check_output([test, "-test.list=."], cwd=work, env=env, text=True)
    required = {"TestCandidateOutbounds", "TestDPpassProxyConfig", "TestCandidateSessionBoundary",
                "TestSessionActivityStop", "TestDispatchLinksEndTheConnection",
                "TestServiceAdmissionRetiredDispatcher", "TestServiceAdmissionTunUDPChecksEachPeer"}
    missing = required.difference(listed.splitlines())
    if missing:
        raise SystemExit(f"Отсутствуют тесты DPpass: {sorted(missing)}")
    # Системные сертификаты и контроллер сокетов привязаны к процессу.
    for _ in range(repeat):
        subprocess.run([test, "-test.timeout=90s", "-test.v"], cwd=work, env=env, check=True, timeout=100)
    verify_manifest(work)
    print(f"Xray {VERSION}, Hysteria 2, SOCKS4/4a, диспетчер и DNS под -race, прогонов {repeat}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeat", type=int, default=1, help="число запусков теста TCP и UDP")
    args = parser.parse_args()
    if not sys.platform.startswith("linux") or args.repeat < 1:
        parser.error("Нужны Linux и положительное число повторов")
    with tempfile.TemporaryDirectory(prefix="dppass-xray-") as directory:
        run(Path(directory), args.repeat)


if __name__ == "__main__":
    main()

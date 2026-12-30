"""Проверка Xray 26.12.22 без изменения зависимостей приложения. Linux, Go 1.27.1."""
import argparse
from concurrent.futures import ThreadPoolExecutor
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


def compare_retention(work, env):
    # Отдельные программы без -race. Измеряем кучу процесса Go, не RSS.
    for source in (MODULE / "bridge" / "transport_retention_linux_test.go",
                   HERE / "exchange" / "retention_xray_linux_test.go"):
        shutil.copyfile(source, work / "exchange" / source.name)

    cases = []
    for version, module, package, cwd in (
        (check_xray.expected_version(), MODULE, "./bridge", MODULE / "bridge"),
        (VERSION, work, "./exchange", work),
    ):
        binary = work / f"retention-{version}.test"
        subprocess.run(["go", "test", "-mod=readonly", "-trimpath", "-tags=dppass_retention",
                        "-vet=all", "-c", "-o", binary, package], cwd=module, env=env, check=True)
        for mode in ("grpc", "xhttp", "xhttp3"):
            cases.append((version, binary, cwd, mode))

    def measure(case):
        version, binary, cwd, mode = case
        timeout = 390 if mode == "xhttp" else 150
        result = subprocess.run([binary, "-test.run=^TestTransportRetentionComparison$", f"-test.timeout={timeout}s"],
                                cwd=cwd, env=dict(env, DPPASS_RETENTION_MODE=mode), timeout=timeout + 10,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        samples = [line for line in result.stdout.splitlines() if line.startswith(f"retention mode={mode} ")]
        stages = [("active-server", n) for n in (3, 33, 63, 93)] + [("idle-2s", 93), ("idle-67s", 93)]
        if mode == "xhttp":
            stages.append(("idle-307s", 93))
        if version == VERSION:
            stages.extend((stage, 93) for stage in ("control", "outbound-only", "dns-only", "detached"))
        if result.returncode or len(samples) != len(stages) or any(
                f"stage={stage} sessions={count} " not in line for line, (stage, count) in zip(samples, stages)):
            raise SystemExit(f"Не завершён замер {version} {mode}\n{result.stdout[-2000:]}")
        return "\n".join(f"{version} {line}" for line in samples)

    # Начинаем с длинных проверок таймера HTTP/2 у обеих версий.
    cases.sort(key=lambda case: case[-1] != "xhttp")
    with ThreadPoolExecutor(max_workers=3) as pool:
        for report in pool.map(measure, cases):
            print(report, flush=True)


def run(work, repeat, retention, v2fly):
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
    workerproc = work / "workerproc"
    workerproc.mkdir()
    for source in (MODULE / "workerproc").glob("*.go"):
        if not source.name.endswith("_test.go"):
            shutil.copyfile(source, workerproc / source.name)
    for name in ("config_input.go", "failure.go", "service_candidate.go",
                 "worker_udp.go", "worker_outbound.go", "worker_config_linux.go", "worker_companion_linux.go",
                 "worker_binding_linux_test.go", "vmess_tls_linux_test.go", "raw_tls_fixture_linux_test.go",
                 "raw_reality_fixture_linux_test.go",
                 "transport_session.go", "transport_session_linux.go", "transport_session_linux_test.go",
                 "transport_peer_linux_test.go", "https_connect_fixture_test.go",
                 "grpc_stream.go", "https_connect.go", "protect.go", "protector.go",
                 "conntrack.go", "conntrack_test.go", "service_admission.go", "service_flows.go",
                 "service_admission_test.go", "service_flows_test.go", "service_udp_test.go",
                 "session_activity.go", "session_activity_test.go", "session_dns.go", "mixed_dns_fixture_test.go",
                 "hysteria_upstream.go", "probe.go", "proxy_config.go", "proxy_config_test.go",
                 "service_domain.go", "socks4_client.go", "socks4_outbound.go", "socks4_fixture_test.go",
                 "loopback_fixture_test.go", "http3_payload_linux_test.go", "proxy_dns_fixture_test.go"):
        shutil.copyfile(MODULE / "bridge" / name, exchange / name)
    for name in ("socks4-echo.json", "xray-transport-session.json", "xhttp-packet-up.json",
                 "https-connect-session.json", "xray-worker-binding.json", "vmess-tls-session.json"):
        shutil.copyfile(MODULE.parents[1] / "tests/data/network" / name, work / name)
    shutil.copyfile(MODULE.parents[1] / "tests/data/xray/dns/mixed-udp-system/reality-1.json",
                    work / "mixed-dns.json")
    for name in ("transport_xray.go", "transport_test.go", "session_test.go", "dispatcher_xray.go",
                 "worker_xray.go", "worker_test.go", "route_xray.go", "route_test.go",
                 "outbound_xray.go", "candidate_test.go", "hysteria_test.go"):
        shutil.copyfile(HERE / "exchange" / name, exchange / name)

    xray = work / "xray"
    probe = work / "probe"
    go("build", "-mod=readonly", "-trimpath", "-o", xray, XRAY + "/main")
    go("build", "-mod=readonly", "-trimpath", "-o", probe, ".")
    if check_xray.verify_corpus(str(xray), str(probe), VERSION, work):
        raise SystemExit(1)

    # Исполняется отдельным процессом через штатную проверку файла.
    shutil.copytree(HERE / "echo", work / "echo")
    echo = work / "echo-worker"
    go("build", "-mod=readonly", "-trimpath", "-o", echo, "./echo")
    echo.chmod(0o555)
    test = work / "outbounds.test"
    go("test", "-mod=readonly", "-trimpath", "-race", "-vet=all", "-c", "-o", test, "./exchange")
    listed = subprocess.check_output([test, "-test.list=."], cwd=work, env=env, text=True)
    required = {"TestCandidateOutbounds", "TestCandidateTrafficSampling", "TestDPpassProxyConfig", "TestCandidateSessionBoundary",
                "TestWorkerOutboundExactPlaceholder", "TestVMessTLSSession", "TestRawTLSSelection",
                "TestCandidateTransportRollback", "TestCandidateXHTTPInput", "TestGRPCStreamShutdownCancelsBothDirections",
                "TestTransportSessionGuardsStreamBeforeCacheLookup", "TestTransportSessionUnconfirmedDial",
                "TestSessionActivityStop", "TestDispatchLinksEndTheConnection",
                "TestServiceAdmissionRetiredDispatcher", "TestServiceAdmissionTunUDPChecksEachPeer"}
    missing = required.difference(listed.splitlines())
    if missing:
        raise SystemExit(f"Отсутствуют тесты DPpass: {sorted(missing)}")
    # Системные сертификаты и контроллер сокетов привязаны к процессу.
    for _ in range(repeat):
        subprocess.run([test, "-test.timeout=90s", "-test.v"], cwd=work, env=env, check=True, timeout=100)
    if v2fly:
        # Модуль V2Fly собирается своим сценарием в отдельном каталоге.
        # Компоновка обоих ядер в один процесс запрещена.
        for source in (MODULE / "bridge" / "worker_real_link_linux_test.go",
                       HERE / "exchange" / "real_worker_test.go"):
            shutil.copyfile(source, exchange / source.name)
        fixture = work / "worker-bridge.test"
        go("test", "-mod=readonly", "-trimpath", "-race", "-vet=all", "-tags=dppass_v2fly_fixture",
           "-c", "-o", fixture, "./exchange")
        subprocess.run(["bash", MODULE.parent / "v2fly" / "check_candidate.sh", "--xray-fixture", fixture],
                       env=env, check=True)
    if retention:
        compare_retention(work, env)
    verify_manifest(work)
    print(f"Xray {VERSION}, Hysteria 2, SOCKS4/4a, HTTPS CONNECT, транспорты, диспетчер, DNS, "
          f"локальные маршруты и IPC под -race, прогонов {repeat}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeat", type=int, default=1, help="число запусков теста TCP и UDP")
    parser.add_argument("--retention", action="store_true", help="сравнить удержание настроек, горутин и памяти на двух версиях")
    parser.add_argument("--v2fly", action="store_true", help="проверить отдельный V2Fly и VMess/TLS на loopback")
    args = parser.parse_args()
    if not sys.platform.startswith("linux") or args.repeat < 1:
        parser.error("Нужны Linux и положительное число повторов")
    with tempfile.TemporaryDirectory(prefix="dppass-xray-") as directory:
        run(Path(directory), args.repeat, args.retention, args.v2fly)


if __name__ == "__main__":
    main()

"""Проверка Xray 26.12.22 без изменения зависимостей приложения. Linux, Go 1.27.1."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib

HERE = Path(__file__).resolve().parent
MODULE = HERE.parents[1]
sys.path.insert(0, str(MODULE))
import check_xray  # noqa: E402
import native  # noqa: E402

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


def vision_experiment(work, env):
    """Меняются только временные исходники и отдельный файл модуля стенда."""
    def verify(path, digest):
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise SystemExit(f"Изменился {path.name} эксперимента Vision")

    def go(*args):
        return subprocess.check_output(["go", *args], cwd=work, env=env, text=True).strip()

    source = Path(go("list", "-mod=readonly", "-m", "-f", "{{.Dir}}", XRAY))
    patch = MODULE.parents[1] / "docs/research/vision-filter-26.12.22.patch"
    verify(source / "proxy/proxy.go", "bc08b18ee71dc39f142de90d3a31b71190412a4969d94365b80cfc527c98cc70")
    verify(patch, "ed3804963d85d5c9db093527de73c0db7a3540dfe47fa84f4d0b1ab8d62e1956")
    private = work / "vision-core"
    shutil.copytree(source, private, copy_function=shutil.copyfile)
    (private / "proxy").chmod(0o700)
    subprocess.run(["git", "apply", "--no-index", "--unidiff-zero", patch], cwd=private, check=True)
    verify(private / "proxy/proxy.go", "0b4df73737ad8d913b00d8b30e411f8bfd1091c190fd80e6bb7518155c92b54f")
    for suffix in ("mod", "sum"):
        shutil.copyfile(work / ("go." + suffix), work / ("vision." + suffix))
    flag = "-modfile=vision.mod"
    go("mod", "edit", flag, f"-replace={XRAY}@{PIN}=./vision-core")
    if Path(go("list", "-mod=readonly", flag, "-m", "-f", "{{.Dir}}", XRAY)) != private:
        raise SystemExit("Не выбрана отдельная копия Xray для эксперимента Vision")

    def dependencies(*flags):
        modules = go("list", "-mod=readonly", *flags, "-deps", "-test", "-race",
                     "-f", "{{with .Module}}{{.Path}}@{{.Version}}{{end}}", "./peer", "./exchange")
        return set(modules.splitlines())

    if dependencies() != dependencies(flag):
        raise SystemExit("Изменились версии зависимостей эксперимента Vision")
    print("ЭКСПЕРИМЕНТ Vision на обеих сторонах, временная копия Xray", flush=True)
    subprocess.run(["go", "test", "-mod=readonly", flag, "-trimpath", "-race", "-count=1",
                    "-v", XRAY + "/proxy"], cwd=work, env=env, check=True)
    return flag


def pinned_vless_binary(work, env):
    with open(check_xray.CATALOG, "rb") as f:
        versions = tomllib.load(f)["versions"]
    info = json.loads(subprocess.check_output(["go", "list", "-mod=readonly", "-m", "-json", XRAY],
                                              cwd=MODULE, env=env))
    if info.get("Version") != versions["xray-go-module"] or info.get("Replace"):
        raise SystemExit("Для перекрёстной проверки нужен закреплённый модуль Xray без замены")
    # Добавляем только точку входа сервера к тестам закреплённого моста.
    # Код и файлы модуля в рабочей копии остаются прежними.
    binary = work / "pinned.test"
    overlay = work / "pinned.json"
    files = {str(MODULE / "bridge/isolated_peer_test.go"): str(MODULE / "bridge/testdata/retention/peer_test.go.in")}
    overlay.write_text(json.dumps({"Replace": files}), encoding="utf-8")
    subprocess.run(["go", "test", "-mod=readonly", "-overlay", overlay, "-c", "-o", binary, "./bridge"],
                   cwd=MODULE, env=env, check=True)
    listed = subprocess.check_output([binary, "-test.list=."], cwd=work, env=env, text=True)
    required = {"TestIsolatedPayloadPeer", "TestVisionProxyPayload", "TestVisionRealityUDP443RequiresExplicitClientFlow",
                "TestVLESSRealityProxyPayload"}
    if not required.issubset(listed.splitlines()):
        raise SystemExit("Отсутствуют проверки VLESS закреплённого моста")
    return binary


def check_vless(work, env, repeat, mode):
    # Сервер компонуется без адаптеров клиента. Оба процесса обязаны
    # завершиться успешно, включая ошибки детектора при выходе сервера.
    peer = work / "peer"
    peer.mkdir()
    shutil.copyfile(HERE / "peer/server_test.go", peer / "server_test.go")
    shutil.copyfile(MODULE / "bridge/testdata/retention/peer_test.go.in", peer / "peer_test.go")
    exchange = work / "exchange"
    for name in ("probe_fixture_linux_test.go", "payload_matrix_linux_test.go",
                 "isolated_payload_linux_test.go", "vless_fixture_linux_test.go"):
        shutil.copyfile(MODULE / "bridge" / name, exchange / name)
    shutil.copyfile(HERE / "exchange/vless_test.go", exchange / "vless_test.go")
    flags = ["-race"] if mode in ("race", "race-experiment") else []
    if mode == "race-experiment":
        flags.append(vision_experiment(work, env))
    for package, test in (("peer", "TestIsolatedPayloadPeer"), ("exchange", "TestCandidateVLESS")):
        binary = work / (package + ".test")
        subprocess.run(["go", "test", "-mod=readonly", "-trimpath", "-vet=all", *flags,
                        "-c", "-o", binary, "./" + package], cwd=work, env=env, check=True)
        listed = subprocess.check_output([binary, "-test.list=."], cwd=work, env=env, text=True)
        if test not in listed.splitlines():
            raise SystemExit(f"Отсутствует тест {test}")

    def exchange_test(client, server, pattern):
        client_env = dict(env, DPPASS_TLS_TEST_PEER=str(server))
        subprocess.run([client, "-test.run=" + pattern, "-test.timeout=150s", "-test.v"],
                       cwd=work, env=client_env, check=True, timeout=160)

    peer_binary = work / "peer.test"
    pinned = pinned_vless_binary(work, env) if mode == "mixed" else None
    for _ in range(repeat):
        if pinned:
            print(f"Клиент {check_xray.expected_version()}, сервер {VERSION}", flush=True)
            exchange_test(pinned, peer_binary, "^TestVisionProxyPayload$/^reality$")
            exchange_test(pinned, peer_binary, "^(TestVisionRealityUDP443RequiresExplicitClientFlow|TestVLESSRealityProxyPayload)$")
            print(f"Клиент {VERSION}, сервер {check_xray.expected_version()}", flush=True)
        exchange_test(work / "exchange.test", pinned or peer_binary, "^TestCandidateVLESS$")
    print(f"Xray {VERSION}, VLESS и Vision через REALITY, режим {mode}, прогонов {repeat}")


def stage_bridge(work):
    """Один набор исходников для JVM и Android. Меняются только адаптеры API."""
    for package in ("jni", "localdpi", "zapret2"):
        shutil.copytree(MODULE / package, work / package,
                        ignore=shutil.ignore_patterns("*_test.go", "testdata"))
    bridge = work / "bridge"
    bridge.mkdir()
    replaced = {"bridge_xray.go", "dispatcher_xray.go", "outbound_xray.go", "transport_xray.go",
                "session_dns_xray.go", "session_features.go", "worker_instance_linux.go", "xhttp_xray_linux.go"}
    for source in (MODULE / "bridge").glob("*.go"):
        if source.name not in replaced and not source.name.endswith("_test.go"):
            shutil.copyfile(source, bridge / source.name)
    for name in ("dispatcher_xray.go", "route_xray.go", "outbound_xray.go", "transport_xray.go", "worker_xray.go"):
        shutil.copyfile(HERE / "exchange" / name, bridge / name)
    shutil.copyfile(HERE / "bridge/bridge_xray.go", bridge / "bridge_xray.go")


def stage_bridge_tests(work):
    stage_bridge(work)
    bridge = work / "bridge"
    shutil.copyfile(HERE / "bridge/service_pipe_test.go", bridge / "service_pipe_test.go")
    for name in ("bridge_test.go", "policy_off_test.go", "conntrack_test.go", "dns_generation_test.go",
                 "probe_fixture_linux_test.go", "probe_test.go", "service_admission_test.go", "service_flows_test.go",
                 "service_udp_test.go", "service_probe_linux_test.go", "udp_local_linux_test.go"):
        shutil.copyfile(MODULE / "bridge" / name, bridge / name)


def check_tun(work, env, repeat):
    """Полный вход Linux. Все изменения интерфейсов ограничены новым netns."""
    stage_bridge_tests(work)
    fixture = "tun_session_linux_test.go"
    shutil.copyfile(MODULE / "bridge" / fixture, work / "bridge" / fixture)
    script = """
        ip link set lo up
        ip tuntap add dev dp-test0 mode tun
        ip addr add 192.0.2.1/30 dev dp-test0
        ip -6 addr add 2001:db8::1/64 dev dp-test0 nodad
        ip link set dp-test0 mtu 1500 up
        exec "$1" -test.run='^TestTunSessionUDP$' -test.v -test.timeout=30s
    """
    for module, version in ((work, VERSION), (MODULE, check_xray.expected_version())):
        binary = work / f"tun-{version}.test"
        subprocess.run(["go", "test", "-mod=readonly", "-trimpath", "-race", "-vet=all",
                        "-tags=dppass_tun_fixture", "-c", "-o", binary, "./bridge"],
                       cwd=module, env=env, check=True)
        listed = subprocess.check_output([binary, "-test.list=."], cwd=work, env=env, text=True)
        if "TestTunSessionUDP" not in listed.splitlines():
            raise SystemExit("Отсутствует проверка TUN")
        tun_env = dict(env, DPPASS_TEST_XRAY_VERSION=version)
        for _ in range(repeat):
            subprocess.run(["unshare", "--user", "--map-root-user", "--net", "--",
                            "sh", "-ec", script, "tun", binary], cwd=work, env=tun_env, check=True, timeout=40)
        print(f"Xray {version}, TUN Linux и UDP под -race, прогонов {repeat}", flush=True)


def check_bridge(work, env, repeat):
    headers = native.jni_headers()
    jdk = Path(headers[0]).parent / "bin"
    machine = native.HOST_MACHINES.get(os.uname().machine)
    if machine is None:
        raise SystemExit("Неизвестная архитектура JVM хоста")
    stage_bridge_tests(work)
    binary = work / "bridge.test"
    subprocess.run(["go", "test", "-mod=readonly", "-race", "-trimpath", "-vet=all", "-c", "-o", binary,
                    "./bridge"], cwd=work, env=env, check=True)
    listed = subprocess.check_output([binary, "-test.list=."], cwd=work, env=env, text=True).splitlines()
    required = {"TestSingleInstanceAndPartialValidation", "TestUncertainCoreCleanupRemainsOccupied",
                "TestProductionBuildRejectsLoopbackInbound", "TestServiceProbeRejectsStaleTokenAndLiveFirewall",
                "TestDNSProbeGenerationStopDuringQuery", "TestUDPStopLocalSOCKS", "TestUDPStopDuringBurst"}
    if missing := required.difference(listed):
        raise SystemExit(f"Отсутствуют тесты моста: {sorted(missing)}")
    library = work / native.LIBRARY
    cgo = dict(env, CGO_CFLAGS=" ".join(f"-I{h}" for h in headers))
    subprocess.run(["go", "build", "-mod=readonly", *native.BUILD_FLAGS, "-o", library, "./jni"],
                   cwd=work, env=cgo, check=True)
    _, _, exports = native.check_library(str(library), machine, True, 1, linux=True)
    fixture = MODULE.parent / "v2fly/jni-fixture"
    subprocess.run([jdk / "javac", "-encoding", "UTF-8", "-d", work, fixture / "SocketProtector.java",
                    fixture / "XrayJni.java", HERE / "bridge/LocalBridge.java"], cwd=work, env=env, check=True)
    assets = work / "assets"
    assets.mkdir()
    for _ in range(repeat):
        # Относительные пути эталонов те же, что у go test ./bridge в проекте.
        subprocess.run([binary, "-test.v", "-test.timeout=120s"], cwd=MODULE / "bridge",
                       env=env, check=True, timeout=130)
        subprocess.run([jdk / "java", "-cp", work, "com.dpsmpx.dppass.engine.xray.LocalBridge", library,
                        VERSION, assets, MODULE.parents[1] / "tests/data/network/xray-udp-stop.json"],
                       cwd=work, env=env, check=True, timeout=45)
    print(f"Xray {VERSION}, мост Linux под -race, функций JNI {exports}, прогонов Go и JVM {repeat}")


def verify_android_build(info, abi, pin, sums):
    """Проверяем саму .so, включая фактический модуль ядра после компоновки."""
    settings = {s["Key"]: s["Value"] for s in info["Settings"]}
    arch, extra, _, _, _ = native.ABIS[abi]
    expected = {"GOOS": "android", "GOARCH": arch, "CGO_ENABLED": "1",
                "-buildmode": "c-shared", "-tags": "localdpi_native", "-trimpath": "true"}
    if info["Path"] != "github.com/dpsmpx/dppass/tools/xray/jni" or not expected.items() <= settings.items():
        raise ValueError(f"{abi}: неверные параметры сборки JNI")
    if "GOARM" in extra and settings.get("GOARM", "").split(",")[0] != extra["GOARM"]:
        raise ValueError(f"{abi}: ожидался ARMv7")
    modules = {}
    for dep in info["Deps"]:
        path, version = dep["Path"], dep["Version"]
        if "Replace" in dep or path in modules:
            raise ValueError(f"{abi}: замена или повтор зависимости {path}")
        if f"{path} {version} {dep.get('Sum', '')}" not in sums:
            raise ValueError(f"{abi}: нет суммы {path}@{version} в go.sum")
        modules[path] = version
    if modules.get(XRAY) != pin:
        raise ValueError(f"{abi}: в JNI ожидался модуль {XRAY}@{pin}")
    return modules


def compare_android(work, env, abis):
    import android_notices

    stage_bridge(work)
    # Сохраняем расположение входов native.py и относительных include
    # из localdpi/native. Готовая библиотека не попадает во входы Gradle.
    root = work.parents[1]
    for source in (MODULE / "native.py", MODULE / "goenv.py", Path(native.CATALOG), Path(native.KOTLIN_JNI),
                   *(MODULE.parent / "localdpi" / name for name in (
                       "packet_inspect.c", "packet_inspect.h", "vendor/byedpi/packets.c",
                       "vendor/byedpi/packets.h", "vendor/byedpi/LICENSE"))):
        target = root / source.relative_to(MODULE.parents[1])
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)

    versions = native.catalog_versions()
    # sdk.dir может быть задан только в local.properties проекта.
    # Передаём сборщикам один путь к SDK, не копируя локальные настройки.
    ndk, _ = native.ndk_dir(versions)
    sdk = Path(ndk).absolute().parents[1]
    pins = ((MODULE, versions["xray-go-module"]), (work, PIN))
    subprocess.run(["go", "mod", "verify"], cwd=MODULE, env=env, check=True)
    for abi in abis:
        arch, extra, triple, _, _ = native.ABIS[abi]
        cc = Path(ndk) / "toolchains/llvm/prebuilt/linux-x86_64/bin" / f"{triple}{versions['android-minSdk']}-clang"
        sizes = []
        graphs = []
        bundles = []
        for module, pin in pins:
            sums = set((module / "go.sum").read_text().splitlines())
            with tempfile.TemporaryDirectory(dir=root) as output:
                print(f"Android {abi}, {pin}", flush=True)
                # Сборщик всё равно применяет -a из-за внешних исходников C.
                # Не накапливаем кэши шести полных пересборок в системе.
                build_env = dict(env, ANDROID_HOME=str(sdk), GOCACHE=str(Path(output) / "cache"))
                subprocess.run([sys.executable, "native.py", "android", "--out", output, "--abi", abi,
                                "--experimental-localdpi-native"], cwd=module, env=build_env, check=True)
                library = Path(output) / abi / native.LIBRARY
                info = json.loads(subprocess.check_output(["go", "version", "-m", "-json", library],
                                                          cwd=module, env=env))
                graphs.append(verify_android_build(info, abi, pin, sums))
                target = dict(build_env, GOOS="android", GOARCH=arch, CC=str(cc), **extra)
                texts, count = android_notices.audit(module, target, graphs[-1], module == work)
                bundles.append(texts)
                print(f"{abi}: сверено модулей {len(texts)}, вложенных уведомлений {count}", flush=True)
                sizes.append(library.stat().st_size)
        before, after = graphs
        if bundles[0] != bundles[1]:
            raise ValueError(f"{abi}: изменился состав модулей или содержимое уведомлений, требуется сверка D-18")
        print(f"{abi}: модулей {len(before)} → {len(after)}")
        for path in sorted(before.keys() | after.keys()):
            if before.get(path) != after.get(path):
                print(f"  {path}: {before.get(path, '—')} → {after.get(path, '—')}")
        print(f"{abi}: {check_xray.expected_version()} {sizes[0]}, {VERSION} {sizes[1]}, "
              f"изменение {sizes[1] - sizes[0]:+d} байт", flush=True)


def run(work, repeat, retention, v2fly, vless=None, bridge=False, android=None, tun=False):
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
    for name in ("transport_xray.go", "transport_test.go", "session_test.go", "session_builder_test.go", "dispatcher_xray.go",
                 "worker_xray.go", "worker_test.go", "route_xray.go", "route_test.go",
                 "outbound_xray.go", "candidate_test.go", "hysteria_test.go"):
        shutil.copyfile(HERE / "exchange" / name, exchange / name)

    xray = work / "xray"
    probe = work / "probe"
    go("build", "-mod=readonly", "-trimpath", "-o", xray, XRAY + "/main")
    go("build", "-mod=readonly", "-trimpath", "-o", probe, ".")
    if check_xray.verify_corpus(str(xray), str(probe), VERSION, work):
        raise SystemExit(1)

    if tun:
        check_tun(work, env, repeat)
        verify_manifest(work)
        return
    if android:
        compare_android(work, env, native.ABIS if android == "all" else [android])
        verify_manifest(work)
        return
    if bridge:
        check_bridge(work, env, repeat)
        verify_manifest(work)
        return
    if vless:
        check_vless(work, env, repeat, vless)
        verify_manifest(work)
        return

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
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--bridge", action="store_true", help="проверить мост и JNI в JVM Linux после корпуса")
    modes.add_argument("--tun", action="store_true", help="проверить UDP через TUN обеих версий в отдельном netns")
    modes.add_argument("--android", nargs="?", const="all", choices=["all", *native.ABIS],
                        help="сравнить JNI обеих версий на Android для выбранного ABI или всех трёх")
    modes.add_argument("--vless", choices=("delivery", "mixed", "race", "race-experiment"),
                        help="отдельная проверка VLESS и Vision после корпуса. Режим mixed проверяет обе версии "
                             "в обоих направлениях. Режимы race включают детектор "
                             "на обеих сторонах, race-experiment применяет патч только к временной копии Xray")
    args = parser.parse_args()
    if not sys.platform.startswith("linux") or args.repeat < 1:
        parser.error("Нужны Linux и положительное число повторов")
    if args.android and args.repeat != 1:
        parser.error("--android выполняет сборку без повторов")
    if (args.android or args.tun or args.bridge or args.vless) and (args.retention or args.v2fly):
        parser.error("Выбранный режим выполняется отдельно от --retention и --v2fly")
    with tempfile.TemporaryDirectory(prefix="dppass-xray-") as directory:
        work = Path(directory)
        if args.android:
            work = work / "tools/xray"
            work.mkdir(parents=True)
        run(work, **vars(args))


if __name__ == "__main__":
    main()

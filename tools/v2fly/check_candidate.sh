#!/usr/bin/env bash
# Stand only, no APK/native packaging; Xray and V2Fly remain separate binaries.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
if (( $# != 0 )); then
  [[ $# == 2 && $1 == --xray-fixture && $2 == /* && -x $2 && -f $2 ]] || exit 2
fi
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
revision=b53bebbb859f2970e99432d53047a1bb8620e987
git -C "$tmp" init -q
git -C "$tmp" fetch --quiet --depth=1 https://github.com/v2fly/v2ray-core.git "$revision"
git -C "$tmp" checkout --quiet --detach FETCH_HEAD
test "$(git -C "$tmp" rev-parse HEAD)" = "$revision"
grep -Fq 'The MIT License (MIT)' "$tmp/LICENSE"
mkdir "$tmp/dppass-worker" "$tmp/dppass-workerproc"
cp "$root"/tools/v2fly/worker/*.go "$tmp/dppass-worker/"
cp "$root"/tools/xray/workerproc/*.go "$tmp/dppass-workerproc/"
cd "$tmp"
export GOWORK=off GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org
export GOPRIVATE='' GONOSUMDB='' GONOPROXY='' GOFLAGS=-mod=readonly CGO_ENABLED=0
go build -trimpath -o "$tmp/dppass-v2fly" ./dppass-worker
go mod verify
git diff --exit-code -- go.mod go.sum
go version -m "$tmp/dppass-v2fly"
deps="$(go list -deps ./dppass-worker)"
if grep -q '^github.com/xtls/xray-core' <<< "$deps"; then
  echo 'Xray must not be linked in the separate V2Fly candidate' >&2
  exit 1
fi
# Record the actual linked dependency versions for the separate license audit.
go list -deps -f '{{with .Module}}{{.Path}} {{.Version}}{{end}}' ./dppass-worker | sort -u
# По явному запросу стенда нового API проверяем его тестовый мост.
# Штатный запуск ниже по-прежнему проверяет закреплённый мост и JNI.
if (( $# == 2 )); then
  DPPASS_V2FLY_WORKER="$tmp/dppass-v2fly" DPPASS_XRAY_FIXTURE="$2" \
    go test -v -count=1 -timeout=150s -run '^TestXrayToRealV2Fly$' ./dppass-worker
  exit 0
fi
# Build the bridge in its own module; never import both cores in one binary.
(cd "$root/tools/xray" && CGO_ENABLED=1 go test -c -tags dppass_v2fly_fixture -o "$tmp/dppass-xray-fixture" ./bridge)
DPPASS_V2FLY_WORKER="$tmp/dppass-v2fly" DPPASS_XRAY_FIXTURE="$tmp/dppass-xray-fixture" go test -v -count=1 -timeout=150s ./dppass-worker
# Native JNI smoke without an additional Gradle build. Use the same
# pinned worker binary, not a mock executable or the TLS launcher.
chmod 0555 "$tmp/dppass-v2fly"
jdk="${JAVA_HOME:-$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")}"
(cd "$root/tools/xray" && CGO_ENABLED=1 CGO_CFLAGS="-I$jdk/include -I$jdk/include/linux" go build -buildmode=c-shared -o "$tmp/libdppassxray.so" ./jni)
mkdir "$tmp/jni-classes" "$tmp/jni-assets"
"$jdk/bin/javac" -d "$tmp/jni-classes" "$root/tools/v2fly/jni-fixture/SocketProtector.java" "$root/tools/v2fly/jni-fixture/XrayJni.java"
"$jdk/bin/java" -cp "$tmp/jni-classes" com.dpsmpx.dppass.engine.xray.XrayJni "$tmp/libdppassxray.so" "$tmp/dppass-v2fly" "$tmp/jni-assets"
echo 'V2Fly isolated candidate tests passed; not an APK acceptance'

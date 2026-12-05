#!/usr/bin/env bash
# D-142: stand only, no APK/native packaging, no Xray in the candidate.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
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
DPPASS_V2FLY_WORKER="$tmp/dppass-v2fly" go test -v -count=1 -timeout=90s ./dppass-worker
echo 'V2Fly isolated candidate tests passed; not an APK acceptance'

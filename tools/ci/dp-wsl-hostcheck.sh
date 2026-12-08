#!/usr/bin/env bash
# Run the exact CI revision in WSL's Linux filesystem, not the Windows checkout.
set -euo pipefail
bundle="${1:?bundle}"
expected="${2:?commit}"
report="${3:?report directory}"
[[ "$expected" =~ ^[0-9a-f]{40}$ ]]
test -f "$bundle"
test -d "$report"
test "$(id -u)" -ne 0 || { echo 'Run WSL as an ordinary user, not root.'; exit 1; }
umask 077
work="$(mktemp -d "$HOME/dppass-ci.XXXXXXXX")"
trap 'rm -rf -- "$work"' EXIT
git clone --quiet --no-checkout "$bundle" "$work/repo"
cd "$work/repo"
git checkout --quiet --detach "$expected"
test "$(git rev-parse HEAD)" = "$expected"
test -z "$(git status --porcelain)"
git remote remove origin
# WSL-native tools only. Never invoke Windows SDK binaries under Linux.
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$HOME/.local/bin:$HOME/go/bin"
if [[ -n "${JAVA_HOME:-}" ]]; then export PATH="$JAVA_HOME/bin:$PATH"; fi
for dir in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "$HOME/Android/Sdk" "$HOME/android-sdk" /opt/android-sdk /usr/local/lib/android/sdk; do
  if [[ -n "$dir" && -f "$dir/platforms/android-36/android.jar" && -x "$dir/build-tools/36.0.0/aapt2" ]]; then
    export ANDROID_HOME="$dir" ANDROID_SDK_ROOT="$dir"
    break
  fi
done
# No privileged installation, no system settings changes. Missing tools are
# reported as failed required gates by dpv full --ci.
printf 'WSL Linux hostcheck at %s\n' "$expected"
for tool in java go python3 cc git; do
  if command -v "$tool" >/dev/null; then printf '%s: available\n' "$tool"; else printf '%s: missing\n' "$tool"; fi
done
set +e
bash tools/hostcheck/run.sh --full 2>&1 | tee "$report/hostcheck.log"
status=${PIPESTATUS[0]}
set -e
if [[ -d build/dpv/full ]]; then
  cp -R build/dpv/full "$report/full"
fi
exit "$status"

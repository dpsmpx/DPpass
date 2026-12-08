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
if [[ -n "${JAVA_HOME:-}" && -x "$JAVA_HOME/bin/javac" ]]; then
  export PATH="$JAVA_HOME/bin:$PATH"
else
  unset JAVA_HOME
fi
if [[ -x /usr/local/go/bin/go ]]; then export PATH="/usr/local/go/bin:$PATH"; fi
for dir in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "$HOME/Android/Sdk" "$HOME/android-sdk" /opt/android-sdk /usr/local/lib/android/sdk; do
  if [[ -n "$dir" && -f "$dir/platforms/android-36/android.jar" && -x "$dir/build-tools/36.0.0/aapt2" ]]; then
    export ANDROID_HOME="$dir" ANDROID_SDK_ROOT="$dir"
    break
  fi
done
# No privileged installation, no system settings changes. Missing tools are
# reported as failed required gates by dpv full --ci.
printf 'WSL Linux hostcheck at %s\n' "$expected"
missing=0
{
  for tool in java javac go python3 cc git; do
    if command -v "$tool" >/dev/null; then
      printf '%s: available\n' "$tool"
    else
      printf '%s: missing\n' "$tool"
      missing=1
    fi
  done
  if command -v javac >/dev/null && ! javac -version 2>&1 | grep -Eq '^javac 21([.]|$)'; then
    echo 'JDK 21 compiler required'
    missing=1
  fi
  if ! bash tools/hostcheck/steps.sh android-sdk || [[ ! -x "${ANDROID_HOME:-}/build-tools/36.0.0/aapt2" ]]; then
    echo 'Linux Android SDK platform 36 and build-tools 36.0.0 required'
    missing=1
  fi
  if ! bash tools/hostcheck/steps.sh android-ndk; then
    echo 'Pinned Linux Android NDK required (see gradle/libs.versions.toml)'
    missing=1
  fi
  if (( missing )); then
    echo 'Required tools missing: full hostcheck not ready. Static checks will still run.'
  fi
} > "$report/environment.txt"
cat "$report/environment.txt"
if (( missing )); then
  bash tools/hostcheck/run.sh --quick 2>&1 | tee "$report/static.log" || true
  if [[ -d build/dpv/last ]]; then cp -RL build/dpv/last "$report/static"; fi
  exit 1
fi
# Match the former Linux CI: Swing/Wine tests need a virtual display.
hostcheck=(bash tools/hostcheck/run.sh --full)
if command -v xvfb-run >/dev/null && command -v xauth >/dev/null; then
  hostcheck=(xvfb-run --auto-servernum "${hostcheck[@]}")
else
  echo 'Xvfb/xauth unavailable: graphical tests may fail without a display.' | tee -a "$report/environment.txt"
fi
set +e
"${hostcheck[@]}" 2>&1 | tee "$report/hostcheck.log"
status=${PIPESTATUS[0]}
set -e
if [[ -d build/dpv/full ]]; then
  cp -R build/dpv/full "$report/full"
fi
exit "$status"

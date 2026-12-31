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
# Prefer a complete Linux JDK 21, including non-default installations.
jdk_candidates=("${JAVA_HOME:-}")
if command -v javac >/dev/null; then
  jdk_candidates+=("$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")")
fi
jdk_candidates+=("$HOME"/.local/jdks/* "$HOME"/.jdks/* /usr/lib/jvm/* /opt/jdk* /opt/java/*)
unset JAVA_HOME
for dir in "${jdk_candidates[@]}"; do
  if [[ -n "$dir" && -x "$dir/bin/java" && -x "$dir/bin/javac" ]] &&
    "$dir/bin/javac" -version 2>&1 | grep -Eq '^javac 21([.]|$)'; then
    export JAVA_HOME="$dir" PATH="$dir/bin:$PATH"
    break
  fi
done
for dir in /usr/local/go/bin /opt/go/bin "$HOME/.local/go/bin"; do
  if [[ -x "$dir/go" ]]; then export PATH="$dir:$PATH"; break; fi
done
# Prefer an SDK with all pinned components; do not let an incomplete earlier SDK hide one.
ndk_version="$(sed -n 's/^android-ndk *= *"\(.*\)"/\1/p' gradle/libs.versions.toml)"
test -n "$ndk_version"
sdk_candidates=("${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "$HOME/Android/Sdk" "$HOME/android-sdk" "$HOME/.local/share/android-sdk" /opt/android-sdk /usr/local/lib/android/sdk /usr/lib/android-sdk)
unset ANDROID_HOME ANDROID_SDK_ROOT
partial_sdk=""
for dir in "${sdk_candidates[@]}"; do
  if [[ -n "$dir" && -f "$dir/platforms/android-36/android.jar" && -x "$dir/build-tools/36.0.0/aapt2" ]]; then
    if [[ -z "$partial_sdk" ]]; then partial_sdk="$dir"; fi
    if [[ -f "$dir/ndk/$ndk_version/source.properties" && -x "$dir/ndk/$ndk_version/toolchains/llvm/prebuilt/linux-x86_64/bin/clang" ]]; then
      export ANDROID_HOME="$dir" ANDROID_SDK_ROOT="$dir"
      break
    fi
  fi
done
if [[ -z "${ANDROID_HOME:-}" && -n "$partial_sdk" ]]; then
  export ANDROID_HOME="$partial_sdk" ANDROID_SDK_ROOT="$partial_sdk"
fi
# No privileged installation, no system settings changes. Missing tools are
# reported as failed required gates by dpv full --ci.
printf 'WSL Linux hostcheck at %s\n' "$expected"
missing=0
{
  printf 'WSL distribution: %s\n' "${WSL_DISTRO_NAME:-unknown}"
  printf 'Required Android NDK: %s\n' "$ndk_version"
  for tool in java javac go python3 cc git; do
    if command -v "$tool" >/dev/null; then
      printf '%s: available\n' "$tool"
    else
      printf '%s: missing\n' "$tool"
      missing=1
    fi
  done
  if [[ -z "${JAVA_HOME:-}" ]] || ! javac -version 2>&1 | grep -Eq '^javac 21([.]|$)'; then
    echo 'JDK 21 compiler required'
    missing=1
  fi
  if ! bash tools/hostcheck/steps.sh android-sdk || [[ ! -x "${ANDROID_HOME:-}/build-tools/36.0.0/aapt2" ]]; then
    echo 'Linux Android SDK platform 36 and build-tools 36.0.0 required'
    missing=1
  fi
  if ! bash tools/hostcheck/steps.sh android-ndk || [[ ! -x "${ANDROID_HOME:-}/ndk/$ndk_version/toolchains/llvm/prebuilt/linux-x86_64/bin/clang" ]]; then
    echo 'Pinned Linux Android NDK required (see gradle/libs.versions.toml)'
    missing=1
  fi
  if (( missing )); then
    echo 'Required tools missing: full hostcheck not ready. Static checks will still run.'
    echo 'Provision the reported WSL distribution as the runner user; see docs/PROCESS.md. No packages will be installed by CI.'
  fi
} > "$report/environment.txt"
cat "$report/environment.txt"
if (( missing )); then
  bash tools/hostcheck/run.sh --quick 2>&1 | tee "$report/static.log" || true
  if [[ -d build/dpv/last ]]; then cp -RL build/dpv/last "$report/static"; fi
  exit 1
fi
# Verify the common Go environment policy before invoking the full gate.
python3 tools/xray/test_goenv.py 2>&1 | tee "$report/goenv-test.log"
python3 tools/desktop/test_windows_deps.py 2>&1 | tee "$report/windows-deps-test.log"
python3 tools/device/test_summarize_hotspot_field.py 2>&1 | tee "$report/hotspot-field-test.log"
python3 tools/device/test_summarize_personal_vpn_field.py 2>&1 | tee "$report/personal-vpn-field-test.log"
# Keep only hash-verified input archives between temporary checkouts.
export DPPASS_WINDOWS_DOWNLOADS="$HOME/.cache/dppass/windows-downloads"
mkdir -p "$DPPASS_WINDOWS_DOWNLOADS"
# Diagnose VCS independently of Go build stamping, retaining the exact SHA gate.
{
  git --version
  git log -1 --format='%H:%ct'
  git status --porcelain --untracked-files=normal
} > "$report/git-check.log" 2>&1 || echo 'Git metadata diagnostic failed; see git-check.log.'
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

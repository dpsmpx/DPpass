#!/usr/bin/env bash
# Retry only a Gradle dependency-resolution failure, never a task/test failure.
set -euo pipefail
log="$(mktemp)"
trap 'rm -f "$log"' EXIT
rate_limited=false
mirror_override="${DPPASS_CENTRAL_MIRROR-}"
case "$mirror_override" in
  true|false) central_mirror="$mirror_override" ;;
  "") if [[ "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]; then central_mirror=true; else central_mirror=false; fi ;;
  *) echo "Invalid DPPASS_CENTRAL_MIRROR (expected true or false)" >&2; exit 2 ;;
esac
for attempt in 1 2 3 4; do
  refresh=()
  # Preserve previously resolved artifacts/metadata on the first retry.
  # One refresh may invalidate a cached missing result, but repeated refreshes
  # can amplify repository outages and turn cached artifacts into new failures.
  if (( attempt == 3 )) && [[ "$rate_limited" == false ]]; then refresh=(--refresh-dependencies); fi
  set +e
  DPPASS_CENTRAL_MIRROR="$central_mirror" ./gradlew --no-daemon --console=plain "${refresh[@]}" "$@" 2>&1 | tee "$log"
  status=${PIPESTATUS[0]}
  set -e
  if (( status == 0 )); then exit 0; fi
  if (( attempt == 4 )); then exit "$status"; fi
  # A missing local compiler/toolchain cannot be repaired by repository retries.
  if grep -Eiq 'does not provide the required capabilities:.*JAVA_COMPILER|No matching toolchains found|Cannot find a Java installation' "$log"; then
    exit "$status"
  fi
  # A dependency error elsewhere in the log cannot make a verification,
  # compilation, or test failure safe to retry.
  if grep -Eiq 'Dependency verification failed|^e: |There were failing tests| > .* FAILED$|[0-9]+ tests? completed, [1-9][0-9]* failed' "$log"; then
    exit "$status"
  fi
  # A task may fail before execution when its runtime classpath cannot be
  # downloaded. Retry only the narrow, observed HTTP 429 dependency case;
  # actual test failures and multiple failed tasks remain terminal.
  if grep -Eq '^> Task .* FAILED|^Execution failed for task ' "$log"; then
    if [[ "$(grep -Ec '^> Task .* FAILED' "$log")" != 1 ]] ||
       ! grep -Eq "^Execution failed for task ':app:testDebugUnitTest'" "$log" ||
       ! grep -Eq '^> Task :app:testDebugUnitTest FAILED$' "$log" ||
       ! grep -Eq '^> Could not resolve all files for configuration .*debugUnitTestRuntimeClasspath' "$log" ||
       ! grep -Eq 'Could not download ' "$log" ||
       ! grep -Eq 'Received status code 429 from server' "$log"; then
      exit "$status"
    fi
  fi
  if ! grep -Eq 'could not resolve plugin artifact|Could not resolve all (files|artifacts|dependencies)|Could not (GET|HEAD|download)' "$log"; then
    exit "$status"
  fi
  # Authentication/authorization failures need a different remedy, not more traffic.
  if grep -Eq 'Received status code (401|403) from server' "$log"; then
    exit "$status"
  fi
  if grep -Eq 'Received status code 429 from server' "$log"; then
    rate_limited=true
    # For local/self-hosted runs, switch the Central route only after a
    # matching Central 429. Explicit false remains an opt-out.
    if [[ "$central_mirror" == false && "$mirror_override" != false ]] && awk '
      /Could not (GET|HEAD).*https:\/\/repo\.maven\.apache\.org\/maven2\// {
        if (/Received status code 429 from server/) found=1
        pending=1; next
      }
      pending {
        if (/Received status code 429 from server/) found=1
        pending=0
      }
      END { exit !found }
    ' "$log"; then
      central_mirror=true
      echo "::warning::Maven Central throttled dependency resolution; next attempt prefers the D-50 Google-hosted Central mirror"
    fi
  fi
  # Once throttled, keep the cache and longer backoff for the entire invocation.
  if [[ "$rate_limited" == true ]]; then
    echo "::warning::Gradle repository rate limited; retry $((attempt+1))/4 without refreshing cached dependencies"
    sleep "$((60 * (1 << (attempt-1))))"
  else
    if (( attempt == 2 )); then
      echo "::warning::Gradle dependency resolution failed; retry 3/4 with one metadata refresh using the same pinned versions"
    else
      echo "::warning::Gradle dependency resolution failed; retry $((attempt+1))/4 without refreshing cached dependencies"
    fi
    sleep "$((15 * (1 << (attempt-1))))"
  fi
done

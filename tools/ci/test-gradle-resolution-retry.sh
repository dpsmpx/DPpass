#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
cat > gradlew <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
n=0
if [[ -f count ]]; then read -r n < count; fi
n=$((n+1))
echo "$n" > count
if (( n == 3 )) && [[ "$MODE" != *429* ]]; then
  [[ " $* " == *" --refresh-dependencies "* ]] || exit 99
else
  [[ " $* " != *" --refresh-dependencies "* ]] || exit 99
fi
[[ " $* " == *" :test "* ]] || exit 99
expected_mirror=false
case "$MODE" in
  kotlin429|persistentKotlin429|kotlin429ThenOther|unrelatedCentral429|annotations429)
    if (( n > 1 )); then expected_mirror=true; fi
    ;;
  hostedDefault|explicitTrue|hostedMissing) expected_mirror=true ;;
esac
[[ "${DPPASS_CENTRAL_MIRROR:-}" == "$expected_mirror" ]] || exit 98
case "$MODE" in
  transient|missingAndroid)
    if (( n == 1 )); then
      if [[ "$MODE" == missingAndroid ]]; then
        echo "Configuration cache state could not be cached"
        echo "> Could not resolve all files for configuration ':app:debugRuntimeClasspath'."
        echo '   > Could not find com.google.zxing:core:3.5.4.'
      else
        echo 'could not resolve plugin artifact'
      fi
      exit 7
    fi
    ;;
  late)
    if (( n < 4 )); then
      echo 'could not resolve plugin artifact'
      exit 7
    fi
    ;;
  persistent)
    echo 'could not resolve plugin artifact'
    exit 7
    ;;
  task)
    echo '> Task :app:test FAILED'
    echo 'Could not download'
    exit 9
    ;;
  classpath429|classpath403|classpath429_with_test)
    if (( n == 1 )); then
      echo '> Task :app:testDebugUnitTest FAILED'
      echo "Execution failed for task ':app:testDebugUnitTest' (registered by plugin 'com.android.internal.application')."
      echo "> Could not resolve all files for configuration ':app:debugUnitTestRuntimeClasspath'."
      echo '   > Could not download nativeruntime-dist-compat-1.0.19.jar'
      if [[ "$MODE" == classpath403 ]]; then
        echo 'Received status code 403 from server: Forbidden'
      else
        echo 'Received status code 429 from server: Too Many Requests'
      fi
      if [[ "$MODE" == classpath429_with_test ]]; then
        echo 'RootSocketModelLearningTest > fails FAILED'
        echo '2 tests completed, 1 failed'
      fi
      exit 9
    fi
    ;;
  config429|persistent429)
    if (( n == 1 )) || [[ "$MODE" == persistent429 ]]; then
      echo "Configuration cache state could not be cached"
      echo "> Could not resolve all files for configuration ':app:robolectricAndroid29'."
      echo "   > Could not download android-all-instrumented.jar"
      echo "Received status code 429 from server: Too Many Requests"
      exit 7
    fi
    ;;
  hostedMissing)
    if (( n == 1 )); then
      echo '> Could not resolve all artifacts for configuration classpath.'
      echo 'Could not find org.jetbrains.kotlin:kotlin-stdlib:2.4.10.'
      exit 7
    fi
    ;;
  annotations429|nonCentral429|explicitFalse429)
    if (( n == 1 )); then
      echo '> Could not resolve all artifacts for configuration classpath.'
      if [[ "$MODE" == nonCentral429 ]]; then
        echo "> Could not GET 'https://plugins.gradle.org/m2/org/jetbrains/annotations/13.0/annotations-13.0.pom'."
      else
        echo "> Could not GET 'https://repo.maven.apache.org/maven2/org/jetbrains/annotations/13.0/annotations-13.0.pom'."
      fi
      echo 'Received status code 429 from server: Too Many Requests'
      exit 7
    fi
    ;;
  kotlin429|persistentKotlin429|kotlin429ThenOther|unrelatedCentral429|kotlin403|kotlinVerification429)
    if (( n == 1 )) || [[ "$MODE" == persistentKotlin429 ]]; then
      echo '> Could not resolve all artifacts for configuration classpath.'
      echo "> Could not GET 'https://repo.maven.apache.org/maven2/org/jetbrains/kotlin/kotlin-gradle-plugin-api/2.4.10/kotlin-gradle-plugin-api-2.4.10.pom'."
      if [[ "$MODE" == unrelatedCentral429 ]]; then
        echo 'Received status code 503 from server'
        echo "> Could not GET 'https://repo.maven.apache.org/maven2/org/junit/junit-bom/6.1.3/junit-bom-6.1.3.pom'."
        echo 'Received status code 429 from server: Too Many Requests'
      elif [[ "$MODE" == kotlin403 ]]; then
        echo 'Received status code 403 from server: Forbidden'
      else
        echo 'Received status code 429 from server: Too Many Requests'
      fi
      if [[ "$MODE" == kotlinVerification429 ]]; then
        echo 'Dependency verification failed for configuration'
      fi
      exit 7
    elif [[ "$MODE" == kotlin429ThenOther && "$n" == 2 ]]; then
      echo 'could not resolve plugin artifact'
      exit 7
    fi
    ;;
  mixed429)
    if (( n < 4 )); then
      echo 'could not resolve plugin artifact'
      if (( n != 2 )); then echo 'Received status code 429 from server: Too Many Requests'; fi
      exit 7
    fi
    ;;
  config401|config403|mixed429403)
    echo 'could not resolve plugin artifact'
    if [[ "$MODE" == mixed429403 && "$n" == 1 ]]; then
      echo 'Received status code 429 from server: Too Many Requests'
    elif [[ "$MODE" == config401 ]]; then
      echo 'Received status code 401 from server: Unauthorized'
    else
      echo 'Received status code 403 from server: Forbidden'
    fi
    exit 7
    ;;
  verification429|kept_going_compile429)
    echo "> Could not resolve all artifacts for configuration ':app:debugUnitTestRuntimeClasspath'."
    echo 'Received status code 429 from server: Too Many Requests'
    if [[ "$MODE" == verification429 ]]; then
      echo 'Dependency verification failed for configuration'
    else
      echo 'e: Compilation failed'
    fi
    exit 8
    ;;
  missingCompiler)
    echo 'Could not resolve all dependencies for configuration classpath'
    echo 'Toolchain installation does not provide the required capabilities: [JAVA_COMPILER]'
    exit 7
    ;;
  other)
    echo 'compilation error'
    exit 6
    ;;
esac
EOF
chmod +x gradlew
# Suppress delay in isolated fixture only.
mkdir bin
printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$1" >> delays\n' > bin/sleep
chmod +x bin/sleep
export PATH="$tmp/bin:$PATH"
check() {
  rm -f count delays
  local mode="$1" expected_status="$2" expected_attempts="$3" status=0
  local runner="" override=""
  case "$mode" in
    hostedDefault|hostedMissing) runner=github-hosted ;;
    selfHostedDefault) runner=self-hosted ;;
    explicitTrue) override=true ;;
    explicitFalse429) runner=github-hosted; override=false ;;
  esac
  MODE="$mode" RUNNER_ENVIRONMENT="$runner" DPPASS_CENTRAL_MIRROR="$override" bash "$root/tools/ci/gradle-resolution-retry.sh" :test || status=$?
  [[ "$status" == "$expected_status" && "$(cat count)" == "$expected_attempts" ]]
  if [[ "$mode" == mixed429 ]]; then
    [[ "$(cat delays)" == $'60\n120\n240' ]]
  fi
  if [[ "$mode" == late || "$mode" == persistent ]]; then
    [[ "$(cat delays)" == $'15\n30\n60' ]]
  fi
  echo "PASS $mode"
}
check transient 0 2
check missingAndroid 0 2
check late 0 4
check persistent 7 4
check task 9 1
check classpath429 0 2
check classpath403 9 1
check classpath429_with_test 9 1
check config429 0 2
check persistent429 7 4
check mixed429 0 4
check kotlin429 0 2
check persistentKotlin429 7 4
check kotlin429ThenOther 0 3
check unrelatedCentral429 0 2
check annotations429 0 2
check nonCentral429 0 2
check hostedDefault 0 1
check selfHostedDefault 0 1
check explicitTrue 0 1
check explicitFalse429 0 2
check hostedMissing 0 2
check kotlin403 7 1
check kotlinVerification429 7 1
check config401 7 1
check config403 7 1
check mixed429403 7 2
check verification429 8 1
check kept_going_compile429 8 1
check missingCompiler 7 1
check other 6 1
echo 'Gradle resolution retry fixtures passed'

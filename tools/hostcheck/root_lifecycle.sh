#!/usr/bin/env bash
# Локальные программы и отчёт JUnit для RootSocketLifecycleTest на Linux.
set -euo pipefail

case "$1" in
  build)
    mkdir -p "$2"
    cc -std=c11 -Wall -Wextra -Werror -O2 -Itools/localdpi \
      tools/localdpi/root_pidfd.c tools/localdpi/root_pidfd_cli.c tools/localdpi/root_hotspot_tun.c \
      -o "$2/root-socket-test-pidfd"
    cc -std=c11 -Wall -Wextra -Werror -O2 tools/localdpi/tests/root_socket_lifecycle_fixture.c \
      -o "$2/root-socket-test-helper"
    ;;
  verify)
    "${PYTHON:-python3}" - "$2" <<'PY'
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

name = "com.dpsmpx.dppass.app.RootSocketLifecycleTest"
suite = ET.parse(Path(sys.argv[1]) / f"TEST-{name}.xml").getroot()
cases = suite.findall("testcase")
if (suite.get("name") != name or not cases or len(cases) != int(suite.get("tests", "-1"))
        or any(int(suite.get(k, "-1")) != 0 for k in ("skipped", "errors", "failures"))
        or any(case.find(tag) is not None for case in cases for tag in ("skipped", "failure", "error"))):
    raise SystemExit("✗ RootSocketLifecycleTest: пустой, неполный или неуспешный прогон")
print(f"✓ RootSocketLifecycleTest: {len(cases)} без пропусков")
PY
    ;;
  *) exit 2 ;;
esac

#!/usr/bin/env python3
"""Проверка согласованных GitHub Actions и границы публикации (D-118, D-122)."""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
READ_ONLY = {
    "dp-windows-ci.yml": (
        "runs-on: [self-hosted, Windows, X64]", "runner.name",
        "ci/dp-windows", "persist-credentials: false", "ktlintCheck",
        ":build-logic:test", "tools/ci/dp-wsl-hostcheck.sh", "wsl.exe", "git bundle create",
    ),
    "android-portable-model.yml": (
        ":app:testDebugUnitTest", "ExecutorModelStorageTest",
        "ModelJsonPreflightTest", "ModelSnapshotStampTest",
    ),
    "app-update-policy.yml": ("ReleaseUpdatePolicyTest", "UpdateCacheTest"),
    "dpts-workspace.yml": (
        ":engine:test", "engine/xray/Dpts*.kt", "engine/xray/Dpts*Test.kt",
        "com.dpsmpx.dppass.engine.xray.Dpts*Test",
        ":app:testDebugUnitTest", "PendingDocumentExportTest",
    ),
    "expiry-reminders.yml": ("Expiry*Test", "SubscriptionJobOwnershipTest"),
    "subscription-fetch.yml": (
        ":subscriptions:test", "SubscriptionAutoUpdateTest",
        "actions/cache/restore@v4", "steps.fetch-java.outputs.cache-hit",
    ),
    "byedpi-quality.yml": ("tools/byedpi/build_android.py", "--quality-smoke"),
    "desktop-subscription.yml": (
        ":desktop:test", "DesktopSessionStopTest", "DesktopSessionResourcesTest", "LinuxRoutesTest",
        "test_netns_check.py", "actions/cache/restore@v4", "steps.desktop-java.outputs.cache-hit",
    ),
    "device-resources.yml": ("unittest discover -s tools/device", "test_summarize_"),
    "storage-recovery.yml": (":storage:test",),
    "storage-regression.yml": (":storage:test", ":connection:test"),
    "zapret2-auto-regression.yml": (
        "tools/device/test_verify_installed_candidate.py", "go test",
        "unittest discover -s tools/hostcheck", "tools/ci/test-gradle-resolution-retry.sh",
        "unittest discover -s tools/release/tests",
        "actions/cache/restore@v4", "actions/cache/save@v4",
        "steps.full-check.outcome == 'failure'", "tools/hostcheck/run.sh --full",
        "app/PersonalVpn*.kt", "app/PersonalVpn*Test.kt", "app/DPpassVpnService.kt",
        "connection/PersonalVpn*.kt", "connection/PersonalVpn*Test.kt",
    ),
}
SIGNING_INPUTS = ("KEYSTORE_BASE64", "KEYSTORE_PASSWORD", "KEY_ALIAS", "KEY_PASSWORD")
PUBLISHERS = {
    "zapret2-signed-preflight.yml": SIGNING_INPUTS + (
        "tools/zapret2/vendor.py", "go test ./bridge", ":connection:test",
        ":app:testDebugUnitTest", ":app:lint", "tools/zapret2/check_apk_assets.py",
        "sign_apks.py", "--pinned-fingerprint", "--prerelease", "github.ref_name",
    ),
    "alpine-android.yml": SIGNING_INPUTS + (
        ":app:testDebugUnitTest", "tools/release/check_upgrade_code.py",
        "tools/release/check_rc_ci.py", "refs/heads/release/dppass-v0.9.2-rc",
        "tools/release/sign_apks.py", "--pinned-fingerprint", "apksigner",
        "tools/release/prepare_update_asset.py", "tools/device/verify_installed_candidate.py",
        "inputs.publication == 'prerelease'", "--prerelease",
        "inputs.publication == 'stable'", "--mode stable", "--stable --skip-build", "--prerelease=false",
    ),
}
WRITE_PERMISSION = re.compile(r"^\s*[a-z-]+:\s*write(?:-all)?\s*(?:#.*)?$", re.MULTILINE)
RELEASE_COMMAND = re.compile(r"\bgh\s+release\s+(?:create|edit|upload|delete)\b")


def main():
    found = {p.name for p in WORKFLOWS.iterdir()} if WORKFLOWS.is_dir() else set()
    approved = READ_ONLY | PUBLISHERS
    if found != approved.keys():
        raise SystemExit(f"D-122: unexpected workflows: {sorted(found ^ approved.keys())}")
    for name, required in approved.items():
        workflow = WORKFLOWS / name
        if workflow.is_symlink() or not workflow.is_file():
            raise SystemExit(f"D-122: {name} must be a regular file")
        text = workflow.read_text(encoding="utf-8")
        missing = [item for item in required if item not in text]
        if missing:
            raise SystemExit(f"D-122: {name} missing required checks: {missing}")
        if name in READ_ONLY and (
            "contents: read" not in text
            or WRITE_PERMISSION.search(text)
            or RELEASE_COMMAND.search(text)
            or any(item in text for item in SIGNING_INPUTS)
        ):
            raise SystemExit(f"D-122: {name} must remain a read-only test workflow")
    unified = (WORKFLOWS / "alpine-android.yml").read_text(encoding="utf-8").split(
        "  unified-android:\n", 1)[1].split("  publish-unified-android:\n", 1)[0]
    if "sed -i" in unified and "gradle-wrapper.properties" in unified:
        raise SystemExit("D-122: unified signing must preserve the tracked Gradle wrapper")
    sys.path.insert(0, str(ROOT / "tools/release"))
    from android_candidate import verify_sources
    verify_sources()
    cursor = 0
    for marker in ("run: python3 tools/release/check_rc_ci.py", ":app:assembleRelease",
                   "run: python3 tools/release/check_rc_ci.py", "python3 tools/release/sign_apks.py",
                   "tools/device/verify_installed_candidate.py --bundle",
                   "check_rc_ci.py --bundle build/unified-update", "uses: actions/upload-artifact@"):
        pos = unified.find(marker, cursor)
        if pos < 0:
            raise SystemExit(f"D-122: missing or misordered RC signing step: {marker}")
        cursor = pos + len(marker)
    local_ci = (WORKFLOWS / "dp-windows-ci.yml").read_text(encoding="utf-8")
    if re.search(r"^\s*(pull_request(?:_target)?|workflow_run|issue_comment):", local_ci, re.MULTILINE):
        raise SystemExit("DP: personal runner must not execute PR or comment-triggered workflows")
    print("D-122: проверены согласованные сценарии CI и правила публикации Android")


if __name__ == "__main__":
    main()

"""D-221. Ограничения внутреннего кандидата Android, без доступа к ключам."""
import base64
import json
import re
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = Path(__file__).with_suffix(".json")
POLICY = {
    "platform": "android", "abi": "arm64-v8a", "applicationId": "com.dpsmpx.dppass",
    "channel": "beta", "publication": "artifact", "signingPolicy": "direct-distribution",
    "variant": "unified", "native": ["libdppassxray.so", "localdpi_native"],
    "configVersion": 11, "archiveVersions": [1, 2, 3, 4, 5, 6],
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def unique(pairs):
    require(len(pairs) == len(dict(pairs)), "duplicate candidate field")
    return dict(pairs)


@dataclass(frozen=True)
class Candidate:
    number: int

    @property
    def version(self):
        return f"0.9.2-rc.{self.number}"

    @property
    def code(self):
        return 175 + self.number

    @property
    def ref(self):
        return f"refs/heads/release/dppass-v0.9.2-rc{self.number}"

    def verify_gradle(self, gradle):
        codes = re.findall(r"^\s*versionCode\s*=\s*(.*?)\s*$", gradle, re.M)
        names = re.findall(r"^\s*versionName\s*=\s*(.*?)\s*$", gradle, re.M)
        require(codes == [str(self.code)] and names == [f'"{self.version}"'], "candidate differs from Gradle")

    def verify_previous(self, fetch):
        previous = Candidate(self.number - 1)
        entry = fetch(f"contents/app/build.gradle.kts?ref={previous.ref}")
        require(entry.get("encoding") == "base64" and entry.get("type") == "file", "missing previous RC")
        data = base64.b64decode(entry["content"].replace("\n", ""), validate=True)
        previous.verify_gradle(data.decode("utf-8"))

    def verify_creation(self, event, sha):
        require(event.get("created") is True and event.get("deleted") is False and
                event.get("forced") is False and event.get("before") == "0" * 40 and
                event.get("after") == sha and event.get("ref") == self.ref, "expected new RC branch")

    def verify_head(self, fetch, sha):
        entry = fetch("git/ref/" + self.ref.removeprefix("refs/"))
        require(entry["ref"] == self.ref and entry["object"]["type"] == "commit" and
                entry["object"]["sha"] == sha, "RC branch moved")


def parse(raw):
    obj = json.loads(raw, object_pairs_hook=unique)
    require(isinstance(obj, dict), "expected candidate object")
    version = obj.pop("version", None)
    code = obj.pop("versionCode", None)
    match = re.fullmatch(r"0\.9\.2-rc\.([1-9][0-9]{0,5})", version) if isinstance(version, str) else None
    require(match and int(match[1]) >= 6, "invalid candidate version")
    candidate = Candidate(int(match[1]))
    require(type(code) is int and code == candidate.code, "incorrect candidate versionCode")
    # JSON distinguishes true, 1 and 1.0, unlike Python equality.
    require(json.dumps(obj, sort_keys=True) == json.dumps(POLICY, sort_keys=True), "unexpected candidate policy")
    return candidate


def load():
    require(MANIFEST.is_file() and not MANIFEST.is_symlink(), "regular candidate file required")
    return parse(MANIFEST.read_text(encoding="utf-8"))


def verify_workflow(candidate, workflow):
    refs = set(re.findall(r"release/dppass-v0\.9\.2-rc[^\s'\"]+", workflow))
    branch = candidate.ref.removeprefix("refs/heads/")
    require(refs == {branch} and f"      - {branch}\n" in workflow, "RC workflow branch mismatch")
    _, start, rest = workflow.partition("  unified-android:\n")
    unified, end, publish = rest.partition("  publish-unified-android:\n")
    require(start and end, "missing unified workflow jobs")
    ref = candidate.ref
    require(f"if: (github.event_name == 'push' && github.ref == '{ref}')" in unified,
            "missing RC push condition")
    require(unified.count(f"        if: github.ref == '{ref}'\n") == 3, "missing RC source check")
    require(f"DPPASS_ALLOW_EQUAL_UPGRADE: ${{{{ github.ref != '{ref}' &&" in unified,
            "RC cannot allow equal versionCode")
    condition = f'if [[ "$GITHUB_REF" == {ref} ]]; then\n            '
    require(condition + "args=(--skip-build --abis arm64-v8a)" in unified, "unexpected signing mode")
    require(condition + "python3 tools/release/prepare_update_asset.py" in unified and
            "--mode prerelease --out build/unified-update" in unified.split(condition)[-1].split("else")[0],
            "unexpected RC update mode")
    require(ref not in publish.split("\n  alpine-android:")[0], "RC must not publish")
    require(f"    if: github.ref != '{ref}' &&" in publish, "missing RC exclusion from legacy build")


def verify_formats(config, archive):
    versions = re.findall(r"^\s*const val CURRENT_VERSION: Int = (\d+)\s*$", config, re.M)
    archive_versions = re.findall(r"^\s*private const val VERSION(?:_WITH_[A-Z_]+)? = (\d+)\s*$", archive, re.M)
    require(versions == [str(POLICY["configVersion"])], "unexpected configuration format")
    require(archive_versions == list(map(str, POLICY["archiveVersions"])), "unexpected archive formats")


def verify_sources():
    candidate = load()
    candidate.verify_gradle((ROOT / "app/build.gradle.kts").read_text(encoding="utf-8"))
    verify_workflow(candidate, (ROOT / ".github/workflows/alpine-android.yml").read_text(encoding="utf-8"))
    verify_formats((ROOT / "config/src/main/kotlin/com/dpsmpx/dppass/config/Format.kt").read_text(encoding="utf-8"),
                   (ROOT / "connection/src/main/kotlin/com/dpsmpx/dppass/connection/PortableSubscriptionArchive.kt")
                   .read_text(encoding="utf-8"))
    return candidate

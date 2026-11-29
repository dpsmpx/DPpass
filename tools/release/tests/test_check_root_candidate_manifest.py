import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_root_candidate_manifest import KEY, verify


def dump(value="0xffffffff", key=KEY):
    return (
        "N: android=http://schemas.android.com/apk/res/android\n"
        "  E: manifest (line=2)\n"
        "    E: application (line=9)\n"
        "      E: meta-data (line=10)\n"
        f'        A: android:name(0x01010003)="{key}" (Raw: "{key}")\n'
        f"        A: android:value(0x01010024)=(type 0x12){value}\n"
        "      E: activity (line=11)\n"
        '        A: android:name(0x01010003)="Example"\n'
    )


class RootCandidateManifestTest(unittest.TestCase):
    def test_exact_roles(self):
        verify(dump(), True)
        verify(dump("0x0"), False)

    def test_wrong_role_or_missing(self):
        for raw, role in [(dump(), False), (dump("0x0"), True), (dump(key="other"), True)]:
            with self.assertRaises(ValueError):
                verify(raw, role)

    def test_duplicate_or_wrong_location(self):
        raw = dump()
        block = raw[raw.index("      E: meta-data"):raw.index("      E: activity")]
        for bad in [raw + block, raw.replace("      E: meta-data", "    E: meta-data")]:
            with self.assertRaises(ValueError):
                verify(bad, True)

    def test_nonboolean_and_duplicate_value(self):
        for bad in [dump("0x1"), dump().replace("(type 0x12)", "(type 0x10)"),
                    dump().replace("      E: activity", "        A: android:value=(type 0x12)0x0\n      E: activity")]:
            with self.assertRaises(ValueError):
                verify(bad, True)


if __name__ == "__main__":
    unittest.main()

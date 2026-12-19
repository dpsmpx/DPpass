"""Проверка выполнения путей подключения D-90 на каждом API Robolectric."""
import csv
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

CASES = Path(__file__).resolve().parents[2] / "tests/data/network/android-service-start.tsv"


def verify(directory: Path) -> None:
    with CASES.open(encoding="utf-8") as source:
        rows = list(csv.DictReader(source, delimiter="\t"))
    if len({row["suite"] for row in rows}) != 5 or len(rows) != 5:
        raise ValueError("ожидаются пять разных путей подключения")
    for row in rows:
        name = "com.dpsmpx.dppass.app.paths." + row["suite"]
        suite = ET.parse(directory / f"TEST-{name}.xml").getroot()
        cases = suite.findall("testcase")
        if (suite.tag != "testsuite" or suite.get("name") != name
                or len(cases) != int(suite.get("tests", "-1"))
                or any(suite.get(key) != "0" for key in ("errors", "failures", "skipped"))
                or any(case.get("classname") != name or case.find(tag) is not None
                       for case in cases for tag in ("error", "failure", "skipped"))
                or sum(case.get("name") == row["method"] for case in cases) != 1):
            raise ValueError(f"{name}: пропуск, сбой или неполный отчёт")
    print(f"✓ Пути подключения Android без пропусков: {len(rows)}")


if __name__ == "__main__":
    try:
        verify(Path(sys.argv[1]))
    except (ValueError, OSError, ET.ParseError) as error:
        sys.exit(f"✗ {error}")

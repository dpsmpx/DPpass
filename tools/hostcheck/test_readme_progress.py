from pathlib import Path
import re
import tomllib
import unittest

from readme_progress import decisions


class ReadmeProgressTest(unittest.TestCase):
    def test_counts_three_digit_decisions_and_each_replacement(self):
        text = """
## Принятые
### D-98 — Одно решение
**Состояние.** Заменено D-101.
### D-99 — Другое решение
**Состояние.** Частично
заменено D-101.
### D-100 — Трёхзначное решение
**Состояние.** Заменено D-101.
### D-101 — Новое решение
**Состояние.** Действует.

Другое решение заменено.
## Отложено
| Вопрос | Когда |
|---|---|
| Проверка | Позже |
"""
        self.assertEqual(decisions(text), (4, 3, 1))

    def test_profile_resolves_entire_decision_numbers(self):
        profile_path = Path(__file__).resolve().parents[1] / "dpverify.toml"
        with profile_path.open("rb") as stream:
            process = tomllib.load(stream)["process"]
        for number in ("01", "99", "100", "123", "1000"):
            self.assertEqual(re.match(process["decision_heading"], f"### D-{number} — Решение")[1], number)
            self.assertEqual(re.search(process["decision_ref"], f"См. D-{number}.")[1], number)


if __name__ == "__main__":
    unittest.main()

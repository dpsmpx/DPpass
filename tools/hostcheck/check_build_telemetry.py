#!/usr/bin/env python3
"""Сборка ничего не отправляет и не копит о себе (D-12 для инструментов).

Что сборка делает с сетью, проверено 17 октября 2026: полная пересборка
модулей JVM, `:app` и Lint под `strace -f -e trace=connect,sendto,sendmsg`
открывала соединения только с 127.0.0.1 — процессы Gradle и Kotlin между
собой (`docs/PROCESS.md`, «Перед слиянием»). Эта проверка держит условия,
при которых это так:

  * `gradle.properties`: `org.gradle.welcome=never` (без новостей Gradle
    из сети) и `kotlin.internal.collectFUSMetrics=false` — плагин Kotlin не
    пишет статистику сборки (FUS) в `~/.gradle/kotlin-profile`. Сам он её не
    отправляет, но файлы с путём проекта и версией ОС забирает статистика
    IDE, если её включили. То же свойство — в `build-logic/gradle.properties`:
    у включённой сборки свои свойства. Свойство внутреннее, плагин
    предупреждает о нём при настройке — ожидаемо (D-12, уточнение);
  * в настройках сборок нет плагинов сканов сборки (Develocity, Gradle
    Enterprise) — скан уходит на чужой сервер;
  * статистика Android Gradle Plugin на этой машине выключена:
    `analytics.settings` в `$ANDROID_USER_HOME` (или `~/.android`) без
    `"hasOptedIn": true`. Включают её в Android Studio, и тогда AGP может
    отправлять статистику и при сборке из командной строки; выключателя
    в проекте у AGP нет. Файла нет — статистика не включалась.

    python3 tools/hostcheck/check_build_telemetry.py

Код возврата: 0 — чисто; 1 — нарушения.
"""
import json
import os
import re
import stat
import sys

PROJ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# Свойства: {файл: {имя: значение}}.
PROPERTIES = {
    "gradle.properties": {"org.gradle.welcome": "never", "kotlin.internal.collectFUSMetrics": "false"},
    "build-logic/gradle.properties": {"kotlin.internal.collectFUSMetrics": "false"},
}
SETTINGS = ("settings.gradle.kts", "build-logic/settings.gradle.kts")
SCAN_PLUGINS = re.compile(r"com\.gradle\.(develocity|enterprise|build-scan)|gradle-enterprise|develocity", re.I)
MAX_ANALYTICS_BYTES = 64 * 1024


def properties(path):
    """{имя: значение} из файла свойств Java (строки `имя=значение`, без продолжений)."""
    out = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith(("#", "!")) or "=" not in line:
                continue
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def android_settings():
    """Путь к analytics.settings AGP на этой машине (может не существовать)."""
    home = os.environ.get("ANDROID_USER_HOME")
    if not home:
        root = os.environ.get("ANDROID_PREFS_ROOT") or os.environ.get("ANDROID_SDK_HOME") or os.path.expanduser("~")
        home = os.path.join(root, ".android")
    return os.path.join(home, "analytics.settings")


def unique_fields(pairs):
    settings = {}
    for key, value in pairs:
        if key in settings:
            raise ValueError("duplicate analytics setting")
        settings[key] = value
    return settings


def invalid_constant(_):
    raise ValueError("invalid JSON constant")


def analytics_opt_in(path):
    """None means no settings file. An ambiguous setting is an error."""
    try:
        mode = os.stat(path).st_mode
    except FileNotFoundError:
        if os.path.lexists(path):
            raise
        return None
    if not stat.S_ISREG(mode):
        raise ValueError("analytics settings is not a regular file")
    with open(path, "rb") as stream:
        raw = stream.read(MAX_ANALYTICS_BYTES + 1)
    if len(raw) > MAX_ANALYTICS_BYTES:
        raise ValueError("analytics settings exceeds the size limit")
    settings = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields, parse_constant=invalid_constant)
    if not isinstance(settings, dict):
        raise ValueError("analytics settings is not a JSON object")
    opt_in = settings.get("hasOptedIn", False)
    if not isinstance(opt_in, bool):
        raise ValueError("analytics opt-in is not a boolean")
    return opt_in


def main():
    problems = []
    for rel, wanted in PROPERTIES.items():
        path = os.path.join(PROJ, rel)
        if not os.path.isfile(path):
            problems.append(f"{rel}: файла нет — нужны {', '.join(f'{k}={v}' for k, v in wanted.items())}")
            continue
        have = properties(path)
        for k, v in wanted.items():
            if have.get(k) != v:
                problems.append(f"{rel}: {k}={have.get(k, '(нет)')} — нужно {k}={v}")
    for rel in SETTINGS:
        path = os.path.join(PROJ, rel)
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as f:
                for n, line in enumerate(f, 1):
                    if SCAN_PLUGINS.search(line) and not line.lstrip().startswith("//"):
                        problems.append(f"{rel}:{n}: плагин сканов сборки — скан уходит на чужой сервер (D-12)")

    agp = android_settings()
    try:
        opted = analytics_opt_in(agp)
    except (OSError, ValueError, RecursionError):
        problems.append(f"{agp}: состояние статистики AGP не удалось прочитать однозначно")
    else:
        if opted:
            problems.append(
                f"{agp}: \"hasOptedIn\": true означает согласие на статистику AGP. "
                "Отключите её в Android Studio (Data Sharing) или установите \"hasOptedIn\": false."
            )

    if problems:
        print("✗ Сборка может отправлять или копить данные о себе (D-12):")
        for p in problems:
            print("    " + p)
        return 1
    agp_state = "файла нет — статистика не включалась" if opted is None else "выключена"
    print(f"✓ Телеметрия сборки: свойства Gradle и Kotlin на месте, сканов сборки нет, статистика AGP — {agp_state}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Сводка локальных измерений времени запуска и подключения DPpass."""
import argparse
from collections import defaultdict
from pathlib import Path
from statistics import median
import sys

from summarize_server_auto import MAX_INPUT, TIMESTAMP, count, select_lines

PHASES = ("ACTIVITY_SHELL", "GRAPH_BUILD", "GEODATA_PREPARE", "ENGINE_LOAD",
          "ACTIVITY_GRAPH_WAIT", "ACTIVITY_RESTORE", "ACTIVITY_GRAPH_RENDER",
          "APPLICATION_CREATE", "ACTIVITY_FIRST_FRAME_CALLBACK", "ACTIVITY_FIRST_FRAME_DURATION",
          "PROCESS_FIRST_ACTIVITY_FRAME_CALLBACK")
MODES = ("SUBSCRIPTION", "RELAY", "LOCAL_PROXY", "SERVERLESS", "LOCAL_VPN", "BYEDPI_VPN",
         "ROOT_SOCKET", "ROOT_SOCKET_AUTO", "ROOT_PACKET", "ROOT_ZAPRET2", "ROOT_BYEDPI")
EVENTS = ("startup_phase", "connection_ready_timing", "connection_downstream_timing", "activation_timing")
ACTIVATION_PHASES = ("WAIT_LOCK", "READ_STATE", "VALIDATION", "CAPABILITY", "COMPILE",
                     "BACKEND_VALIDATION", "HEALTH_CHECK", "COMMIT", "REJECTION_HISTORY", "TOTAL")
MAX_MS = 3_600_000
MAX_LOGS = 12


def fields_of(tokens, expected):
    result = {}
    for token in tokens:
        key, sep, value = token.partition("=")
        if not sep or not value or key not in expected or key in result:
            raise ValueError("invalid fields")
        result[key] = value
    if set(result) != expected:
        raise ValueError("missing fields")
    return result


def parse_event(event, tokens):
    if event == EVENTS[0]:
        f = fields_of(tokens, {"phase", "elapsed_ms", "restore_requested"})
        phase, restored = f["phase"], f["restore_requested"]
        if phase not in PHASES:
            raise ValueError("unknown phase")
        if restored not in (("true", "false") if phase == "ACTIVITY_RESTORE" else ("null",)):
            raise ValueError("invalid restore state")
        return [(("startup", phase, restored), count(f["elapsed_ms"], MAX_MS))]
    if event == EVENTS[3]:
        f = fields_of(tokens, {"phase", "elapsed_ms", "outcome"})
        phase, outcome = f["phase"], f["outcome"]
        if phase not in ACTIVATION_PHASES or outcome not in (
                ("ACTIVATED", "REJECTED") if phase == "TOTAL" else ("RETURNED",)):
            raise ValueError("invalid activation measurement")
        return [(("activation", phase, outcome), count(f["elapsed_ms"], MAX_MS))]
    downstream = event == EVENTS[2]
    f = fields_of(tokens, {"mode", "elapsed_ms", "ready_ms", "after_ready_ms"} if downstream
                  else {"mode", "elapsed_ms"})
    mode = f["mode"]
    if mode not in MODES or (downstream and mode.startswith("ROOT_")):
        raise ValueError("invalid mode")
    elapsed = count(f["elapsed_ms"], MAX_MS)
    if not downstream:
        return [(("connection", mode, "ready"), elapsed)]
    ready = count(f["ready_ms"], MAX_MS)
    after = count(f["after_ready_ms"], MAX_MS)
    if ready + after != elapsed:
        raise ValueError("inconsistent timing")
    return [(("connection", mode, "downstream"), elapsed),
            (("connection", mode, "after_ready"), after)]


def parse_log(text):
    lines, notes = select_lines(text)
    samples = defaultdict(list)
    for number, line in lines:
        parts = line.split(maxsplit=4)
        if len(parts) < 4 or parts[3] not in EVENTS:
            continue
        if parts[2] != ("core" if parts[3] == EVENTS[3] else "app"):
            continue
        try:
            if len(parts) != 5 or parts[1] != "INFO" or not TIMESTAMP.fullmatch(parts[0]):
                raise ValueError("invalid header")
            for key, value in parse_event(parts[3], parts[4].split()):
                samples[key].append(value)
        except ValueError:
            raise ValueError(f"некорректное измерение времени, строка {number}") from None
    return dict(samples), notes


def describe(values):
    if not values:
        return "— | — | — | —"
    return f"{len(values)} | {min(values)} | {median(values):g} | {max(values)}"


def render(samples, notes=()):
    rows = ["# DPpass — измерения времени", "",
            "### Запуск Android", "",
            "| Этап | Восстановление запрошено | Отсчётов | Мин., мс | Медиана, мс | Макс., мс |",
            "|---|---|---:|---:|---:|---:|"]
    for phase in PHASES:
        for restore in (("true", "false") if phase == "ACTIVITY_RESTORE" else ("null",)):
            values = samples.get(("startup", phase, restore))
            if values:
                label = {"true": "да", "false": "нет", "null": "—"}[restore]
                rows.append(f"| {phase} | {label} | {describe(values)} |")
    rows += ["", "### Подключение", "",
             "| Режим | Метрика | Отсчётов | Мин., мс | Медиана, мс | Макс., мс |",
             "|---|---|---:|---:|---:|---:|"]
    for mode in MODES:
        if not any(("connection", mode, key) in samples for key in ("ready", "downstream", "after_ready")):
            continue
        for key in ("ready", "downstream", "after_ready"):
            if mode.startswith("ROOT_") and key != "ready":
                continue
            rows.append(f"| {mode} | {key} | {describe(samples.get(('connection', mode, key)))} |")
    if any(key[0] == "activation" for key in samples):
        rows += ["", "### Активация конфигурации", "",
                 "| Этап | Результат | Отсчётов | Мин., мс | Медиана, мс | Макс., мс |",
                 "|---|---|---:|---:|---:|---:|"]
        for phase in ACTIVATION_PHASES:
            for outcome in (("ACTIVATED", "REJECTED") if phase == "TOTAL" else ("RETURNED",)):
                values = samples.get(("activation", phase, outcome))
                if values:
                    rows.append(f"| {phase} | {outcome} | {describe(values)} |")
        rows += ["", "TOTAL включает ожидание блокировки; RETURNED означает возврат этапа, "
                 "не его успех. Отменённые и незавершённые вызовы не имеют TOTAL."]
    rows += ["", "Вложенные этапы запуска не суммируются. Запрошенное восстановление не означает успех.",
             "ready — готовность по состоянию сервиса; downstream — первое наблюдаемое увеличение "
             "счётчика после базового отсчёта; after_ready — время от готовности до этого наблюдения.",
             "Метрики FIRST_FRAME используют Android FrameMetrics: длительность кадра и время доставки "
             "callback, не момент показа пикселей. Возраст процесса при первом Activity не доказывает холодный запуск.",
             "Не измеряется первый пользовательский байт или доступность содержимого.",
             "Это только записанные завершённые измерения одного фрагмента журнала; отсутствие "
             "строки не является нулём или отказом. Отсчёты не связываются в пары по порядку, "
             "поэтому доля успешных подключений не вычисляется. ROOT не имеет downstream-замера."]
    if notes:
        rows += ["", "Ограничения экспорта:"] + ["- " + note + "." for note in notes]
    return "\n".join(rows)


def read_log(path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_INPUT + 1)
    if len(raw) > MAX_INPUT:
        raise ValueError("журнал превышает 4 МиБ")
    return parse_log(raw.decode("utf-8-sig"))


def metric_order():
    for phase in PHASES:
        for state in (("true", "false") if phase == "ACTIVITY_RESTORE" else ("null",)):
            yield "startup", phase, state
    for mode in MODES:
        for metric in (("ready",) if mode.startswith("ROOT_") else ("ready", "downstream", "after_ready")):
            yield "connection", mode, metric
    for phase in ACTIVATION_PHASES:
        for state in (("ACTIVATED", "REJECTED") if phase == "TOTAL" else ("RETURNED",)):
            yield "activation", phase, state


def render_comparison(series):
    """Compare each selected fragment independently against series #1."""
    if not 2 <= len(series) <= MAX_LOGS:
        raise ValueError("сравнение требует от 2 до 12 журналов")
    baseline = series[0][0]
    rows = ["# DPpass — сравнение измерений времени", "",
            "Серия #1 — базовая. Порядок серий соответствует аргументам команды.",
            "Условия, устройство и независимость экспортов определяет оператор; "
            "одинаковые или пересекающиеся измерения не подтверждают повторный эксперимент.", "",
            "| Серия | Категория | Этап / режим | Метрика / состояние | Отсчётов | "
            "Мин., мс | Медиана, мс | Макс., мс | Δ медианы, мс |",
            "|---:|---|---|---|---:|---:|---:|---:|---:|"]
    for key in metric_order():
        if not any(samples.get(key) for samples, _ in series):
            continue
        base = baseline.get(key)
        for index, (samples, _) in enumerate(series, 1):
            values = samples.get(key)
            delta = f"{median(values) - median(base):+g}" if base and values and index > 1 else "—"
            rows.append(f"| {index} | {key[0]} | {key[1]} | {key[2]} | "
                        f"{describe(values)} | {delta} |")
    rows += ["", "Δ — медиана данной серии минус медиана базовой для точно той же метрики. "
             "Отсутствующие измерения не заменяются нулём. Серии не объединяются.",
             "ready и downstream не доказывают доступность контента; вложенные этапы не суммируются. "
             "Из сравнения не выводятся процент успеха, причинность или физическая приёмка."]
    for index, (samples, notes) in enumerate(series, 1):
        if not samples:
            rows.append(f"\nСерия #{index}: нет записанных измерений.")
        if notes:
            rows.append(f"\nСерия #{index}: ограничения экспорта:")
            rows.extend("- " + note + "." for note in notes)
    return "\n".join(rows)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path, nargs="+")
    parser.add_argument("--compare-baseline", action="store_true",
                        help="сравнить медианы отдельных журналов с первым")
    args = parser.parse_args(argv)
    if (args.compare_baseline and not 2 <= len(args.log) <= MAX_LOGS
            or not args.compare_baseline and len(args.log) != 1):
        parser.error("один журнал или --compare-baseline с 2–12 журналами")
    try:
        if len({path.resolve() for path in args.log}) != len(args.log):
            raise ValueError("один файл указан несколько раз")
        series = [read_log(path) for path in args.log]
    except (OSError, UnicodeError):
        print("Не удалось прочитать журнал UTF-8.", file=sys.stderr)
        return 2
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return 2
    if not any(samples for samples, _ in series):
        print("В выбранных фрагментах нет измерений времени.", file=sys.stderr)
        return 1
    print(render_comparison(series) if args.compare_baseline else render(*series[0]))
    return 0


if __name__ == "__main__":
    sys.exit(main())

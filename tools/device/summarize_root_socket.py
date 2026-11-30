#!/usr/bin/env python3
"""Сводка ограниченного журнала наблюдений ROOT Socket, без сетевых запросов."""
import argparse
from collections import defaultdict
from pathlib import Path
import sys

from summarize_server_auto import MAX_INPUT, TIMESTAMP, count, flag, select_lines

NETWORKS = ("MOBILE", "WIFI", "OTHER")
FAMILIES = ("4", "6")
TRANSPORTS = ("TLS", "HTTP")
METHODS = ("pass", "split")
FIELDS = {"network", "generation", "family", "transport", "method",
          "delivered", "first_reply_timeout", "model_present"}


def parse_event(tokens):
    fields = {}
    for token in tokens:
        key, sep, value = token.partition("=")
        if not sep or not value or key not in FIELDS or key in fields:
            raise ValueError("invalid observation fields")
        fields[key] = value
    if set(fields) != FIELDS:
        raise ValueError("incomplete observation")
    if (fields["network"] not in NETWORKS or fields["family"] not in FAMILIES
            or fields["transport"] not in TRANSPORTS or fields["method"] not in METHODS):
        raise ValueError("invalid observation category")
    generation = fields["generation"]
    if not generation.isascii() or not generation.isdecimal() or len(generation) > 19:
        raise ValueError("invalid generation")
    if not 1 <= int(generation) <= 9223372036854775807 or str(int(generation)) != generation:
        raise ValueError("invalid generation")
    delivered = count(fields["delivered"], 64)
    timeouts = count(fields["first_reply_timeout"], 64)
    if not 1 <= delivered + timeouts <= 64:
        raise ValueError("invalid journal batch size")
    key = (fields["network"], fields["family"], fields["transport"],
           flag(fields["model_present"]), fields["method"])
    return key, delivered, timeouts


def parse_log(text):
    lines, notes = select_lines(text)
    totals = defaultdict(lambda: [0, 0, 0])
    for number, line in lines:
        parts = line.split(maxsplit=4)
        if parts[2:4] != ["app", "root_socket_observations"]:
            continue
        try:
            if len(parts) != 5 or parts[1] != "INFO" or not TIMESTAMP.fullmatch(parts[0]):
                raise ValueError("invalid event header")
            key, delivered, timeouts = parse_event(parts[4].split())
            totals[key][0] += delivered
            totals[key][1] += timeouts
            totals[key][2] += 1
        except ValueError:
            raise ValueError(f"некорректное событие ROOT Socket, строка {number}") from None
    return dict(totals), notes


def fraction(values):
    if values is None:
        return "—"
    delivered, timeouts, batches = values
    total = delivered + timeouts
    return f"{delivered}/{total} ({100 * delivered / total:.1f}%)"


def render(totals, notes=()):
    lines = ["# DPpass — наблюдения ROOT Socket", "",
             "| Сеть | IP | TCP | Модель | pass: доставка/наблюдения | pass: тайм-ауты | "
             "split: доставка/наблюдения | split: тайм-ауты | Δ split, п.п. | Пачек pass / split |",
             "|---|---|---|---|---:|---:|---:|---:|---:|---:|"]
    for network in NETWORKS:
        for family in FAMILIES:
            for transport in TRANSPORTS:
                for present in (False, True):
                    group = (network, family, transport, present)
                    baseline = totals.get(group + ("pass",))
                    alternative = totals.get(group + ("split",))
                    if baseline is None and alternative is None:
                        continue
                    delta = "—"
                    if baseline is not None and alternative is not None:
                        delta = f"{100 * (alternative[0] / sum(alternative[:2]) - baseline[0] / sum(baseline[:2])):+.1f}"
                    def timeouts(value):
                        return "—" if value is None else str(value[1])
                    def batches(value):
                        return "—" if value is None else str(value[2])
                    lines.append(f"| {network} | IPv{family} | {transport} | {'есть' if present else 'нет'} | "
                                 f"{fraction(baseline)} | {timeouts(baseline)} | {fraction(alternative)} | "
                                 f"{timeouts(alternative)} | {delta} | {batches(baseline)} / {batches(alternative)} |")
    lines += ["", "Доли относятся только к доставкам и подтверждённым тайм-аутам первого ответа "
              "из ограниченного журнала; нейтральные исходы не входят в знаменатель.",
              "Это не все соединения, не подтверждение содержимого и не доказательство преимущества метода.",
              "Поколения агрегируются только внутри выбранного фрагмента одного экспорта; одинаковые "
              "строки внутри фрагмента сохраняются. Наличие модели не означает, что конкретный метод выбран ею."]
    if notes:
        lines += ["", "Ограничения экспорта:"] + ["- " + note + "." for note in notes]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    args = parser.parse_args(argv)
    try:
        with args.log.open("rb") as stream:
            raw = stream.read(MAX_INPUT + 1)
        if len(raw) > MAX_INPUT:
            raise ValueError("журнал превышает 4 МиБ")
        totals, notes = parse_log(raw.decode("utf-8-sig"))
    except (OSError, UnicodeError):
        print("Не удалось прочитать журнал UTF-8.", file=sys.stderr)
        return 2
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return 2
    if not totals:
        print("В выбранном фрагменте нет наблюдений ROOT Socket.", file=sys.stderr)
        return 1
    print(render(totals, notes))
    return 0


if __name__ == "__main__":
    sys.exit(main())

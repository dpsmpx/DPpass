#!/usr/bin/env python3
"""Prepare and summarize an offline Android media field session."""
import argparse
from dataclasses import dataclass
from itertools import combinations
import json
from pathlib import Path
import sys

from read_dpts_archive import extract as extract_record, load as load_archive
from summarize_dpts_csv import counts, observation_counts, parse as parse_matrix

FORMAT = "dppass_media_field_v2"
LEGACY_FORMAT = "dppass_media_field_v1"
MAX_BYTES = 16 * 1024
NETWORKS = {"wifi", "mobile", "ethernet", "other", "unknown"}
LEGACY_MODES = {
    "direct": "DPpass off",
    "zapret2_vpn": "Zapret2 VpnService",
    "byedpi_vpn": "ByeDPI VpnService",
}
MODES = {
    "direct": "DPpass off",
    "vpn_auto": "VPN AUTO",
    "root_auto": "ROOT Socket AUTO",
    "subscription": "Subscription VPN",
}
CHECKS = {
    "google_page": "Google page",
    "youtube_feed": "YouTube feed refresh",
    "youtube_thumbnails": "YouTube thumbnails",
    "youtube_video_start": "YouTube new video start",
    "youtube_video_30s": "YouTube video for 30 seconds",
    "youtube_seek": "YouTube seek and resume",
    "music_thumbnails": "YouTube Music thumbnails",
    "music_audio_start": "YouTube Music audio start",
    "music_audio_30s": "YouTube Music audio for 30 seconds",
}
STATUSES = {
    "pass": "Passed",
    "fail": "Failed",
    "inconclusive": "Inconclusive",
    "not_run": "Not run",
}
DECISIVE = {"pass", "fail"}
PLAYBACK_FOLLOWUPS = {
    "youtube_video_30s": "youtube_video_start",
    "youtube_seek": "youtube_video_start",
    "music_audio_30s": "music_audio_start",
}
ENDPOINTS = {
    "www.youtube.com": "YouTube web",
    "music.youtube.com": "YouTube Music web",
    "youtubei.googleapis.com": "YouTube API",
}

# DPTS emits all HTTPS cases first, then TLS, in IP/repeat/protocol/method order.
MEDIA_PLAN = tuple(
    (phase, protocol, method, ip, repeat, "5000")
    for phase, protocols in (("https", ("h1", "h2")), ("tls", ("tls12", "tls13")))
    for ip in ("0", "1")
    for repeat in ("1", "2")
    for protocol in protocols
    for method in ("plain", "tlsrec-split")
)


class InputError(ValueError):
    """A validation message safe to print with untrusted input."""


@dataclass(frozen=True)
class FieldSession:
    network: str
    private_dns: str
    stable: str
    quic_to_tcp: str
    runs: dict
    format: str

    @property
    def modes(self):
        return LEGACY_MODES if self.format == LEGACY_FORMAT else MODES

    @property
    def vpn_mode(self):
        return "zapret2_vpn" if self.format == LEGACY_FORMAT else "vpn_auto"


def template(legacy=False):
    return {
        "format": LEGACY_FORMAT if legacy else FORMAT,
        "context": {
            "network": "unknown",
            "private_dns": "unknown",
            "stable": "unknown",
            ("zapret2_quic_to_tcp" if legacy else "vpn_auto_quic_to_tcp"): "unknown",
        },
        "runs": [
            {"mode": mode, "observations": dict.fromkeys(CHECKS, "not_run")}
            for mode in (LEGACY_MODES if legacy else MODES)
        ],
    }


def unique_object(pairs):
    value = {}
    for key, entry in pairs:
        if key in value:
            raise InputError("Duplicate JSON field.")
        value[key] = entry
    return value


def fields(obj, keys, label):
    if not isinstance(obj, dict) or obj.keys() != keys:
        raise InputError(f"Unexpected fields in {label}.")


def choice(value, options, label):
    if not isinstance(value, str) or value not in options:
        raise InputError(f"Invalid value for {label}.")
    return value


def parse(raw):
    if len(raw) > MAX_BYTES:
        raise InputError("Field log exceeds the size limit.")
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    except InputError:
        raise
    except (ValueError, RecursionError):
        raise InputError("Expected a UTF-8 JSON field log.") from None
    fields(doc, {"format", "context", "runs"}, "field log")
    format_id = choice(doc["format"], {FORMAT, LEGACY_FORMAT}, "format")
    legacy = format_id == LEGACY_FORMAT
    modes = LEGACY_MODES if legacy else MODES
    quic_key = "zapret2_quic_to_tcp" if legacy else "vpn_auto_quic_to_tcp"
    ctx = doc["context"]
    fields(ctx, {"network", "private_dns", "stable", quic_key}, "context")
    network = choice(ctx["network"], NETWORKS, "network")
    private_dns = choice(ctx["private_dns"], {"off", "automatic", "provider", "unknown"}, "private_dns")
    stable = choice(ctx["stable"], {"yes", "no", "unknown"}, "stable")
    quic = choice(ctx[quic_key], {"on", "off", "unknown"}, "zapret2_quic_to_tcp")

    runs = doc["runs"]
    if not isinstance(runs, list) or len(runs) != len(modes):
        raise InputError("Expected one entry for each mode of the declared format.")
    observations = {}
    for run in runs:
        fields(run, {"mode", "observations"}, "run")
        mode = choice(run["mode"], modes, "mode")
        if mode in observations:
            raise InputError("Duplicate mode.")
        checked = run["observations"]
        fields(checked, CHECKS.keys(), "observations")
        for check in CHECKS:
            choice(checked[check], STATUSES, check)
        for followup, first in PLAYBACK_FOLLOWUPS.items():
            if checked[followup] in DECISIVE and checked[first] != "pass":
                raise InputError(f"{followup} requires a recorded successful start.")
        observations[mode] = checked
    return FieldSession(network, private_dns, stable, quic, observations, format_id)


def load_field(path):
    with path.open("rb") as stream:
        return parse(stream.read(MAX_BYTES + 1))


def select_matrices(archive, ids, network):
    if not 1 <= len(ids) <= len(ENDPOINTS) or len(set(ids)) != len(ids):
        raise InputError("Select one to three distinct DPTS records.")
    matrices = {}
    for ident in ids:
        try:
            matrix = parse_matrix(extract_record(archive, ident, "csv").decode("utf-8"))
        except ValueError:
            raise InputError("A selected record has no valid DPTS/1 matrix.") from None
        host = matrix.meta["host"]
        if host not in ENDPOINTS or matrix.plan() != MEDIA_PLAN:
            raise InputError("A selected matrix does not match an ordered RC14 media preset.")
        if network == "unknown" or matrix.meta["network"] != network.upper():
            raise InputError("The selected matrix network category must match the declared field network.")
        if host in matrices:
            raise InputError("Select only one matrix per media endpoint.")
        matrices[host] = matrix
    return matrices


def observations_table(session):
    rows = ["| Check | " + " | ".join(session.modes[mode] for mode in session.runs) + " |",
            "|---|" + "---|" * len(session.runs)]
    for key, label in CHECKS.items():
        rows.append(f"| {label} | " + " | ".join(STATUSES[run[key]] for run in session.runs.values()) + " |")
    rows.append("| Decisive observations | " + " | ".join(
        f"{sum(status in DECISIVE for status in run.values())}/{len(CHECKS)}"
        for run in session.runs.values()
    ) + " |")
    return rows


def paired_table(session):
    if session.stable != "yes" or "unknown" in (session.network, session.private_dns):
        return ["Paired counts require confirmation of a stable context and known network and Private DNS settings."]
    rows = ["| From | To | Decisive pairs | Failed → Passed | Passed → Failed | Same |",
            "|---|---|---:|---:|---:|---:|"]
    for source, target in combinations(session.modes, 2):
        if session.vpn_mode in (source, target) and session.quic_to_tcp == "unknown":
            rows.append(f"| {session.modes[source]} | {session.modes[target]} | — | — | — | — |")
            continue
        pairs = [(session.runs[source][key], session.runs[target][key]) for key in CHECKS
                 if session.runs[source][key] in DECISIVE and session.runs[target][key] in DECISIVE]
        if not pairs:
            rows.append(f"| {session.modes[source]} | {session.modes[target]} | 0/{len(CHECKS)} | — | — | — |")
            continue
        gains = pairs.count(("fail", "pass"))
        losses = pairs.count(("pass", "fail"))
        rows.append(f"| {session.modes[source]} | {session.modes[target]} | {len(pairs)}/{len(CHECKS)} | {gains} | {losses} | "
                    f"{len(pairs) - gains - losses} |")
    if session.quic_to_tcp == "unknown":
        rows += ["", f"Pairs involving {session.modes[session.vpn_mode] if session.format != LEGACY_FORMAT else 'Zapret2'} require its QUIC to TCP setting."]
    return rows


def transport_table(matrices):
    rows = ["| Endpoint | Run state | Observations | Handshake | Transport | Bounded HTTPS | Fixed content |",
            "|---|---|---:|---:|---:|---:|---:|"]
    extra = []
    for host, label in ENDPOINTS.items():
        matrix = matrices.get(host)
        if matrix is None:
            rows.append(f"| {label} | No selected record | — | — | — | — | — |")
            continue
        planned, matched, *verified = counts(matrix.rows)
        values = " | ".join(f"{n}/{planned}" if matched else "—" for n in verified)
        rows.append(f"| {label} | {matrix.meta['run_state']} | {matched}/{planned} | {values} |")
        if matched:
            stages, statuses = observation_counts(matrix.rows)
            for name, totals in (("TLS/QUIC stages", stages), ("HTTP status classes", statuses)):
                summary = ", ".join(f"{key}={value}" for key, value in sorted(totals.items()))
                extra.append(f"- {label} · {name} among matched rows · {summary}")
    return rows + ([""] + extra if extra else [])


def render(session, matrices):
    lines = [
        "# DPpass Android media field session", "",
        f"Network · {session.network}  ",
        f"Private DNS · {session.private_dns}  ",
        f"Stable context confirmed · {session.stable}  ",
        f"{session.modes[session.vpn_mode]} QUIC to TCP · {session.quic_to_tcp}", "",
        "## Recorded application observations", "",
        *observations_table(session), "",
        "## Paired application outcomes", "",
        *paired_table(session), "",
        "Pair counts describe changes in recorded outcomes under the declared settings.", "",
        "## Archived transport observations", "",
        "These archived RC14-plan DPTS matrices report web transport separately from playback; they do not establish which current mode carried it.", "",
        *transport_table(matrices), "",
        "The field log records operator observations. DPTS association checks the network category and preset only.",
    ]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    blank = commands.add_parser("template", help="print a blank JSON field log")
    blank.add_argument("--legacy", action="store_true", help="generate the historical RC14 format")
    report = commands.add_parser("report", help="print a Markdown field report")
    report.add_argument("field_log", type=Path)
    report.add_argument("--archive", type=Path, help="DPTS archive export")
    report.add_argument("--matrix", action="append", default=[], metavar="UUID",
                        help="select an exact RC14 matrix from the archive, up to three times")
    args = parser.parse_args(argv)
    if args.command == "template":
        print(json.dumps(template(legacy=args.legacy), indent=2))
        return 0
    if (args.archive is not None) != bool(args.matrix):
        parser.error("--archive and --matrix must be provided together")
    if len(args.matrix) > len(ENDPOINTS):
        parser.error("select up to three DPTS matrices")
    try:
        session = load_field(args.field_log)
        if args.archive is not None:
            try:
                archive = load_archive(args.archive)
            except (OSError, ValueError):
                raise InputError("Unable to read a valid DPTS archive.") from None
            matrices = select_matrices(archive, args.matrix, session.network)
        else:
            matrices = {}
    except InputError as error:
        print(error, file=sys.stderr)
        return 2
    except OSError:
        print("Unable to read the field log.", file=sys.stderr)
        return 2
    print(render(session, matrices))
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())

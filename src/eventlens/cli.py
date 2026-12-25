"""Command-line interface (see SPEC.md section 3)."""

from __future__ import annotations

import argparse
import logging
import os
import sys
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path

from eventlens import __version__
from eventlens.analyzer import TruncatedLog, analyze
from eventlens.catalog import Severity
from eventlens.color import COLOR_MODES, should_color
from eventlens.models import Event
from eventlens.power import parse_battery_report
from eventlens.report import render
from eventlens.report_json import render_json
from eventlens.report_markdown import render_markdown
from eventlens.sleepstudy import parse_sleepstudy
from eventlens.sources import (
    DEFAULT_CHANNELS,
    SourceError,
    read_file,
    read_live,
    remove_duplicates,
)
from eventlens.timeline import build_timeline

DEFAULT_DAYS = 7
MAX_DAYS = 36500  # 100 years: more than any log holds, and well inside the datetime range
DEFAULT_MAX_EVENTS = 5000
DEFAULT_TOP = 10
FORMATS = ("text", "json", "markdown")

# Severities --fail-on accepts. Info is left out: it is never a problem.
FAIL_ON_LEVELS = ("low", "medium", "high", "critical")

EXIT_OK = 0
EXIT_FINDINGS = 1  # --fail-on found a problem at or above the chosen severity
EXIT_ERROR = 2

logger = logging.getLogger(__name__)


def _positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"expected a whole number, got {value!r}") from None
    if number < 1:
        raise argparse.ArgumentTypeError(f"must be 1 or more, got {number}")
    return number


def _days(value: str) -> int:
    number = _positive_int(value)
    if number > MAX_DAYS:
        raise argparse.ArgumentTypeError(f"must be {MAX_DAYS} or less, got {number}")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="eventlens",
        description=(
            "Explain what went wrong on a Windows PC, in plain English, from its "
            "event logs, a SleepStudy report, or a battery report. With none of --file, "
            "--sleepstudy, and --battery-report, reads the live System and Application "
            "logs (Windows only)."
        ),
    )
    parser.add_argument(
        "--file",
        action="append",
        type=Path,
        metavar="PATH",
        help="exported .evtx or .xml log to read; repeat to combine logs",
    )
    parser.add_argument(
        "--battery-report",
        type=Path,
        metavar="PATH",
        help=(
            "report battery health, alone or with event logs, from a file made with "
            "'powercfg /batteryreport /xml /output PATH'"
        ),
    )
    parser.add_argument(
        "--sleepstudy",
        type=Path,
        metavar="PATH",
        help=(
            "report sleep and standby problems, alone or with event logs, from a file made with "
            "'powercfg /sleepstudy /xml /output PATH' (administrator prompt)"
        ),
    )
    parser.add_argument(
        "--channel",
        action="append",
        metavar="NAME",
        help="live mode only: log channel to read (default: System and Application)",
    )
    parser.add_argument(
        "--days",
        type=_days,
        default=DEFAULT_DAYS,
        metavar="N",
        help=(
            f"only look at the last N days (default: {DEFAULT_DAYS}); for files, "
            "counted back from the newest event in the file"
        ),
    )
    parser.add_argument(
        "--max-events",
        type=_positive_int,
        metavar="N",
        help=f"live mode only: newest events to read per channel (default: {DEFAULT_MAX_EVENTS})",
    )
    parser.add_argument(
        "--include-warnings",
        action="store_true",
        help="also list unrecognised warnings, not just errors",
    )
    parser.add_argument(
        "--top",
        type=_positive_int,
        default=DEFAULT_TOP,
        metavar="N",
        help=f"most unrecognised event types to list (default: {DEFAULT_TOP})",
    )
    parser.add_argument(
        "--format",
        choices=FORMATS,
        default="text",
        help="report format (default: text); json always uses UTC and lists everything",
    )
    parser.add_argument(
        "--color",
        choices=COLOR_MODES,
        default="auto",
        help=(
            "colour the text report (default: auto, which colours a terminal "
            "unless NO_COLOR is set)"
        ),
    )
    parser.add_argument(
        "--output",
        type=Path,
        metavar="FILE",
        help="write the report to FILE (UTF-8) instead of printing it",
    )
    parser.add_argument(
        "--fail-on",
        choices=FAIL_ON_LEVELS,
        metavar="SEVERITY",
        help=(
            "exit with code 1 if any problem is at least this severe "
            f"({', '.join(FAIL_ON_LEVELS)}); the report is still produced"
        ),
    )
    parser.add_argument(
        "--timeline",
        action="store_true",
        help="also list each boot with how long it ran, how it ended, and what led up to a crash",
    )
    parser.add_argument("--utc", action="store_true", help="show times in UTC")
    parser.add_argument(
        "--verbose", action="store_true", help="show the latest raw event for each finding"
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _read_events(args: argparse.Namespace) -> tuple[list[Event], datetime, list[TruncatedLog]]:
    """Read every input.

    Returns the events, the time the window ends at, and the live logs that
    had more events than ``--max-events`` allows.
    """
    now = datetime.now(timezone.utc)
    if args.file:
        loaded = [event for path in args.file for event in read_file(path)]
        events = remove_duplicates(loaded)
        if repeats := len(loaded) - len(events):
            logger.warning("Ignored %d duplicate event(s) found in more than one place", repeats)
        newest = max((e.time for e in events), default=now)
        return events, newest, []

    # Channel names ignore case; reading one twice would count its events twice.
    channels = {name.lower(): name for name in args.channel or DEFAULT_CHANNELS}.values()
    max_events = args.max_events or DEFAULT_MAX_EVENTS
    events = []
    truncated = []
    for channel in channels:
        live = read_live(channel, days=args.days, max_events=max_events)
        events += live.events
        if live.truncated:
            oldest = min((e.time for e in live.events), default=None)
            truncated.append(TruncatedLog(channel, max_events, oldest))
    return events, now, truncated


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.file and (args.channel or args.max_events):
        parser.error("--channel and --max-events only apply to live logs, not --file")
    power_report = args.sleepstudy is not None or args.battery_report is not None
    standalone = power_report and not args.file and not args.channel
    if standalone and (args.max_events or args.timeline):
        parser.error('--max-events and --timeline require event logs (--file or --channel)')

    logging.basicConfig(format="eventlens: warning: %(message)s", level=logging.WARNING)
    # Event data can contain any character; never crash on a console that
    # can't display one.
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if reconfigure is not None:
        reconfigure(errors="replace")

    try:
        batteries = parse_battery_report(args.battery_report) if args.battery_report else None
        sleep = parse_sleepstudy(args.sleepstudy) if args.sleepstudy else None
        if standalone:
            events, window_end, truncated = [], datetime.now(timezone.utc), []
        else:
            events, window_end, truncated = _read_events(args)
    except SourceError as exc:
        print(f"eventlens: error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    since = window_end - timedelta(days=args.days)
    analysis = analyze(
        events, since=since, include_warnings=args.include_warnings, truncated=truncated
    )
    timeline = build_timeline(events, since) if args.timeline else None
    if args.format == "json":
        text = render_json(
            analysis,
            verbose=args.verbose,
            batteries=batteries,
            sleep=sleep,
            timeline=timeline,
            event_logs_read=not standalone,
        )
    elif args.format == "markdown":
        text = render_markdown(
            analysis,
            top=args.top,
            utc=args.utc,
            verbose=args.verbose,
            batteries=batteries,
            sleep=sleep,
            timeline=timeline,
            event_logs_read=not standalone,
        )
    else:
        # Only colour what goes to a screen, never a file.
        use_color = args.output is None and should_color(args.color, sys.stdout, os.environ)
        text = render(
            analysis,
            top=args.top,
            utc=args.utc,
            verbose=args.verbose,
            color=use_color,
            batteries=batteries,
            sleep=sleep,
            timeline=timeline,
            event_logs_read=not standalone,
        )
    if args.output is not None:
        try:
            args.output.write_text(text, encoding="utf-8")
        except OSError as exc:
            print(
                f"eventlens: error: could not write the report to {args.output}: "
                f"{exc.strerror or exc}",
                file=sys.stderr,
            )
            return EXIT_ERROR
    else:
        sys.stdout.write(text)

    if args.fail_on is not None:
        threshold = Severity[args.fail_on.upper()]
        if any(finding.severity >= threshold for finding in analysis.problems):
            return EXIT_FINDINGS
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())

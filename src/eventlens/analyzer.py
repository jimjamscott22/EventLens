"""Turn a list of events into ranked findings (see SPEC.md section 4)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from eventlens.catalog import (
    BLUE_SCREEN,
    BUGCHECK_1001,
    CRASH_EVENTS,
    CRASH_WHILE_ASLEEP,
    FORCED_POWER_OFF,
    INCIDENT_RULES,
    KERNEL_POWER_41,
    POWER_LOSS,
    ROUTINE_SERVICE_ERRORS,
    WAKES_IMMEDIATELY,
    Rule,
    Severity,
    describe_stop_code,
    event_key,
    lookup,
    parse_stop_code,
    routine_service_for,
)
from eventlens.catalog import (
    field as data_field,
)
from eventlens.models import Event, Level

# Crash events this close together come from the same unexpected shutdown.
INCIDENT_WINDOW = timedelta(minutes=10)
# A wake this soon after going to sleep means the PC never really rested.
QUICK_WAKE = timedelta(minutes=2)
# This many quick wakes in the period is a pattern, not a one-off.
QUICK_WAKE_MIN = 5


@dataclass
class Finding:
    """One kind of problem, with every occurrence grouped together."""

    rule: Rule
    count: int = 0
    first: datetime | None = None
    last: datetime | None = None
    details: Counter[str] = field(default_factory=Counter)
    sample: Event | None = None

    def add(self, time: datetime, detail: str | None, sample: Event) -> None:
        self.count += 1
        if self.first is None or time < self.first:
            self.first = time
        if self.last is None or time >= self.last:
            self.last = time
            self.sample = sample
        if detail:
            self.details[detail] += 1

    @property
    def severity(self) -> Severity:
        return self.rule.severity_for(self.count)


@dataclass
class UnrecognisedGroup:
    """Events of one (provider, ID) that the catalog doesn't explain yet."""

    provider: str
    event_id: int
    level: Level
    count: int = 0
    last: datetime | None = None


@dataclass(frozen=True)
class TruncatedLog:
    """A live log with more events in the period than ``--max-events`` allows."""

    channel: str
    limit: int
    oldest: datetime | None  # the oldest event that was read


@dataclass
class Analysis:
    findings: list[Finding]
    unrecognised: list[UnrecognisedGroup]
    events_read: int
    events_in_window: int
    start: datetime | None
    end: datetime | None
    computers: list[str]
    channels: list[str]
    truncated: list[TruncatedLog] = field(default_factory=list)

    @property
    def problems(self) -> list[Finding]:
        return [f for f in self.findings if f.severity > Severity.INFO]

    @property
    def normal(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == Severity.INFO]

    @property
    def worst(self) -> Severity:
        return max((f.severity for f in self.findings), default=Severity.INFO)

    @property
    def verdict(self) -> str:
        worst = self.worst
        if worst == Severity.CRITICAL:
            return "Serious problems found."
        if worst == Severity.HIGH:
            return "Problems found that need attention."
        if worst > Severity.INFO:
            return "Minor issues found."
        return "No significant problems found."

    @property
    def headline(self) -> str:
        incidents = {
            f.rule.key: f.count for f in self.findings if f.rule.key in _INCIDENT_KEYS
        }
        total = sum(incidents.values())
        if total:
            sentence = f"This PC shut down unexpectedly {_times(total)}"
            blue = incidents.get(BLUE_SCREEN.key, 0)
            if blue:
                sentence += f", including {blue} blue screen crash"
                sentence += "es" if blue != 1 else ""
            return sentence + "."
        problems = self.problems
        if problems:
            top = problems[0]
            return f"Top issue: {top.rule.title.lower()} ({_times(top.count)})."
        return "Nothing in these logs needs attention."


_INCIDENT_KEYS = {rule.key for rule in INCIDENT_RULES}


def _times(count: int) -> str:
    return "1 time" if count == 1 else f"{count} times"


def _group_incidents(events: list[Event]) -> list[list[Event]]:
    """Split crash events into incidents, one per unexpected shutdown.

    An incident starts with its earliest event and takes in later events
    within ``INCIDENT_WINDOW``. Each restart writes each crash event at most
    once, so a repeated event ID always starts a new incident. Events from
    different computers (when several logs are combined) never share an
    incident.
    """
    by_computer: dict[str, list[Event]] = {}
    for event in events:
        by_computer.setdefault(event.computer.lower(), []).append(event)

    incidents: list[list[Event]] = []
    for computer_events in by_computer.values():
        current: list[Event] | None = None
        for event in sorted(computer_events, key=lambda e: e.time):
            if (
                current is not None
                and event.time - current[0].time <= INCIDENT_WINDOW
                and event_key(event) not in {event_key(e) for e in current}
            ):
                current.append(event)
            else:
                current = [event]
                incidents.append(current)
    return incidents


def _nonzero(value: str | None) -> bool:
    return bool(value) and value.strip() not in ("0", "")


def classify_incident(events: list[Event]) -> tuple[Rule, str | None]:
    """Decide what kind of crash an incident was, and its stop code if any."""
    by_key = {event_key(e): e for e in events}
    bugcheck = by_key.get(BUGCHECK_1001)
    power = by_key.get(KERNEL_POWER_41)

    code = None
    if bugcheck is not None:
        code = parse_stop_code(data_field(bugcheck, "param1"))
    if code is None and power is not None:
        code = parse_stop_code(data_field(power, "BugcheckCode")) or None

    if bugcheck is not None or code:
        detail = describe_stop_code(code) if code else "Stop code not recorded"
        return BLUE_SCREEN, detail
    if power is not None and _nonzero(data_field(power, "PowerButtonTimestamp")):
        return FORCED_POWER_OFF, None
    return POWER_LOSS, None


def _hours(span: timedelta) -> str:
    minutes = round(span.total_seconds() / 60)
    if minutes < 60:
        return f"{minutes} minutes"
    hours = round(minutes / 60)
    return f"about {hours} hour{'s' if hours != 1 else ''}"


def _sleep_trail(events: list[Event]) -> dict[str, list[tuple[datetime, str, Event]]]:
    """Each computer's sleep and wake events in time order, as (time, kind, event)."""
    trail: dict[str, list[tuple[datetime, str, Event]]] = {}
    for event in events:
        rule = lookup(event)
        if rule is not None and rule.key in ("sleep", "wake"):
            trail.setdefault(event.computer.lower(), []).append((event.time, rule.key, event))
    for entries in trail.values():
        entries.sort(key=lambda entry: entry[0])
    return trail


def _asleep_at_crash(
    incident: list[Event],
    trail: dict[str, list[tuple[datetime, str, Event]]],
    after: datetime | None,
) -> tuple[datetime, Event] | None:
    """The sleep event the PC was last in before this crash, if it never woke.

    ``after`` is the start of the computer's previous crash: a sleep from before
    it belongs to that crash (the PC has restarted since), not this one.
    """
    start = incident[0].time
    before = [
        e
        for e in trail.get(incident[0].computer.lower(), [])
        if e[0] < start and (after is None or e[0] > after)
    ]
    if before and before[-1][1] == "sleep":
        return before[-1][0], before[-1][2]
    return None


def _quick_wakes(entries: list[tuple[datetime, str, Event]]) -> list[tuple[datetime, Event]]:
    quick = []
    for (t1, kind1, _), (t2, kind2, wake) in zip(entries, entries[1:], strict=False):
        if kind1 == "sleep" and kind2 == "wake" and t2 - t1 < QUICK_WAKE:
            quick.append((t2, wake))
    return quick


def _computer_names(events: list[Event]) -> list[str]:
    """Distinct computers, most events first. Names that differ only in case
    count as one computer (matching how crash incidents are grouped), shown
    in their most common spelling."""
    spellings: dict[str, Counter[str]] = {}
    for event in events:
        if event.computer:
            spellings.setdefault(event.computer.lower(), Counter())[event.computer] += 1
    ranked = sorted(spellings.values(), key=lambda s: -sum(s.values()))
    return [s.most_common(1)[0][0] for s in ranked]


def _sort_key(finding: Finding) -> tuple:
    last = finding.last.timestamp() if finding.last else 0
    return (-finding.severity, -finding.count, -last)


def analyze(
    events: Iterable[Event],
    since: datetime | None = None,
    include_warnings: bool = False,
    truncated: Iterable[TruncatedLog] = (),
) -> Analysis:
    """Group events into findings.

    ``since`` drops events older than that time. ``include_warnings`` also
    lists unrecognised warnings, not just unrecognised errors. ``truncated``
    names the logs that were only partly read, so the report can say so.
    """
    all_events = list(events)
    window = [e for e in all_events if since is None or e.time >= since]

    findings: dict[str, Finding] = {}
    crash_events: list[Event] = []
    unrecognised: dict[tuple[str, int], UnrecognisedGroup] = {}
    shown_levels = {Level.CRITICAL, Level.ERROR}
    if include_warnings:
        shown_levels.add(Level.WARNING)

    def finding_for(rule: Rule) -> Finding:
        return findings.setdefault(rule.key, Finding(rule))

    for event in window:
        if event_key(event) in CRASH_EVENTS:
            crash_events.append(event)
            continue
        rule = lookup(event)
        if rule is not None:
            detail = rule.detail(event) if rule.detail else None
            routine = routine_service_for(rule, detail)
            if routine is not None:
                finding_for(ROUTINE_SERVICE_ERRORS).add(
                    event.time, f"{routine.name}: {routine.reason}", event
                )
            else:
                finding_for(rule).add(event.time, detail, event)
        elif event.level in shown_levels:
            key = event_key(event)
            group = unrecognised.get(key)
            if group is None:
                group = unrecognised[key] = UnrecognisedGroup(
                    event.provider, event.event_id, event.level
                )
            group.count += 1
            group.level = min(group.level, event.level)
            if group.last is None or event.time > group.last:
                group.last = event.time

    for incident in _group_incidents(crash_events):
        rule, detail = classify_incident(incident)
        finding_for(rule).add(incident[0].time, detail, incident[0])

    trail = _sleep_trail(window)
    last_crash: dict[str, datetime] = {}
    for incident in sorted(_group_incidents(crash_events), key=lambda i: i[0].time):
        computer = incident[0].computer.lower()
        slept = _asleep_at_crash(incident, trail, last_crash.get(computer))
        last_crash[computer] = incident[0].time
        if slept is not None:
            slept_at, sleep_event = slept
            detail = _hours(incident[0].time - slept_at)
            finding_for(CRASH_WHILE_ASLEEP).add(incident[0].time, detail, sleep_event)
    for entries in trail.values():
        quick = _quick_wakes(entries)
        if len(quick) >= QUICK_WAKE_MIN:
            for time, event in quick:
                finding_for(WAKES_IMMEDIATELY).add(time, None, event)

    times = [e.time for e in window]
    return Analysis(
        findings=sorted(findings.values(), key=_sort_key),
        unrecognised=sorted(
            unrecognised.values(),
            key=lambda g: (-g.count, -(g.last.timestamp() if g.last else 0)),
        ),
        events_read=len(all_events),
        events_in_window=len(window),
        start=min(times, default=None),
        end=max(times, default=None),
        computers=_computer_names(window),
        channels=sorted({e.channel for e in window if e.channel}),
        truncated=list(truncated),
    )

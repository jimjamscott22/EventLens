import json
from datetime import timedelta
from pathlib import Path

import pytest

from eventlens.analyzer import analyze
from eventlens.cli import main
from eventlens.models import Level
from eventlens.report import Clock
from eventlens.timeline import build_timeline, format_uptime
from eventlens.timeline_report import json_data, text_lines

SAMPLE = Path(__file__).parent.parent / "examples" / "sample_week.xml"
KG = "Microsoft-Windows-Kernel-General"
KP = "Microsoft-Windows-Kernel-Power"


def boot(make_event, minutes):
    return [
        make_event(KG, 12, minutes=minutes, level=Level.INFORMATION),
        make_event("EventLog", 6005, minutes=minutes, level=Level.INFORMATION),
    ]


def test_one_boot_writes_two_events_but_counts_once(make_event):
    timeline = build_timeline(boot(make_event, 0))
    assert len(timeline.runs) == 1


def test_clean_shutdown(make_event):
    events = [
        *boot(make_event, 0),
        make_event(KG, 13, minutes=120, level=Level.INFORMATION),
        make_event("EventLog", 6006, minutes=120, level=Level.INFORMATION),
        *boot(make_event, 130),
    ]
    first, second = build_timeline(events).runs
    assert first.ended_by == "clean"
    assert first.uptime == timedelta(minutes=120)
    assert second.ended_by == "open"


def test_crash_run_has_kind_and_lead_up(make_event):
    events = [
        *boot(make_event, 0),
        make_event("Display", 4101, minutes=96, level=Level.WARNING),
        make_event("Display", 4101, minutes=97, level=Level.WARNING),
        make_event("Application Error", 1000, minutes=50),  # too early to count
        make_event("Some", 5, minutes=98, level=Level.INFORMATION),  # not a problem
        *boot(make_event, 100),
        make_event(KP, 41, minutes=100.2, level=Level.CRITICAL, data={"BugcheckCode": "159"}),
    ]
    first, _ = build_timeline(events).runs
    assert first.ended_by == "crash"
    assert first.crash_title == "Blue screen crash"
    assert "DRIVER_POWER_STATE_FAILURE" in first.crash_detail
    assert first.lead_up == [("Display driver stopped responding and recovered", 2)]
    assert first.uptime == timedelta(minutes=98)


def test_crash_events_are_not_their_own_lead_up(make_event):
    events = [
        *boot(make_event, 0),
        *boot(make_event, 10),
        make_event(KP, 41, minutes=10.1, level=Level.CRITICAL, data={"BugcheckCode": "0"}),
    ]
    first, _ = build_timeline(events).runs
    assert first.lead_up == []
    assert first.crash_title == "Sudden power loss or hard freeze"


def test_computers_are_separate(make_event):
    events = [
        make_event(KG, 12, minutes=0, level=Level.INFORMATION, computer="A"),
        make_event(KG, 12, minutes=5, level=Level.INFORMATION, computer="B"),
        make_event(KG, 13, minutes=60, level=Level.INFORMATION, computer="A"),
    ]
    runs = {r.computer: r for r in build_timeline(events).runs}
    assert runs["A"].ended_by == "clean"
    assert runs["B"].ended_by == "open"


def test_since_drops_runs_that_ended_earlier(make_event):
    events = [*boot(make_event, 0), *boot(make_event, 50), *boot(make_event, 300)]
    timeline = build_timeline(events, since=events[0].time + timedelta(minutes=100))
    assert [r.start for r in timeline.runs] == [events[2].time, events[4].time]
    assert (timeline.starts, len(timeline.crashes)) == (1, 1)


def crash(make_event, minutes):
    return make_event(
        KP, 41, minutes=minutes, level=Level.CRITICAL, data={"BugcheckCode": "159"}
    )


def test_run_from_before_the_period_that_crashed_in_it_is_shown(make_event):
    events = [
        *boot(make_event, 0),
        make_event("disk", 7, minutes=299),
        *boot(make_event, 300),
        crash(make_event, 300.2),
    ]
    since = events[0].time + timedelta(minutes=100)
    timeline = build_timeline(events, since=since)
    first = timeline.runs[0]
    assert first.crash_title == "Blue screen crash"
    assert first.uptime == timedelta(minutes=299)
    assert first.lead_up == [("Bad block on a drive", 1)]
    assert timeline.starts == 1
    assert "1 time, including 1 blue screen crash" in analyze(events, since).headline


def test_run_still_going_from_before_the_period_is_shown(make_event):
    events = [*boot(make_event, 0), make_event("Some", 5, minutes=300)]
    timeline = build_timeline(events, since=events[0].time + timedelta(minutes=100))
    assert [r.ended_by for r in timeline.runs] == ["open"]
    assert timeline.starts == 0


@pytest.mark.parametrize("earlier", [True, False], ids=["events before", "log begins at the boot"])
def test_crash_of_a_run_that_began_before_the_log(make_event, earlier):
    events = [*boot(make_event, 100), crash(make_event, 100.2)]
    if earlier:
        events.insert(0, make_event("disk", 7, minutes=99))
    timeline = build_timeline(events)
    first = timeline.runs[0]
    assert (first.start, first.uptime, first.ended_by) == (None, None, "crash")
    assert first.crash_title == "Blue screen crash"
    assert first.lead_up == ([("Bad block on a drive", 1)] if earlier else [])
    text = "\n".join(text_lines(timeline, Clock(utc=True), 10))
    assert "1 start and 1 crash in this period." in text
    ran = "ran until 1 Oct 13:39" if earlier else "was running"
    assert f"Started before this log: {ran}, then blue screen crash" in text
    run = json_data(timeline)["timeline"]["runs"][0]
    assert (run["start"], run["uptime_seconds"]) == (None, None)


def test_clean_shutdown_of_a_run_that_began_before_the_log(make_event):
    events = [make_event(KG, 13, minutes=90, level=Level.INFORMATION), *boot(make_event, 100)]
    first, second = build_timeline(events).runs
    assert (first.start, first.ended_by) == (None, "clean")
    assert second.ended_by == "open"


def test_log_that_begins_mid_run_is_not_a_crash_without_evidence(make_event):
    events = [make_event("Some", 5, minutes=90), *boot(make_event, 100)]
    assert [r.ended_by for r in build_timeline(events).runs] == ["open"]


def test_format_uptime():
    assert format_uptime(timedelta(minutes=5)) == "5m"
    assert format_uptime(timedelta(minutes=125)) == "2h 05m"
    assert format_uptime(timedelta(days=2, hours=3)) == "2d 3h"


def test_text_report(capsys):
    assert main(["--file", str(SAMPLE), "--utc", "--timeline"]) == 0
    out = capsys.readouterr().out
    assert "Boots and uptime" in out
    assert "4 starts and 4 crashes in this period." in out
    assert "blue screen crash" in out
    assert "Just before:" in out
    assert all(len(line) <= 75 for line in out.splitlines())


def test_timeline_is_off_by_default(capsys):
    main(["--file", str(SAMPLE), "--utc"])
    assert "Boots and uptime" not in capsys.readouterr().out


def test_markdown_and_json(capsys):
    main(["--file", str(SAMPLE), "--timeline", "--format", "markdown"])
    assert "## Boots and uptime" in capsys.readouterr().out
    main(["--file", str(SAMPLE), "--timeline", "--format", "json"])
    doc = json.loads(capsys.readouterr().out)
    assert doc["timeline"]["starts"] == 4
    assert doc["timeline"]["crashes"] == 4
    assert doc["timeline"]["runs"][0]["start"] == "2026-09-30T22:00:00Z"
    run = doc["timeline"]["runs"][1]
    assert run["ended_by"] == "crash"
    assert run["crash"] == "Forced power-off"
    assert run["uptime_seconds"] > 0


def test_top_limits_runs(capsys):
    main(["--file", str(SAMPLE), "--timeline", "--top", "2", "--utc"])
    assert "...and 3 earlier" in capsys.readouterr().out


def test_computer_names_differing_in_case_are_one_computer(make_event):
    events = [
        make_event(KG, 12, minutes=0, level=Level.INFORMATION, computer="TEST-PC"),
        make_event(KG, 13, minutes=60, level=Level.INFORMATION, computer="test-pc"),
        make_event(KG, 12, minutes=70, level=Level.INFORMATION, computer="TEST-PC"),
    ]
    first, second = build_timeline(events).runs
    assert first.ended_by == "clean"
    assert first.uptime == timedelta(minutes=60)
    assert first.computer == second.computer == "TEST-PC"


def test_lead_up_stays_inside_the_run(make_event):
    events = [
        make_event("Display", 4101, minutes=9, level=Level.WARNING),  # the earlier run's
        make_event(KG, 12, minutes=0, level=Level.INFORMATION),
        make_event(KG, 13, minutes=9.5, level=Level.INFORMATION),
        *boot(make_event, 10),
        make_event("Some", 5, minutes=11, level=Level.INFORMATION),
        *boot(make_event, 20),
    ]
    clean, crashed, _ = build_timeline(events).runs
    assert clean.ended_by == "clean"
    assert crashed.ended_by == "crash"
    assert crashed.lead_up == []


def test_information_events_are_not_precursors(make_event):
    events = [
        *boot(make_event, 0),
        make_event("Audit", 1, minutes=8, level=Level.LOG_ALWAYS),
        make_event("Audit", 2, minutes=8, level=Level.INFORMATION),
        *boot(make_event, 10),
    ]
    first, _ = build_timeline(events).runs
    assert first.lead_up == []


def test_quick_successive_reboots_each_get_their_own_incident(make_event):
    events = [
        *boot(make_event, 0),
        *boot(make_event, 10),
        *boot(make_event, 12.5),
        make_event(KP, 41, minutes=10.6, level=Level.CRITICAL, data={"BugcheckCode": "0"}),
        make_event(KP, 41, minutes=12.6, level=Level.CRITICAL, data={"BugcheckCode": "159"}),
    ]
    first, second, third = build_timeline(events).runs
    assert first.crash_title == "Sudden power loss or hard freeze"
    assert second.crash_title == "Blue screen crash"
    assert third.ended_by == "open"


SCM = "Service Control Manager"


def _crash_run(make_event, lead_events):
    events = [
        *boot(make_event, 0),
        *lead_events,
        *boot(make_event, 100),
        make_event(KP, 41, minutes=100.2, level=Level.CRITICAL, data={"BugcheckCode": "159"}),
    ]
    return build_timeline(events).runs[0]


def test_routine_service_events_are_left_out_of_the_lead_up(make_event):
    isd = {"param1": "Interactive Services Detection"}
    run = _crash_run(
        make_event,
        [
            make_event(SCM, 7034, minutes=96, data=isd),
            make_event(SCM, 7034, minutes=97, data=isd),
            make_event("disk", 7, minutes=98),
        ],
    )
    assert run.lead_up == [("Bad block on a drive", 1)]


def test_only_routine_service_events_leave_no_lead_up(make_event):
    isd = {"param1": "Interactive Services Detection"}
    run = _crash_run(make_event, [make_event(SCM, 7034, minutes=97, data=isd)])
    assert run.lead_up == []


def test_other_service_events_stay_in_the_lead_up(make_event):
    run = _crash_run(
        make_event, [make_event(SCM, 7034, minutes=97, data={"param1": "Print Spooler"})]
    )
    assert run.lead_up == [("Service stopped unexpectedly", 1)]

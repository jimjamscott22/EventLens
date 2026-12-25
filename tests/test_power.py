import json
from pathlib import Path

import pytest

from eventlens.analyzer import analyze
from eventlens.catalog import Severity, lookup
from eventlens.cli import main
from eventlens.power import Battery, parse_battery_report
from eventlens.sources import LiveRead, SourceError

FIXTURE = Path(__file__).parent / "fixtures" / "battery_report.xml"
SAMPLE = Path(__file__).parent.parent / "examples" / "sample_week.xml"


def test_parse_battery_report():
    (battery,) = parse_battery_report(FIXTURE)
    assert battery == Battery("DELL 7XXYZ12", 50000, 27000, 612)
    assert battery.wear_percent == 46
    assert battery.health_percent == 54
    assert battery.severity == Severity.MEDIUM


@pytest.mark.parametrize(
    ("full", "severity"),
    [(100, Severity.INFO), (81, Severity.INFO), (79, Severity.LOW),
     (59, Severity.MEDIUM), (39, Severity.HIGH), (0, Severity.HIGH)],
)
def test_wear_thresholds(full, severity):
    assert Battery("b", 100, full).severity == severity


def test_capacity_above_design_is_zero_wear():
    assert Battery("b", 100, 110).wear_percent == 0


def test_bad_files(tmp_path):
    bad = tmp_path / "bad.xml"
    bad.write_text("not xml")
    with pytest.raises(SourceError):
        parse_battery_report(bad)
    wrong = tmp_path / "wrong.xml"
    wrong.write_text("<SleepStudy/>")
    with pytest.raises(SourceError, match="not a battery report"):
        parse_battery_report(wrong)
    with pytest.raises(SourceError):
        parse_battery_report(tmp_path / "missing.xml")


@pytest.mark.parametrize(
    ("provider", "event_id", "key"),
    [
        ("Microsoft-Windows-Kernel-Processor-Power", 37, "cpu-throttled"),
        ("Microsoft-Windows-Kernel-Power", 42, "sleep"),
        ("Microsoft-Windows-Kernel-Power", 507, "wake"),
        ("Microsoft-Windows-Power-Troubleshooter", 1, "wake"),
    ],
)
def test_power_events_are_recognised(make_event, provider, event_id, key):
    assert lookup(make_event(provider, event_id)).key == key


def test_sleep_events_are_normal_activity(make_event):
    events = [make_event("Microsoft-Windows-Kernel-Power", 42, minutes=i) for i in range(3)]
    analysis = analyze(events)
    assert analysis.problems == []
    assert analysis.normal[0].count == 3


def test_text_report_has_battery_section(capsys):
    assert main(["--file", str(SAMPLE), "--battery-report", str(FIXTURE)]) == 0
    out = capsys.readouterr().out
    assert "Battery health" in out
    flat = " ".join(out.split())
    assert "54% of original capacity (27,000 of 50,000 mWh), 612 charge cycles" in flat
    assert all(len(line) <= 75 for line in out.splitlines())


def test_markdown_and_json_battery(capsys):
    main(["--file", str(SAMPLE), "--battery-report", str(FIXTURE), "--format", "markdown"])
    assert "## Battery health" in capsys.readouterr().out
    main(["--file", str(SAMPLE), "--battery-report", str(FIXTURE), "--format", "json"])
    doc = json.loads(capsys.readouterr().out)
    assert doc["batteries"][0]["wear_percent"] == 46
    assert doc["batteries"][0]["severity"] == "medium"


def test_no_battery_report_leaves_output_unchanged(capsys):
    main(["--file", str(SAMPLE), "--format", "json"])
    assert "batteries" not in json.loads(capsys.readouterr().out)


def test_bad_battery_report_exits_2(tmp_path, capsys):
    bad = tmp_path / "bad.xml"
    bad.write_text("nope")
    assert main(["--file", str(SAMPLE), "--battery-report", str(bad)]) == 2
    assert "error" in capsys.readouterr().err


@pytest.mark.parametrize("fmt", ["text", "markdown", "json"])
def test_battery_report_alone_does_not_read_logs(monkeypatch, capsys, fmt):
    def forbidden(*args, **kwargs):
        pytest.fail("read event logs in standalone mode")

    monkeypatch.setattr("eventlens.cli._read_events", forbidden)
    assert main(["--battery-report", str(FIXTURE), "--format", fmt]) == 0
    out = capsys.readouterr().out
    if fmt == "json":
        doc = json.loads(out)
        assert doc["report_type"] == "battery_diagnostics"
        assert doc["batteries"][0]["wear_percent"] == 46
        assert "verdict" not in doc
        assert "sleep_study" not in doc
    else:
        assert "EventLens battery diagnostics" in out
        assert "Battery health" in out
        assert "Verdict:" not in out


@pytest.mark.parametrize("option", [["--timeline"], ["--max-events", "5"]])
def test_battery_report_alone_rejects_event_only_options(option):
    with pytest.raises(SystemExit) as exc:
        main(["--battery-report", str(FIXTURE), *option])
    assert exc.value.code == 2


def test_battery_report_with_a_channel_still_reads_logs(monkeypatch, capsys):
    calls = []

    def live(channel, **kwargs):
        calls.append(channel)
        return LiveRead([], truncated=False)

    monkeypatch.setattr("eventlens.cli.read_live", live)
    assert main(["--battery-report", str(FIXTURE), "--channel", "System"]) == 0
    assert calls == ["System"]
    assert "Battery health" in capsys.readouterr().out

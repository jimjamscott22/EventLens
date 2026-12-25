from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from eventlens import sources
from eventlens.models import Level
from eventlens.sources import (
    SourceError,
    parse_events_xml,
    parse_time,
    read_file,
    read_live,
    remove_duplicates,
)

FIXTURES = Path(__file__).parent / "fixtures"
SAMPLE_XML = FIXTURES / "sample_events.xml"
SAMPLE_EVTX = FIXTURES / "application_small.evtx"

EVENT = """
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="{provider}"/>
    <EventID>{event_id}</EventID>
    <Level>2</Level>
    <TimeCreated SystemTime="2026-10-01T00:00:00Z"/>
  </System>
</Event>
"""


# --- Timestamps ---


def test_parse_time_trims_windows_seven_digit_fraction():
    parsed = parse_time("2026-10-01T08:15:30.1234567Z")
    assert parsed == datetime(2026, 10, 1, 8, 15, 30, 123456, tzinfo=timezone.utc)


def test_parse_time_without_zone_is_treated_as_utc():
    assert parse_time("2026-10-01T08:15:30").tzinfo == timezone.utc


def test_parse_time_converts_offsets_to_utc():
    parsed = parse_time("2026-10-01T10:00:00+02:00")
    assert parsed == datetime(2026, 10, 1, 8, 0, tzinfo=timezone.utc)


# --- XML parsing ---


def test_xml_export_parses_valid_events_and_skips_malformed_ones():
    events = read_file(SAMPLE_XML)
    assert [(e.provider, e.event_id) for e in events] == [
        ("Microsoft-Windows-Kernel-Power", 41),
        ("EventLog", 6008),
        ("Application Error", 1000),
    ]


def test_xml_event_fields():
    power = read_file(SAMPLE_XML)[0]
    assert power.level is Level.CRITICAL
    assert power.channel == "System"
    assert power.computer == "TEST-PC"
    assert power.data["BugcheckCode"] == "159"
    assert power.message.startswith("The system has rebooted")
    assert power.is_problem


def test_event_id_qualifiers_are_ignored():
    assert read_file(SAMPLE_XML)[1].event_id == 6008


def test_unnamed_data_fields_get_positional_names():
    crash = read_file(SAMPLE_XML)[2]
    assert crash.data == {"param1": "game.exe", "param2": "1.2.0.0"}


def test_bare_wevtutil_stream_without_root_element():
    stream = EVENT.format(provider="A", event_id=1) + EVENT.format(provider="B", event_id=2)
    events = parse_events_xml(stream)
    assert [(e.provider, e.event_id) for e in events] == [("A", 1), ("B", 2)]


def test_empty_input_gives_no_events():
    assert parse_events_xml("") == []
    assert parse_events_xml('<?xml version="1.0"?>\n') == []


def test_invalid_xml_raises_source_error():
    with pytest.raises(SourceError, match="Could not parse"):
        parse_events_xml("<Event><System>")


def test_xml_that_is_neither_utf8_nor_utf16_raises_source_error(tmp_path):
    path = tmp_path / "truncated.xml"
    # Invalid UTF-8, and an odd number of bytes is invalid UTF-16.
    path.write_bytes(b"\xff\xfe<\x00E\x00\xff")
    with pytest.raises(SourceError, match="not a UTF-8 or UTF-16 text file"):
        read_file(path)


def test_unreadable_xml_raises_source_error(tmp_path, monkeypatch):
    path = tmp_path / "locked.xml"
    path.write_text("<Events/>")

    def deny(self):
        raise PermissionError("Permission denied")

    monkeypatch.setattr(Path, "read_bytes", deny)
    with pytest.raises(SourceError, match="Could not read"):
        read_file(path)


def test_utf16_xml_export(tmp_path):
    path = tmp_path / "export.xml"
    path.write_text(SAMPLE_XML.read_text(encoding="utf-8"), encoding="utf-16")
    assert len(read_file(path)) == 3


# --- .evtx files (must pass on Windows, macOS, and Linux) ---


def test_evtx_file_is_read_on_any_platform():
    events = read_file(SAMPLE_EVTX)
    assert len(events) == 17
    first = events[0]
    assert (first.provider, first.event_id) == ("SecurityCenter", 1)
    assert first.level is Level.INFORMATION
    assert first.channel == "Application"
    assert first.computer == "DESKTOP-0HIJB49"
    assert first.time == datetime(2021, 3, 31, 23, 51, 45, 18767, tzinfo=timezone.utc)


def test_evtx_extension_is_case_insensitive(tmp_path):
    path = tmp_path / "APP.EVTX"
    path.write_bytes(SAMPLE_EVTX.read_bytes())
    assert len(read_file(path)) == 17


def test_non_evtx_file_with_evtx_extension_raises_source_error(tmp_path):
    path = tmp_path / "fake.evtx"
    path.write_text("not an event log")
    with pytest.raises(SourceError, match="not a readable .evtx file"):
        read_file(path)


class FakeRecords:
    """Mimics the real parser's iterator, which raises for a damaged record
    and then carries on with the next one."""

    def __init__(self, items):
        self.items = list(items)

    def __iter__(self):
        return self

    def __next__(self):
        if not self.items:
            raise StopIteration
        item = self.items.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def test_unreadable_evtx_records_are_skipped_and_logged(monkeypatch, caplog):
    good = {"data": EVENT.format(provider="Good", event_id=1)}
    items = [good, RuntimeError("Failed to parse chunk header"), {"data": "<Event"}, good]

    class FakeParser:
        def __init__(self, path):
            pass

        def records(self):
            return FakeRecords(items)

    monkeypatch.setattr(sources, "PyEvtxParser", FakeParser)
    with caplog.at_level("WARNING", logger="eventlens.sources"):
        events = sources.read_evtx(Path("damaged.evtx"))
    assert [e.provider for e in events] == ["Good", "Good"]
    assert "Skipped 2 unreadable record(s)" in caplog.text


def test_io_error_while_reading_evtx_raises_source_error(monkeypatch):
    class FakeParser:
        def __init__(self, path):
            pass

        def records(self):
            return FakeRecords([OSError("The network path was not found")])

    monkeypatch.setattr(sources, "PyEvtxParser", FakeParser)
    with pytest.raises(SourceError, match="Could not finish reading.*network path"):
        sources.read_evtx(Path("share.evtx"))


# --- Errors ---


def test_missing_file_raises_source_error(tmp_path):
    with pytest.raises(SourceError, match="File not found"):
        read_file(tmp_path / "missing.evtx")


def test_directory_is_not_treated_as_a_file(tmp_path):
    with pytest.raises(SourceError, match="File not found"):
        read_file(tmp_path)


def test_wevtutil_that_cannot_start_raises_source_error(monkeypatch):
    monkeypatch.setattr(sources.sys, "platform", "win32")
    monkeypatch.setattr(sources.shutil, "which", lambda name: "C:\\Windows\\wevtutil.exe")

    def cannot_start(*args, **kwargs):
        raise PermissionError("Access is denied")

    monkeypatch.setattr(sources.subprocess, "run", cannot_start)
    with pytest.raises(SourceError, match="Could not run wevtutil: .*Access is denied"):
        read_live("System", days=7, max_events=100)


def test_wevtutil_failure_message_is_passed_on(monkeypatch):
    monkeypatch.setattr(sources.sys, "platform", "win32")
    monkeypatch.setattr(sources.shutil, "which", lambda name: "wevtutil")

    class Failed:
        returncode = 15007
        stdout = b""
        stderr = "The specified channel could not be found.\n".encode("utf-16")

    monkeypatch.setattr(sources.subprocess, "run", lambda *a, **k: Failed())
    with pytest.raises(SourceError, match="wevtutil failed: The specified channel"):
        read_live("Nope", days=7, max_events=100)


def test_wevtutil_is_asked_for_unicode_output(monkeypatch):
    monkeypatch.setattr(sources.sys, "platform", "win32")
    monkeypatch.setattr(sources.shutil, "which", lambda name: "wevtutil")
    seen = []

    class Done:
        returncode = 0
        stdout = "<Events/>".encode("utf-16")
        stderr = b""

    monkeypatch.setattr(sources.subprocess, "run", lambda cmd, **kw: seen.append(cmd) or Done())
    assert read_live("System", days=1, max_events=5) == ([], False)
    assert "/uni:true" in seen[0]


TEXT = "Caf\u00e9 \u00dcn\u00efc\u00f6d\u00e9 \u65e5\u672c\u8a9e"


@pytest.mark.parametrize(
    ("raw", "label"),
    [
        (TEXT.encode("utf-16"), "UTF-16 with a byte order mark"),
        (TEXT.encode("utf-16-le"), "UTF-16 little-endian, no byte order mark"),
        (TEXT.encode("utf-8-sig"), "UTF-8 with a byte order mark"),
        (TEXT.encode("utf-8"), "plain UTF-8"),
    ],
    ids=lambda v: v if isinstance(v, str) else "",
)
def test_wevtutil_output_encodings_are_detected(raw, label):
    assert sources.decode_wevtutil_output(raw) == TEXT


def test_ascii_xml_in_utf16_without_bom_is_detected():
    assert sources.decode_wevtutil_output("<Events/>".encode("utf-16-le")) == "<Events/>"


def test_ansi_output_uses_the_system_code_page(monkeypatch):
    monkeypatch.setattr(sources.locale, "getpreferredencoding", lambda do_setlocale=True: "cp1252")
    assert sources.decode_wevtutil_output("Caf\u00e9".encode("cp1252")) == "Caf\u00e9"


def test_empty_wevtutil_output():
    assert sources.decode_wevtutil_output(b"") == ""


def test_live_reading_explains_it_needs_windows(monkeypatch):
    monkeypatch.setattr(sources.sys, "platform", "linux")
    with pytest.raises(SourceError, match="only works on Windows"):
        read_live("System", days=7, max_events=100)


# --- Damaged records in XML ---

GOOD = EVENT.format(provider="Good", event_id=1)
BAD_CHARACTER = EVENT.format(provider="Bad&#x1;", event_id=2)
CUT_SHORT = GOOD[: GOOD.index("</System>")]


@pytest.mark.parametrize("damaged", [BAD_CHARACTER, CUT_SHORT], ids=["bad character", "cut short"])
@pytest.mark.parametrize("wrap", ["<Events>{}</Events>", "{}"], ids=["root", "bare stream"])
def test_damaged_xml_record_is_skipped_and_logged(tmp_path, caplog, damaged, wrap):
    path = tmp_path / "log.xml"
    path.write_text(wrap.format(GOOD + damaged + GOOD), encoding="utf-8")
    with caplog.at_level("WARNING", logger="eventlens.sources"):
        events = read_file(path)
    assert [e.provider for e in events] == ["Good", "Good"]
    assert "Skipped 1 unreadable record(s)" in caplog.text
    assert "log.xml" in caplog.text


def test_recovery_keeps_a_namespace_declared_on_the_root():
    namespace = f' xmlns="{sources.NS["e"]}"'
    body = (GOOD + BAD_CHARACTER).replace(namespace, "")
    assert len(parse_events_xml(f"<Events{namespace}>{body}</Events>")) == 1


@pytest.mark.parametrize("text", [BAD_CHARACTER, CUT_SHORT, "<Events><oops></Events>"])
def test_xml_with_nothing_readable_is_still_an_error(text):
    with pytest.raises(SourceError, match="Could not parse event XML"):
        parse_events_xml(text)


# --- The live event cap ---


@pytest.mark.parametrize(
    ("records", "kept", "truncated"),
    [
        ([GOOD] * 2, 2, False),
        ([GOOD] * 3, 3, False),
        ([GOOD] * 4, 3, True),
        # A damaged record still counts towards the cap.
        ([GOOD, BAD_CHARACTER, GOOD, GOOD], 2, True),
    ],
)
def test_live_read_reports_when_the_cap_is_hit(monkeypatch, records, kept, truncated):
    seen = []
    monkeypatch.setattr(sources.sys, "platform", "win32")
    monkeypatch.setattr(
        sources,
        "_run_wevtutil",
        lambda args: seen.append(args) or f"<Events>{''.join(records)}</Events>",
    )
    live = read_live("System", days=7, max_events=3)
    assert "/c:4" in seen[0]
    assert (len(live.events), live.truncated) == (kept, truncated)


# --- Duplicates ---


def test_record_id_is_read_from_both_file_types(tmp_path):
    assert read_file(SAMPLE_EVTX)[0].record_id == 426
    path = tmp_path / "log.xml"
    path.write_text(GOOD.replace("<Level>", "<EventRecordID>7</EventRecordID><Level>"))
    assert read_file(path)[0].record_id == 7
    assert parse_events_xml(GOOD)[0].record_id is None


def test_the_same_record_is_kept_once(make_event):
    event = replace(make_event("EventLog", 6008), record_id=5)
    other_case = replace(event, computer="test-pc", channel="SYSTEM", provider="eventlog")
    assert remove_duplicates([event, event, other_case]) == [event]


def test_different_records_are_all_kept(make_event):
    event = replace(make_event("EventLog", 6008), record_id=5)
    events = [
        event,
        replace(event, record_id=6),
        replace(event, computer="OTHER-PC"),
        replace(event, channel="Application"),
        # The numbering restarts when a log is cleared.
        replace(event, time=event.time + timedelta(days=1)),
    ]
    assert remove_duplicates(events) == events


def test_events_without_a_record_id_are_never_merged(make_event):
    event = make_event("EventLog", 6008)
    assert remove_duplicates([event, event]) == [event, event]

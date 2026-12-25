"""Read events from exported log files, or live from Windows via wevtutil.

Exported files (.evtx and .xml) can be read on any platform. Live log
channels can only be queried on Windows.
"""

from __future__ import annotations

import codecs
import locale
import logging
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple

from evtx import PyEvtxParser

from eventlens.models import Event, Level

logger = logging.getLogger(__name__)

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

DEFAULT_CHANNELS = ("System", "Application")

_XML_DECL = re.compile(r"^\s*<\?xml[^>]*\?>", re.IGNORECASE)
# Windows timestamps carry 7 fractional digits; Python accepts at most 6.
_FRACTION = re.compile(r"\.(\d{6})\d+")
# The start of an <Event> element, but not <Events> or <EventData>.
_EVENT_START = re.compile(r"<Event(?=[\s>])")
_EVENT_END = "</Event>"


class SourceError(Exception):
    """Raised when events cannot be read."""


class LiveRead(NamedTuple):
    """Events from a live log. ``truncated`` means older ones were left unread."""

    events: list[Event]
    truncated: bool


def parse_time(value: str) -> datetime:
    """Parse a Windows SystemTime string into an aware UTC datetime."""
    cleaned = _FRACTION.sub(r".\1", value.strip())
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    parsed = datetime.fromisoformat(cleaned)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _text(element: ET.Element | None) -> str:
    return (element.text or "").strip() if element is not None else ""


def _parse_event(node: ET.Element) -> Event | None:
    system = node.find("e:System", NS)
    if system is None:
        return None

    provider_node = system.find("e:Provider", NS)
    provider = ""
    if provider_node is not None:
        provider = provider_node.get("Name") or provider_node.get("EventSourceName") or ""

    try:
        event_id = int(_text(system.find("e:EventID", NS)))
    except ValueError:
        return None

    try:
        level = Level.from_value(int(_text(system.find("e:Level", NS)) or 4))
    except ValueError:
        level = Level.INFORMATION

    time_node = system.find("e:TimeCreated", NS)
    raw_time = time_node.get("SystemTime", "") if time_node is not None else ""
    try:
        time = parse_time(raw_time)
    except ValueError:
        return None

    try:
        record_id = int(_text(system.find("e:EventRecordID", NS)))
    except ValueError:
        record_id = None

    data: dict[str, str] = {}
    for index, item in enumerate(node.iterfind("e:EventData/e:Data", NS), start=1):
        data[item.get("Name") or f"param{index}"] = _text(item)

    message = _text(node.find("e:RenderingInfo/e:Message", NS))

    return Event(
        provider=provider,
        event_id=event_id,
        level=level,
        time=time,
        channel=_text(system.find("e:Channel", NS)),
        computer=_text(system.find("e:Computer", NS)),
        message=message,
        data=data,
        record_id=record_id,
    )


def remove_duplicates(events: list[Event]) -> list[Event]:
    """Drop repeats of the same log record, as when two exports overlap.

    Events with no record ID are all kept: without one, a repeat can't be told
    apart from the same thing happening twice.
    """
    seen = set()
    unique = []
    for event in events:
        if event.record_id is not None:
            key = (
                event.computer.lower(),
                event.channel.lower(),
                event.record_id,
                event.time,
                event.provider.lower(),
                event.event_id,
            )
            if key in seen:
                continue
            seen.add(key)
        unique.append(event)
    return unique


def _recover_records(body: str) -> tuple[list[Event | None], int]:
    """Parse each ``<Event>`` on its own, so a damaged one can't spoil the rest.

    Returns one entry per record, None for a damaged one, and the damaged count.
    """
    starts = [match.start() for match in _EVENT_START.finditer(body)]
    records: list[Event | None] = []
    damaged = 0
    for index, start in enumerate(starts):
        # Stop at the next record: one cut short must not swallow its neighbour.
        limit = starts[index + 1] if index + 1 < len(starts) else len(body)
        end = body.find(_EVENT_END, start, limit)
        try:
            if end == -1:
                raise ET.ParseError("no closing tag")
            # The namespace may have been declared on the root element.
            root = ET.fromstring(
                f'<Events xmlns="{NS["e"]}">{body[start : end + len(_EVENT_END)]}</Events>'
            )
        except ET.ParseError:
            damaged += 1
            records.append(None)
            continue
        records.append(_parse_event(root[0]))
    return records, damaged


def _parse_records(text: str, source: str) -> list[Event | None]:
    """Parse event XML into one entry per record, None for each unusable one."""
    body = _XML_DECL.sub("", text, count=1).strip()
    if not body:
        return []
    if not body.startswith("<Events"):
        body = f"<Events>{body}</Events>"
    try:
        root = ET.fromstring(body)
    except ET.ParseError as exc:
        records, damaged = _recover_records(body)
        if not any(records):
            raise SourceError(f"Could not parse event XML: {exc}") from exc
        logger.warning("Skipped %d unreadable record(s) in %s", damaged, source)
        return records
    return [_parse_event(node) for node in root.iter(f"{{{NS['e']}}}Event")]


def parse_events_xml(text: str, source: str = "the event XML") -> list[Event]:
    """Parse events from XML.

    Accepts a file with an ``<Events>`` root element, or the bare stream of
    ``<Event>`` elements that ``wevtutil qe`` prints by default. Damaged
    records are skipped and counted in a warning that names ``source``; it is
    an error only if no event can be read.
    """
    return [event for event in _parse_records(text, source) if event is not None]


def decode_wevtutil_output(raw: bytes) -> str:
    """Decode wevtutil output without assuming its encoding.

    With ``/uni:true`` wevtutil writes Unicode (normally UTF-16 little-endian,
    which Windows is), but its documentation doesn't say which encoding is
    used when the output is piped, so look at the bytes instead.
    """
    if raw.startswith(codecs.BOM_UTF8):
        return raw.decode("utf-8-sig")
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return raw.decode("utf-16")
    # UTF-16 without a byte order mark: ASCII-range text has a zero byte next
    # to every character, which valid UTF-8 text never contains.
    if b"\x00" in raw[:256]:
        return raw.decode("utf-16-le", errors="replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        # Output in the system's ANSI code page (what wevtutil writes when
        # Unicode is not requested).
        return raw.decode(locale.getpreferredencoding(False), errors="replace")


def _run_wevtutil(args: list[str]) -> str:
    exe = shutil.which("wevtutil")
    if exe is None:
        raise SourceError(
            "wevtutil was not found. Live reading only works on Windows; "
            "use --file with an exported .evtx or .xml log instead."
        )
    try:
        result = subprocess.run([exe, *args, "/uni:true"], capture_output=True, check=False)
    except OSError as exc:
        raise SourceError(f"Could not run wevtutil: {exc}") from exc
    if result.returncode != 0:
        detail = decode_wevtutil_output(result.stderr or result.stdout).strip()
        raise SourceError(f"wevtutil failed: {detail}")
    return decode_wevtutil_output(result.stdout)


def read_evtx(path: Path) -> list[Event]:
    """Read a binary .evtx log file. Works on Windows, macOS, and Linux.

    Records that cannot be decoded (for example from a damaged file) are
    skipped and counted rather than stopping the whole read.

    The .evtx format stores event data but not the human-readable message
    text, which Windows builds from provider DLLs at display time, so
    ``Event.message`` is empty for events read this way.
    """
    try:
        parser = PyEvtxParser(str(path))
    except (OSError, RuntimeError) as exc:
        raise SourceError(f"{path} is not a readable .evtx file: {exc}") from exc

    events: list[Event] = []
    skipped = 0
    records = parser.records()
    while True:
        try:
            record = next(records)
        except StopIteration:
            break
        except RuntimeError:
            skipped += 1
            continue
        except OSError as exc:
            # For example a network share that disconnects mid-read.
            raise SourceError(f"Could not finish reading {path}: {exc}") from exc
        try:
            events.extend(parse_events_xml(record["data"]))
        except SourceError:
            skipped += 1

    if skipped:
        logger.warning("Skipped %d unreadable record(s) in %s", skipped, path)
    return events


def read_file(path: Path) -> list[Event]:
    """Read events from an exported log file (.evtx or .xml) on any platform."""
    if not path.is_file():
        raise SourceError(f"File not found: {path}")
    if path.suffix.lower() == ".evtx":
        return read_evtx(path)
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise SourceError(f"Could not read {path}: {exc}") from exc
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        # Event Viewer sometimes saves XML as UTF-16.
        try:
            text = raw.decode("utf-16")
        except UnicodeDecodeError as exc:
            raise SourceError(f"{path} is not a UTF-8 or UTF-16 text file") from exc
    return parse_events_xml(text, source=str(path))


def read_live(channel: str, days: int, max_events: int) -> LiveRead:
    """Read the newest ``max_events`` events of the last ``days`` days from a live log."""
    if sys.platform != "win32":
        raise SourceError(
            "Reading live event logs only works on Windows. "
            "Use --file to analyse an exported .evtx or .xml log instead."
        )
    milliseconds = days * 24 * 60 * 60 * 1000
    query = f"*[System[TimeCreated[timediff(@SystemTime) <= {milliseconds}]]]"
    output = _run_wevtutil(
        [
            "qe",
            channel,
            f"/q:{query}",
            "/f:RenderedXml",
            "/rd:true",
            # One extra shows whether there was more to read.
            f"/c:{max_events + 1}",
            "/e:Events",
        ]
    )
    # Count damaged records too, so skipping one can't hide that the cap was hit.
    records = _parse_records(output, source=f"the {channel} log")
    events = [event for event in records[:max_events] if event is not None]
    return LiveRead(events, truncated=len(records) > max_events)

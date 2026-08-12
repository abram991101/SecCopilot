"""Streaming, Event-ID-1-only Sysmon XML parser for the V1 pipeline."""

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Optional
from uuid import NAMESPACE_URL, uuid5

try:
    from pydantic.v1 import ValidationError
except ImportError:  # Pydantic 1.x
    from pydantic import ValidationError

from .schemas import CandidateSecurityEvent


SYSMON_PROVIDER = "Microsoft-Windows-Sysmon"
DEFAULT_DATASET_ID = "splunk_attack_data_t1059_001_atomic_red_team_windows_sysmon"
DEFAULT_MITRE_TECHNIQUE = "T1059.001"


@dataclass(frozen=True)
class ParserItem:
    original_record_index: int
    event_id: Optional[int]
    event: Optional[CandidateSecurityEvent]
    error: Optional[str]


def _local_name(name):
    return name.rsplit("}", 1)[-1] if "}" in name else name


def _child(parent, name):
    if parent is None:
        return None
    for item in parent:
        if _local_name(item.tag) == name:
            return item
    return None


def _text(parent, name):
    item = _child(parent, name)
    return item.text.strip() if item is not None and item.text is not None else None


def _integer(value, field_name):
    if value in (None, ""):
        return None
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("%s must be an integer" % field_name) from exc


def _event_data(element):
    result = {}
    event_data = _child(element, "EventData")
    if event_data is None:
        return result
    for item in event_data:
        if _local_name(item.tag) == "Data" and item.attrib.get("Name"):
            result[item.attrib["Name"]] = (item.text or "").strip()
    return result


def parse_hashes(value):
    if not value:
        return None
    hashes = {}
    for part in value.split(","):
        if "=" not in part:
            continue
        name, digest = part.split("=", 1)
        name = name.strip().upper()
        digest = digest.strip()
        if name and digest:
            hashes[name] = digest
    return hashes or None


def _utc_fallback(value):
    if not value:
        return None
    value = value.strip()
    return value + "Z" if not value.endswith(("Z", "+00:00")) else value


def element_to_candidate_event(element, input_path, record_index, dataset_id=DEFAULT_DATASET_ID, mitre_technique=DEFAULT_MITRE_TECHNIQUE):
    system = _child(element, "System")
    if system is None:
        raise ValueError("Event has no System element")
    event_id = _integer(_text(system, "EventID"), "System.EventID")
    if event_id != 1:
        return event_id, None
    provider = _child(system, "Provider")
    provider_name = provider.attrib.get("Name") if provider is not None else None
    if provider_name != SYSMON_PROVIDER:
        raise ValueError("Event ID 1 provider is not Microsoft-Windows-Sysmon")

    time_created = _child(system, "TimeCreated")
    timestamp = time_created.attrib.get("SystemTime") if time_created is not None else None
    execution = _child(system, "Execution")
    security = _child(system, "Security")
    data = _event_data(element)
    timestamp = timestamp or _utc_fallback(data.get("UtcTime"))
    if not timestamp:
        raise ValueError("Event ID 1 has no usable timestamp")

    computer = _text(system, "Computer")
    if not computer:
        raise ValueError("Event ID 1 has no Computer")
    event_record_id = _text(system, "EventRecordID") or str(record_index)
    source_key = "%s|%s|%s|%s|%s" % (dataset_id, Path(input_path).name, record_index, computer, event_record_id)

    values = {
        "internal_event_id": uuid5(NAMESPACE_URL, source_key),
        "timestamp": timestamp,
        "computer": computer,
        "event_id": 1,
        "event_type": "process_create",
        "source_type": "XmlWinEventLog",
        "dataset_id": dataset_id,
        "mitre_technique": mitre_technique,
        "original_file_name": Path(input_path).name,
        "original_record_index": record_index,
        "system_event_process_id": _integer(execution.attrib.get("ProcessID") if execution is not None else None, "System.Execution.@ProcessID"),
        "account_name": data.get("User") or None,
        "account_sid": security.attrib.get("UserID") if security is not None else None,
        "process_guid": data.get("ProcessGuid") or None,
        "process_id": _integer(data.get("ProcessId"), "EventData.ProcessId"),
        "process_image": data.get("Image") or None,
        "command_line": data.get("CommandLine") or None,
        "current_directory": data.get("CurrentDirectory") or None,
        "integrity_level": data.get("IntegrityLevel") or None,
        "file_hashes": parse_hashes(data.get("Hashes")),
        "parent_process_guid": data.get("ParentProcessGuid") or None,
        "parent_process_id": _integer(data.get("ParentProcessId"), "EventData.ParentProcessId"),
        "parent_process_image": data.get("ParentImage") or None,
        "parent_command_line": data.get("ParentCommandLine") or None,
    }
    return event_id, CandidateSecurityEvent(**values)


def iter_event_xml(path):
    """Yield one bounded XML Event string; only one logical event is buffered."""
    buffer = []
    start_line = None
    record_index = 0
    with Path(path).open("r", encoding="utf-8-sig", errors="replace") as handle:
        for line_number, line in enumerate(handle, 1):
            stripped = line.strip()
            if not stripped and not buffer:
                continue
            if re.match(r"<Event(?:\s|>)", stripped):
                if buffer:
                    record_index += 1
                    yield record_index, None, "lines %d-%d: new Event before previous Event closed" % (start_line, line_number - 1)
                buffer = [line]
                start_line = line_number
            elif buffer:
                buffer.append(line)
            else:
                record_index += 1
                yield record_index, None, "line %d: content outside an Event" % line_number
                continue
            if buffer and "</Event>" in line:
                record_index += 1
                yield record_index, "".join(buffer), None
                buffer = []
                start_line = None
        if buffer:
            record_index += 1
            yield record_index, None, "line %d-end: Event was not closed" % start_line


def iter_candidate_events(path, dataset_id=DEFAULT_DATASET_ID, mitre_technique=DEFAULT_MITRE_TECHNIQUE):
    for record_index, xml_text, framing_error in iter_event_xml(path):
        if framing_error:
            yield ParserItem(record_index, None, None, framing_error)
            continue
        try:
            element = ET.fromstring(xml_text)
            raw_event_id = _text(_child(element, "System"), "EventID")
            event_id = _integer(raw_event_id, "System.EventID")
            event_id, event = element_to_candidate_event(element, path, record_index, dataset_id, mitre_technique)
            yield ParserItem(record_index, event_id, event, None)
        except (ET.ParseError, ValidationError, ValueError) as exc:
            yield ParserItem(record_index, locals().get("event_id"), None, str(exc)[:1000])

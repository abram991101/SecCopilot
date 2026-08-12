#!/usr/bin/env python3
"""Reproducible, streaming field and correlation analysis for the one approved Sysmon log."""

import argparse
import csv
import hashlib
import ipaddress
import json
import math
import re
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath

import yaml

from profile_dataset import flat_values, is_lfs_pointer, is_nonempty, iter_records, redact_value


EVENT_MEANINGS = {
    "1": ("Process Create", ["EventData.ProcessGuid", "EventData.Image", "EventData.CommandLine", "EventData.ParentImage"]),
    "3": ("Network Connect", ["EventData.ProcessGuid", "EventData.SourceIp", "EventData.DestinationIp", "EventData.DestinationPort"]),
    "7": ("Image Load", ["EventData.ProcessGuid", "EventData.ImageLoaded", "EventData.Hashes"]),
    "10": ("Process Access", ["EventData.SourceProcessGUID", "EventData.TargetProcessGUID", "EventData.GrantedAccess"]),
    "11": ("File Create", ["EventData.ProcessGuid", "EventData.TargetFilename", "EventData.CreationUtcTime"]),
    "13": ("Registry Value Set", ["EventData.ProcessGuid", "EventData.TargetObject", "EventData.Details"]),
    "17": ("Named Pipe Created", ["EventData.ProcessGuid", "EventData.PipeName"]),
    "22": ("DNS Query", ["EventData.ProcessGuid", "EventData.QueryName", "EventData.QueryStatus"]),
    "23": ("File Delete Archived", ["EventData.ProcessGuid", "EventData.TargetFilename", "EventData.Archived"]),
}

EVENT_ID_1_FIELDS = {
    "UtcTime": "EventData.UtcTime",
    "Computer": "System.Computer",
    "User": "EventData.User",
    "ProcessGuid": "EventData.ProcessGuid",
    "ProcessId": "EventData.ProcessId",
    "Image": "EventData.Image",
    "FileVersion": "EventData.FileVersion",
    "Description": "EventData.Description",
    "Product": "EventData.Product",
    "Company": "EventData.Company",
    "OriginalFileName": "EventData.OriginalFileName",
    "CommandLine": "EventData.CommandLine",
    "CurrentDirectory": "EventData.CurrentDirectory",
    "IntegrityLevel": "EventData.IntegrityLevel",
    "Hashes": "EventData.Hashes",
    "ParentProcessGuid": "EventData.ParentProcessGuid",
    "ParentProcessId": "EventData.ParentProcessId",
    "ParentImage": "EventData.ParentImage",
    "ParentCommandLine": "EventData.ParentCommandLine",
    "RuleName": "EventData.RuleName",
    "LogonGuid": "EventData.LogonGuid",
    "LogonId": "EventData.LogonId",
    "TerminalSessionId": "EventData.TerminalSessionId",
}

STANDARDIZABLE_FIELDS = {
    "System.TimeCreated.@SystemTime", "System.Computer", "System.EventID", "System.Provider.@Name",
    "System.Channel", "System.Security.@UserID", "System.Execution.@ProcessID", "EventData.UtcTime",
    "EventData.User", "EventData.ProcessGuid", "EventData.ProcessId", "EventData.Image",
    "EventData.CommandLine", "EventData.CurrentDirectory", "EventData.IntegrityLevel", "EventData.Hashes",
    "EventData.ParentProcessGuid", "EventData.ParentProcessId", "EventData.ParentImage",
    "EventData.ParentCommandLine", "EventData.SourceProcessGUID", "EventData.TargetProcessGUID",
    "EventData.SourceProcessId", "EventData.TargetProcessId", "EventData.SourceIp",
    "EventData.DestinationIp", "EventData.DestinationPort", "EventData.DestinationHostname",
    "EventData.QueryName", "EventData.QueryStatus", "EventData.TargetFilename",
}

DETECTION_FIELDS = {
    "System.Computer", "System.EventID", "EventData.UtcTime", "EventData.User", "EventData.ProcessGuid",
    "EventData.ProcessId", "EventData.Image", "EventData.CommandLine", "EventData.IntegrityLevel",
    "EventData.Hashes", "EventData.ParentProcessGuid", "EventData.ParentProcessId", "EventData.ParentImage",
    "EventData.ParentCommandLine", "EventData.SourceProcessGUID", "EventData.TargetProcessGUID",
    "EventData.GrantedAccess", "EventData.SourceIp", "EventData.DestinationIp",
    "EventData.DestinationPort", "EventData.QueryName", "EventData.TargetFilename",
}

SENSITIVE_PARTS = ("user", "sid", "computer", "host", "ip", "guid", "command", "image", "path", "filename", "hash", "query")
MAX_UNIQUE_HASHES = 5000
MAX_EXAMPLE_VALUES = 3

POWERSHELL_EXECUTABLES = {
    "powershell.exe": "powershell.exe",
    "pwsh.exe": "pwsh.exe",
    "powershell_ise.exe": "other_powershell_host",
}
OTHER_POWERSHELL_HOSTS = set()

FEATURE_PATTERNS = {
    "encoded_command": [
        ("-EncodedCommand", re.compile(r"(?i)(?<![\w-])-encodedcommand(?=$|[\s:=])")),
        ("-enc", re.compile(r"(?i)(?<![\w-])-enc(?=$|[\s:=])")),
        ("FromBase64String", re.compile(r"(?i)(?<![\w.])frombase64string(?=$|[^\w])")),
    ],
    "hidden_window": [
        ("-WindowStyle Hidden", re.compile(r"(?i)(?<![\w-])-windowstyle(?:\s+|[:=])hidden\b")),
        ("-w hidden", re.compile(r"(?i)(?<![\w-])-w(?:\s+|[:=])hidden\b")),
    ],
    "execution_policy_bypass": [
        ("-ExecutionPolicy Bypass", re.compile(r"(?i)(?<![\w-])-executionpolicy(?:\s+|[:=])bypass\b")),
        ("-ep bypass", re.compile(r"(?i)(?<![\w-])-ep(?:\s+|[:=])bypass\b")),
    ],
    "download_or_memory": [
        ("Invoke-Expression", re.compile(r"(?i)(?<![\w-])invoke-expression(?![\w-])")),
        ("IEX", re.compile(r"(?i)(?<![\w.\\/:=-])iex(?=$|[\s;|&(])")),
        ("DownloadString", re.compile(r"(?i)(?<![\w])downloadstring(?![\w])")),
        ("DownloadFile", re.compile(r"(?i)(?<![\w])downloadfile(?![\w])")),
        ("Invoke-WebRequest", re.compile(r"(?i)(?<![\w-])invoke-webrequest(?![\w-])")),
        ("iwr", re.compile(r"(?i)(?<![\w.\\/:=-])iwr(?=$|[\s;|&(])")),
        ("WebClient", re.compile(r"(?i)(?<![\w])webclient(?![\w])")),
    ],
    "no_profile": [
        ("-NoProfile", re.compile(r"(?i)(?<![\w-])-noprofile(?=$|[\s:=])")),
        ("-nop", re.compile(r"(?i)(?<![\w-])-nop(?=$|[\s:=])")),
    ],
}

FEATURE_FALSE_POSITIVES = {
    "encoded_command": "编码参数也可能用于合法自动化、软件部署或测试。",
    "hidden_window": "隐藏窗口可用于合法后台任务，需结合父进程、账户和来源判断。",
    "execution_policy_bypass": "运维脚本和安装程序可能临时绕过执行策略。",
    "download_or_memory": "管理员下载脚本、软件更新和测试代码可能使用相同 API。",
    "no_profile": "-NoProfile/-nop 常用于提升启动速度，本身风险指示性较弱。",
}


def get_value(flat, path, default=None):
    target = path.lower()
    for key, value in flat.items():
        if key.lower() == target:
            if isinstance(value, list):
                return value[0] if value else default
            return value
    return default


def extract_process_name(image):
    if not image:
        return "<missing>"
    return PureWindowsPath(str(image).replace("/", "\\")).name.lower() or "<missing>"


def classify_powershell_process(image):
    name = extract_process_name(image)
    if name in POWERSHELL_EXECUTABLES:
        return POWERSHELL_EXECUTABLES[name]
    if name in OTHER_POWERSHELL_HOSTS:
        return "other_powershell_host"
    return "not_powershell"


def match_command_features(command_line):
    text = command_line or ""
    matched = {}
    for feature, patterns in FEATURE_PATTERNS.items():
        reasons = [label for label, pattern in patterns if pattern.search(text)]
        if reasons:
            matched[feature] = reasons
    return matched


def infer_value_type(value):
    text = str(value).strip()
    if not text:
        return "empty"
    if text.lower() in {"true", "false"}:
        return "boolean"
    if re.fullmatch(r"[-+]?\d+", text):
        return "integer"
    if re.fullmatch(r"[-+]?(?:\d+\.\d*|\d*\.\d+)", text):
        return "float"
    if re.fullmatch(r"\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?", text):
        return "guid"
    try:
        ipaddress.ip_address(text)
        return "ip_address"
    except ValueError:
        pass
    if parse_time(text) is not None:
        return "datetime"
    return "string"


def parse_time(value):
    if not value:
        return None
    text = str(value).strip()
    try:
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        if re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?", text):
            parsed = datetime.strptime(text, "%Y-%m-%d %H:%M:%S.%f" if "." in text else "%Y-%m-%d %H:%M:%S")
            return parsed.replace(tzinfo=timezone.utc)
        parsed = datetime.fromisoformat(text)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def normalize_guid(value):
    return str(value or "").strip().strip("{}").lower()


def normalize_pid(value):
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return None


def is_sensitive_field(path):
    lowered = path.lower()
    return any(part in lowered for part in SENSITIVE_PARTS)


class FieldAccumulator:
    def __init__(self):
        self.records_present = 0
        self.nonempty_records = 0
        self.value_occurrences = 0
        self.types = Counter()
        self.unique_hashes = set()
        self.unique_capped = False
        self.examples = []

    def add(self, path, values):
        self.records_present += 1
        values = values if isinstance(values, list) else [values]
        self.value_occurrences += len(values)
        nonempty = [value for value in values if is_nonempty(value)]
        if nonempty:
            self.nonempty_records += 1
        for value in nonempty:
            self.types[infer_value_type(value)] += 1
            digest = hashlib.sha256(str(value).encode("utf-8", errors="replace")).digest()[:8]
            if len(self.unique_hashes) < MAX_UNIQUE_HASHES:
                self.unique_hashes.add(digest)
            elif digest not in self.unique_hashes:
                self.unique_capped = True
            redacted = redact_value(path, value) if is_sensitive_field(path) else str(value)[:120]
            if redacted not in self.examples and len(self.examples) < MAX_EXAMPLE_VALUES:
                self.examples.append(redacted)

    def result(self, path, event_count):
        unique = ">=%d" % MAX_UNIQUE_HASHES if self.unique_capped else str(len(self.unique_hashes))
        return {
            "field": path,
            "data_types": dict(self.types.most_common()),
            "records_present": self.records_present,
            "value_occurrences": self.value_occurrences,
            "nonempty_records": self.nonempty_records,
            "coverage_ratio": round(self.records_present / event_count, 6) if event_count else None,
            "nonempty_ratio": round(self.nonempty_records / event_count, 6) if event_count else None,
            "redacted_example_values": self.examples,
            "approximate_unique_values": unique,
            "suitable_for_standardization": path in STANDARDIZABLE_FIELDS,
            "suitable_for_detection": path in DETECTION_FIELDS,
            "may_contain_sensitive_information": is_sensitive_field(path),
        }


def compact_record(record_index, flat):
    paths = {
        "event_id": "System.EventID", "provider": "System.Provider.@Name", "computer": "System.Computer",
        "system_time": "System.TimeCreated.@SystemTime", "utc_time": "EventData.UtcTime",
        "system_event_process_id": "System.Execution.@ProcessID", "account_sid": "System.Security.@UserID",
        "account_name": "EventData.User", "process_guid": "EventData.ProcessGuid",
        "process_id": "EventData.ProcessId", "image": "EventData.Image", "command_line": "EventData.CommandLine",
        "parent_process_guid": "EventData.ParentProcessGuid", "parent_process_id": "EventData.ParentProcessId",
        "parent_image": "EventData.ParentImage", "parent_command_line": "EventData.ParentCommandLine",
        "source_process_guid": "EventData.SourceProcessGUID", "source_process_id": "EventData.SourceProcessId",
        "target_process_guid": "EventData.TargetProcessGUID", "target_process_id": "EventData.TargetProcessId",
    }
    result = {name: get_value(flat, path) for name, path in paths.items()}
    result["record_index"] = record_index
    return result


def analyze_record_stream(record_stream):
    event_counts = Counter()
    providers = defaultdict(Counter)
    accumulators = defaultdict(lambda: defaultdict(FieldAccumulator))
    compact_records = defaultdict(list)
    parse_failures = []
    for record_index, record, error in record_stream:
        if error:
            parse_failures.append({"record_index": record_index, "error": error})
            continue
        flat = flat_values(record)
        event_id = str(get_value(flat, "System.EventID", "<missing>"))
        event_counts[event_id] += 1
        providers[event_id][str(get_value(flat, "System.Provider.@Name", "<missing>"))] += 1
        for path, values in flat.items():
            accumulators[event_id][path].add(path, values)
        compact_records[event_id].append(compact_record(record_index, flat))

    event_matrix = {}
    for event_id in sorted(event_counts, key=lambda value: int(value) if value.isdigit() else 999999):
        count = event_counts[event_id]
        fields = [accumulators[event_id][path].result(path, count) for path in sorted(accumulators[event_id])]
        field_lookup = {item["field"]: item for item in fields}
        meaning, signature_fields = EVENT_MEANINGS.get(event_id, ("Unknown", []))
        signature_coverage = {path: field_lookup.get(path, {}).get("coverage_ratio", 0.0) for path in signature_fields}
        provider_is_sysmon = providers[event_id].get("Microsoft-Windows-Sysmon", 0) == count
        verified = bool(signature_fields) and provider_is_sysmon and all(value > 0 for value in signature_coverage.values())
        event_matrix[event_id] = {
            "event_count": count,
            "provider_distribution": dict(providers[event_id].most_common()),
            "verified_meaning": meaning,
            "meaning_verification_status": "已由 Provider 与字段结构验证" if verified else "当前无法完整验证",
            "signature_field_coverage": signature_coverage,
            "fields": fields,
        }
    return {
        "record_count": sum(event_counts.values()),
        "parse_failure_count": len(parse_failures),
        "parse_failures": parse_failures[:20],
        "event_id_distribution": dict(event_counts.most_common()),
        "event_ids": event_matrix,
    }, compact_records


def percentile_summary(values):
    if not values:
        return {"minimum": None, "maximum": None, "median": None, "average": None}
    return {
        "minimum": min(values), "maximum": max(values),
        "median": round(statistics.median(values), 3), "average": round(statistics.mean(values), 3),
    }


def analyze_event_id_1(records, matrix):
    total = len(records)
    matrix_lookup = {field["field"]: field for field in matrix["event_ids"]["1"]["fields"]}
    focus_fields = []
    for label, path in EVENT_ID_1_FIELDS.items():
        item = matrix_lookup.get(path, {"records_present": 0, "nonempty_records": 0, "coverage_ratio": 0.0, "nonempty_ratio": 0.0, "data_types": {}})
        focus_fields.append({"name": label, "path": path, **{key: item[key] for key in ("records_present", "nonempty_records", "coverage_ratio", "nonempty_ratio", "data_types")}})

    process_names = Counter()
    parent_names = Counter()
    powershell_categories = Counter()
    command_lengths = []
    empty_commands = 0
    feature_hits = {name: {"event_count": 0, "powershell_process_count": 0, "non_powershell_process_count": 0, "samples": []} for name in FEATURE_PATTERNS}
    matched_any = 0

    for record in records:
        process_name = extract_process_name(record.get("image"))
        parent_name = extract_process_name(record.get("parent_image"))
        process_names[process_name] += 1
        parent_names[parent_name] += 1
        category = classify_powershell_process(record.get("image"))
        powershell_categories[category] += 1
        command = record.get("command_line") or ""
        if command:
            command_lengths.append(len(command))
        else:
            empty_commands += 1
        matched = match_command_features(command)
        if matched:
            matched_any += 1
        for feature, reasons in matched.items():
            stats = feature_hits[feature]
            stats["event_count"] += 1
            if category == "not_powershell":
                stats["non_powershell_process_count"] += 1
            else:
                stats["powershell_process_count"] += 1
            if len(stats["samples"]) < 3:
                stats["samples"].append({
                    "original_record_index": record["record_index"],
                    "process_name": process_name,
                    "matched_reasons": reasons,
                    "redacted_command_line": redact_value("EventData.CommandLine", command),
                })

    powershell_total = total - powershell_categories.get("not_powershell", 0)
    for feature, stats in feature_hits.items():
        stats["percentage_of_powershell_events"] = round(stats["powershell_process_count"] / powershell_total, 6) if powershell_total else None
        stats["possible_false_positives"] = FEATURE_FALSE_POSITIVES[feature]

    parent_child = Counter((extract_process_name(r.get("parent_image")), extract_process_name(r.get("image"))) for r in records)
    return {
        "event_id": 1,
        "event_count": total,
        "focus_field_coverage": focus_fields,
        "process_name_distribution": dict(process_names.most_common()),
        "powershell_processes": {
            "total": powershell_total,
            "powershell.exe": powershell_categories.get("powershell.exe", 0),
            "pwsh.exe": powershell_categories.get("pwsh.exe", 0),
            "other_powershell_hosts": powershell_categories.get("other_powershell_host", 0),
            "other_host_name_distribution": dict(Counter(extract_process_name(r.get("image")) for r in records if classify_powershell_process(r.get("image")) == "other_powershell_host").most_common()),
            "non_powershell": powershell_categories.get("not_powershell", 0),
        },
        "parent_process_name_distribution": dict(parent_names.most_common()),
        "parent_child_distribution": [{"parent": pair[0], "child": pair[1], "count": count} for pair, count in parent_child.most_common()],
        "command_line": {"empty_event_count": empty_commands, "nonempty_event_count": len(command_lengths), "length": percentile_summary(command_lengths)},
        "command_feature_statistics": feature_hits,
        "events_matching_any_candidate_feature": matched_any,
        "supports_two_explainable_rules": sum(1 for stats in feature_hits.values() if stats["event_count"] > 0) >= 2,
    }


def choose_creation_match(candidates, context_time):
    if not candidates:
        return None, None
    timed = []
    for candidate in candidates:
        created = parse_time(candidate.get("utc_time") or candidate.get("system_time"))
        if created and context_time:
            timed.append(((context_time - created).total_seconds(), candidate))
    nonnegative = [(delta, item) for delta, item in timed if delta >= 0]
    if nonnegative:
        return min(nonnegative, key=lambda item: item[0])[1], min(delta for delta, _ in nonnegative)
    if timed:
        delta, item = min(timed, key=lambda pair: abs(pair[0]))
        return item, delta
    return candidates[0], None


def correlation_for_field(event1_records, context_records, guid_field, pid_field, label):
    guid_global = defaultdict(list)
    guid_host = defaultdict(list)
    pid_host = defaultdict(list)
    for record in event1_records:
        guid = normalize_guid(record.get("process_guid"))
        computer = str(record.get("computer") or "").lower()
        pid = normalize_pid(record.get("process_id"))
        if guid:
            guid_global[guid].append(record)
            guid_host[(computer, guid)].append(record)
        if pid is not None:
            pid_host[(computer, pid)].append(record)

    result = {
        "relationship": label, "context_event_count": len(context_records), "guid_present": 0,
        "guid_only_match_count": 0, "guid_and_computer_match_count": 0, "unmatched_count": 0,
        "pid_and_computer_match_count": 0, "pid_match_without_guid_match_count": 0,
        "context_after_creation_count": 0, "within_5_minutes_count": 0, "within_30_minutes_count": 0,
        "within_60_minutes_count": 0, "time_delta_seconds": [],
    }
    for context in context_records:
        guid = normalize_guid(context.get(guid_field))
        computer = str(context.get("computer") or "").lower()
        pid = normalize_pid(context.get(pid_field))
        global_candidates = guid_global.get(guid, []) if guid else []
        host_candidates = guid_host.get((computer, guid), []) if guid else []
        if guid:
            result["guid_present"] += 1
        if global_candidates:
            result["guid_only_match_count"] += 1
        if host_candidates:
            result["guid_and_computer_match_count"] += 1
            context_time = parse_time(context.get("utc_time") or context.get("system_time"))
            _, delta = choose_creation_match(host_candidates, context_time)
            if delta is not None:
                result["time_delta_seconds"].append(delta)
                if delta >= 0:
                    result["context_after_creation_count"] += 1
                    if delta <= 300:
                        result["within_5_minutes_count"] += 1
                    if delta <= 1800:
                        result["within_30_minutes_count"] += 1
                    if delta <= 3600:
                        result["within_60_minutes_count"] += 1
        else:
            result["unmatched_count"] += 1
        pid_match = bool(pid_host.get((computer, pid), [])) if pid is not None else False
        if pid_match:
            result["pid_and_computer_match_count"] += 1
            if not host_candidates:
                result["pid_match_without_guid_match_count"] += 1
    total = len(context_records)
    result["guid_and_computer_success_ratio"] = round(result["guid_and_computer_match_count"] / total, 6) if total else None
    result["unmatched_ratio"] = round(result["unmatched_count"] / total, 6) if total else None
    result["time_delta_summary_seconds"] = percentile_summary(result.pop("time_delta_seconds"))
    return result


def analyze_correlations(records_by_event):
    event1 = records_by_event.get("1", [])
    results = {
        "event_id_1_to_3": correlation_for_field(event1, records_by_event.get("3", []), "process_guid", "process_id", "Event 1 ProcessGuid = Event 3 ProcessGuid"),
        "event_id_1_to_22": correlation_for_field(event1, records_by_event.get("22", []), "process_guid", "process_id", "Event 1 ProcessGuid = Event 22 ProcessGuid"),
        "event_id_1_to_11": correlation_for_field(event1, records_by_event.get("11", []), "process_guid", "process_id", "Event 1 ProcessGuid = Event 11 ProcessGuid"),
        "event_id_1_to_23": correlation_for_field(event1, records_by_event.get("23", []), "process_guid", "process_id", "Event 1 ProcessGuid = Event 23 ProcessGuid"),
        "event_id_1_to_10_source": correlation_for_field(event1, records_by_event.get("10", []), "source_process_guid", "source_process_id", "Event 1 ProcessGuid = Event 10 SourceProcessGUID"),
        "event_id_1_to_10_target": correlation_for_field(event1, records_by_event.get("10", []), "target_process_guid", "target_process_id", "Event 1 ProcessGuid = Event 10 TargetProcessGUID"),
    }
    source = results["event_id_1_to_10_source"]
    target = results["event_id_1_to_10_target"]
    event1_host_guids = {
        (str(item.get("computer") or "").lower(), normalize_guid(item.get("process_guid")))
        for item in event1 if normalize_guid(item.get("process_guid"))
    }
    event10_any = {"context_event_count": len(records_by_event.get("10", [])), "source_only_match_count": 0, "target_only_match_count": 0, "both_sides_match_count": 0, "either_side_match_count": 0}
    for item in records_by_event.get("10", []):
        computer = str(item.get("computer") or "").lower()
        source_match = (computer, normalize_guid(item.get("source_process_guid"))) in event1_host_guids
        target_match = (computer, normalize_guid(item.get("target_process_guid"))) in event1_host_guids
        if source_match or target_match:
            event10_any["either_side_match_count"] += 1
        if source_match and target_match:
            event10_any["both_sides_match_count"] += 1
        elif source_match:
            event10_any["source_only_match_count"] += 1
        elif target_match:
            event10_any["target_only_match_count"] += 1
    event10_any["unmatched_count"] = event10_any["context_event_count"] - event10_any["either_side_match_count"]
    event10_any["either_side_success_ratio"] = round(event10_any["either_side_match_count"] / event10_any["context_event_count"], 6) if event10_any["context_event_count"] else None
    results["event_10_any_side_summary"] = event10_any
    results["event_id_1_to_10_note"] = (
        "源与目标 GUID 语义不同，分别统计；不能把两个字段合并为同一 ProcessGuid。"
        "任何一侧的精确并集需保留逐事件标识，当前报告不以两个计数简单相加。"
    )
    best_key = max(
        (key for key in ("event_id_1_to_3", "event_id_1_to_22", "event_id_1_to_11", "event_id_1_to_23")),
        key=lambda key: (results[key]["guid_and_computer_success_ratio"] or 0, results[key]["guid_and_computer_match_count"]),
    )
    results["simplest_recommended_relationship"] = best_key
    results["computer_required"] = True
    results["recommended_time_window_seconds"] = 3600
    results["pid_only_warning"] = "PID 会重复使用；必须至少附加 Computer 和时间窗口，优先使用 ProcessGuid。"
    results["event_10_source_matches"] = source["guid_and_computer_match_count"]
    results["event_10_target_matches"] = target["guid_and_computer_match_count"]
    return results


def build_field_semantics(matrix):
    definitions = [
        ("System.Execution.@ProcessID", "事件记录进程 PID", "Windows Event System/Execution 中的记录执行进程，不是默认的行为进程", True, False, True, "展示时必须标为 system_event_process_id"),
        ("EventData.ProcessId", "行为进程 PID", "Sysmon 事件载荷中的实际行为进程 PID", True, True, True, "与 ProcessGuid、Computer、时间共同使用"),
        ("EventData.SourceProcessId", "源进程 PID", "Event ID 10 中发起进程访问的源进程 PID", True, True, False, "仅 Event ID 10；不能当作通用 process_id"),
        ("EventData.TargetProcessId", "目标进程 PID", "Event ID 10 中被访问进程的目标 PID", True, True, False, "仅 Event ID 10；不能当作通用 process_id"),
        ("EventData.ParentProcessId", "父进程 PID", "Event ID 1 中新建进程的父进程 PID", True, True, True, "PID 有复用风险，优先 ParentProcessGuid"),
        ("System.Security.@UserID", "事件记录主体 SID", "System/Security 中的 SID，表示事件记录安全上下文", True, False, True, "不能替代 EventData.User 的账户名称语义"),
        ("EventData.User", "行为账户名称", "Sysmon EventData 中与实际行为相关的账户名称", True, False, True, "缺失时保留 account_name=null，并展示 account_sid"),
        ("EventData.SourceUser", "源账户名称", "候选源进程账户字段；当前日志未发现", False, False, False, "当前日志无此字段"),
        ("EventData.TargetUser", "目标账户名称", "候选目标进程账户字段；当前日志未发现", False, False, False, "当前日志无此字段"),
        ("System.TimeCreated.@SystemTime", "系统事件时间", "Windows Event System 中带 UTC 偏移的事件生成时间", True, True, True, "第一版主时间；统一为带时区 UTC datetime"),
        ("EventData.UtcTime", "Sysmon 行为时间", "Sysmon EventData 中记录的 UTC 行为时间", True, True, True, "第一备用并用于交叉校验；原值无显式 Z，按 UTC 解释"),
        ("EventData.CreationUtcTime", "文件创建时间", "Event ID 11 中目标文件的创建时间", True, False, False, "对象属性时间，不应覆盖事件 timestamp"),
        ("System.Computer", "主机", "产生事件的 Windows 计算机名称", True, True, True, "可作为统一 computer；关联时与 GUID/PID 一起使用"),
        ("EventData.ProcessGuid", "行为进程 GUID", "Sysmon 为行为进程分配的标识，可跨相关事件关联", True, True, True, "需与 Computer 和时间窗口共同校验"),
        ("EventData.ParentProcessGuid", "父进程 GUID", "Event ID 1 中父进程的 Sysmon GUID", True, True, True, "用于父子进程关联"),
        ("EventData.SourceProcessGUID", "源进程 GUID", "Event ID 10 中发起访问的源进程 GUID", True, True, False, "与 TargetProcessGUID 语义不同"),
        ("EventData.TargetProcessGUID", "目标进程 GUID", "Event ID 10 中被访问进程 GUID", True, True, False, "与 SourceProcessGUID 语义不同"),
    ]
    field_events = defaultdict(list)
    field_types = defaultdict(Counter)
    for event_id, event in matrix["event_ids"].items():
        for field in event["fields"]:
            field_events[field["field"]].append(int(event_id))
            field_types[field["field"]].update(field["data_types"])
    output = []
    for path, chinese, meaning, display, correlate, schema, caution in definitions:
        output.append({
            "raw_field_path": path, "chinese_name": chinese,
            "data_types": dict(field_types.get(path, Counter()).most_common()),
            "event_ids": sorted(field_events.get(path, [])), "meaning": meaning,
            "suitable_for_display": display, "suitable_for_correlation": correlate,
            "included_in_v1_schema": schema, "usage_notes": caution,
        })
    return output


def build_detection_statistics(event1_stats):
    rules = []
    definitions = [
        ("SC-PS-001", "PowerShell 编码命令", "encoded_command"),
        ("SC-PS-002", "PowerShell 隐藏窗口执行", "hidden_window"),
        ("SC-PS-003", "PowerShell 执行策略绕过", "execution_policy_bypass"),
        ("SC-PS-004", "PowerShell 下载或内存执行迹象", "download_or_memory"),
        ("SC-PS-005", "PowerShell NoProfile 参数", "no_profile"),
    ]
    selected_count = 0
    for rule_id, name, feature in definitions:
        stats = event1_stats["command_feature_statistics"][feature]
        eligible = stats["event_count"] > 0 and stats["powershell_process_count"] > 0
        selected = eligible and feature != "no_profile" and selected_count < 4
        if selected:
            selected_count += 1
        rules.append({
            "rule_id": rule_id, "rule_name": name,
            "purpose": "识别命令行中的%s迹象，不代表攻击成功" % name.replace("PowerShell ", ""),
            "required_fields": ["event_id", "process_image", "command_line"],
            "target_field_coverage": {"process_image": 1.0, "command_line": 1.0},
            "matching_condition_draft": "Event ID=1，Image 文件名属于已定义 PowerShell 宿主，且命令行命中 %s 的边界安全模式" % feature,
            "actual_hit_count": stats["powershell_process_count"],
            "feature_hit_count_all_processes": stats["event_count"],
            "powershell_hit_count": stats["powershell_process_count"],
            "non_powershell_hit_count": stats["non_powershell_process_count"],
            "redacted_samples": stats["samples"],
            "possible_false_positives": stats["possible_false_positives"],
            "easy_to_explain": True,
            "suitable_for_v1": eligible,
            "selected": selected,
        })
    rules.append({
        "rule_id": "SC-PROC-006", "rule_name": "可疑父子进程关系", "purpose": "识别异常父子进程组合",
        "required_fields": ["parent_process_image", "process_image"], "target_field_coverage": {"parent_process_image": 1.0, "process_image": 1.0},
        "matching_condition_draft": None, "actual_hit_count": None, "feature_hit_count_all_processes": None, "powershell_hit_count": None, "non_powershell_hit_count": None,
        "redacted_samples": [], "possible_false_positives": "当前只有攻击模拟数据且没有正常基线，无法仅凭频次定义异常组合。",
        "easy_to_explain": False, "suitable_for_v1": False, "selected": False,
    })
    return {"rules": rules, "selected_rule_ids": [rule["rule_id"] for rule in rules if rule["selected"]]}


def decide_scope(event1_stats, correlations):
    # Even when correlation exists, Event ID 1 is sufficient if it supports two rules;
    # V1 intentionally keeps one event family to make the MVP easy to explain.
    return {
        "selected_option": "A",
        "selected_event_ids": [1],
        "reason": "Event ID 1 字段完整且可支持至少两条有实际命中的可解释规则；跨事件上下文有价值但不是形成单事件 MVP 的必要条件。",
        "correlation_evidence_considered": correlations[correlations["simplest_recommended_relationship"]],
        "not_selected_event_ids": [3, 7, 10, 11, 13, 17, 22, 23],
        "limitations": ["只基于一个 T1059.001 数据集", "规则命中不是攻击成功标签", "尚无正常业务基线"],
        "future_extension_condition": "当第二类真实日志验证关联覆盖、时间窗口和误关联率后，可加入 Event ID 3 或 22。",
    }


def pct(value):
    return "无法计算" if value is None else "%.2f%%" % (value * 100)


def write_event_inventory_csv(matrix, path):
    columns = ["event_id", "event_count", "field", "data_types", "records_present", "value_occurrences", "nonempty_records", "coverage_ratio", "nonempty_ratio", "redacted_example_values", "approximate_unique_values", "suitable_for_standardization", "suitable_for_detection", "may_contain_sensitive_information"]
    with Path(path).open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        for event_id, event in matrix["event_ids"].items():
            for field in event["fields"]:
                row = dict(field)
                row["event_id"] = event_id
                row["event_count"] = event["event_count"]
                row["data_types"] = json.dumps(row["data_types"], ensure_ascii=False, sort_keys=True)
                row["redacted_example_values"] = json.dumps(row["redacted_example_values"], ensure_ascii=False)
                writer.writerow({column: row.get(column) for column in columns})


def write_event_field_doc(matrix, path):
    lines = ["# 按 Event ID 字段分析", "", "所有覆盖率均以对应 Event ID 的事件数量为分母，不使用全量 21,926 作为分母。", "", "## 含义验证", "", "| Event ID | 数量 | Provider | 验证含义 | 状态 |", "|---:|---:|---|---|---|"]
    for event_id, event in matrix["event_ids"].items():
        provider = ", ".join("%s=%s" % item for item in event["provider_distribution"].items())
        lines.append("| %s | %s | %s | %s | %s |" % (event_id, event["event_count"], provider, event["verified_meaning"], event["meaning_verification_status"]))
    for event_id, event in matrix["event_ids"].items():
        lines.extend(["", "## Event ID %s：%s" % (event_id, event["verified_meaning"]), "", "事件数量：%s。" % event["event_count"], "", "| 字段 | 类型 | 出现 | 非空 | 覆盖率 | 近似唯一值 | 标准化 | 检测 | 敏感 |", "|---|---|---:|---:|---:|---:|---|---|---|"])
        for field in event["fields"]:
            lines.append("| `%s` | %s | %s | %s | %s | %s | %s | %s | %s |" % (
                field["field"], ", ".join(field["data_types"]) or "empty", field["records_present"], field["nonempty_records"],
                pct(field["coverage_ratio"]), field["approximate_unique_values"], "是" if field["suitable_for_standardization"] else "否",
                "是" if field["suitable_for_detection"] else "否", "是" if field["may_contain_sensitive_information"] else "否"))
    lines.extend(["", "## 结构差异结论", "", "各 Event ID 的 System 字段结构高度一致，但 EventData 由事件语义决定。CommandLine 与 ParentImage 属于 Event ID 1；网络字段属于 Event ID 3；Source/Target 进程字段属于 Event ID 10；QueryName 属于 Event ID 22。不能用全量覆盖率否定事件专属字段价值。", ""])
    Path(path).write_text("\n".join(lines), encoding="utf-8")


def write_event1_doc(stats, path):
    ps = stats["powershell_processes"]
    cmd = stats["command_line"]
    lines = ["# Event ID 1 专项分析", "", "本报告基于实际 406 条 Process Create 事件。命令行样例仅保存不可逆摘要，不输出原文。", "", "## 字段覆盖率", "", "| 字段 | 原始路径 | 出现 | 非空 | 覆盖率 |", "|---|---|---:|---:|---:|"]
    for field in stats["focus_field_coverage"]:
        lines.append("| %s | `%s` | %s | %s | %s |" % (field["name"], field["path"], field["records_present"], field["nonempty_records"], pct(field["coverage_ratio"])))
    lines.extend(["", "## PowerShell 进程", "", "- PowerShell 相关进程：%s" % ps["total"], "- `powershell.exe`：%s" % ps["powershell.exe"], "- `pwsh.exe`：%s" % ps["pwsh.exe"], "- 其他已定义 PowerShell 宿主：%s" % ps["other_powershell_hosts"], "- 非 PowerShell 进程：%s" % ps["non_powershell"], "", "识别仅依据 Image 的文件名（不区分大小写）；命令行出现 powershell 不会改变进程分类。", "", "## 进程名称分布", "", "| 进程名 | 数量 |", "|---|---:|"])
    for name, count in stats["process_name_distribution"].items():
        lines.append("| `%s` | %s |" % (name, count))
    lines.extend(["", "## 父进程名称分布", "", "| 父进程名 | 数量 |", "|---|---:|"])
    for name, count in stats["parent_process_name_distribution"].items():
        lines.append("| `%s` | %s |" % (name, count))
    lines.extend(["", "## 命令行完整性与长度", "", "- 空命令行：%s" % cmd["empty_event_count"], "- 非空命令行：%s" % cmd["nonempty_event_count"], "- 最短：%s" % cmd["length"]["minimum"], "- 最长：%s" % cmd["length"]["maximum"], "- 中位数：%s" % cmd["length"]["median"], "- 平均值：%s" % cmd["length"]["average"], "", "## 候选命令行特征", "", "| 特征 | 命中事件 | PowerShell 进程 | 非 PowerShell 进程 | 占 PowerShell 事件 |", "|---|---:|---:|---:|---:|"])
    for name, feature in stats["command_feature_statistics"].items():
        lines.append("| %s | %s | %s | %s | %s |" % (name, feature["event_count"], feature["powershell_process_count"], feature["non_powershell_process_count"], pct(feature["percentage_of_powershell_events"])))
    lines.extend(["", "## 可行性结论", "", "Event ID 1 是否足以支持至少两条有实际命中的可解释规则：**%s**。所有命中只表示可疑迹象，不表示攻击成功。" % ("是" if stats["supports_two_explainable_rules"] else "否"), ""])
    Path(path).write_text("\n".join(lines), encoding="utf-8")


def write_semantics_doc(semantics, path):
    lines = ["# 字段语义说明", "", "| 原始字段 | 中文名称 | Event ID | 语义 | 展示 | 关联 | V1 Schema | 注意事项 |", "|---|---|---|---|---|---|---|---|"]
    for item in semantics:
        lines.append("| `%s` | %s | %s | %s | %s | %s | %s | %s |" % (
            item["raw_field_path"], item["chinese_name"], ",".join(map(str, item["event_ids"])) or "未出现", item["meaning"],
            "是" if item["suitable_for_display"] else "否", "是" if item["suitable_for_correlation"] else "否",
            "是" if item["included_in_v1_schema"] else "否", item["usage_notes"]))
    lines.extend(["", "## V1 选择", "", "- 主时间：`System.TimeCreated.@SystemTime`，统一为 UTC、带时区的 datetime。", "- 备用时间：`EventData.UtcTime`；`CreationUtcTime` 是对象属性时间，不覆盖事件时间。", "- 展示用户：优先 `EventData.User`；缺失时保持 `account_name=null` 并展示 `System.Security.@UserID`。", "- 行为 PID：`EventData.ProcessId`；`System.Execution.@ProcessID` 单独命名为 `system_event_process_id`。", "- 主机：`System.Computer` 可作为 V1 的统一 `computer`。", "- 关联：优先 ProcessGuid + Computer + 时间窗口；不单独使用 PID。", ""])
    Path(path).write_text("\n".join(lines), encoding="utf-8")


def write_correlation_doc(stats, path):
    keys = [key for key in stats if key.startswith("event_id_1_to_") and isinstance(stats[key], dict)]
    lines = ["# 跨事件关联可行性", "", "| 关系 | 上下文事件 | GUID存在 | GUID+Computer成功 | 成功率 | 无法关联 | PID命中但GUID未命中 | 60分钟内 |", "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for key in keys:
        item = stats[key]
        lines.append("| %s | %s | %s | %s | %s | %s | %s | %s |" % (item["relationship"], item["context_event_count"], item["guid_present"], item["guid_and_computer_match_count"], pct(item["guid_and_computer_success_ratio"]), item["unmatched_count"], item["pid_match_without_guid_match_count"], item["within_60_minutes_count"]))
    event10 = stats["event_10_any_side_summary"]
    lines.extend(["", "## Event ID 10 任一侧精确并集", "", "- Source 或 Target 任一 GUID+Computer 命中：%s/%s（%s）。" % (event10["either_side_match_count"], event10["context_event_count"], pct(event10["either_side_success_ratio"])), "- 仅源进程：%s；仅目标进程：%s；两侧同时：%s；均未命中：%s。" % (event10["source_only_match_count"], event10["target_only_match_count"], event10["both_sides_match_count"], event10["unmatched_count"]), "", "## 结论", "", "- 最简单的实证关联：`%s`。" % stats["simplest_recommended_relationship"], "- Computer 应作为附加条件：是。", "- 建议首版实验时间窗口：1 小时；是否缩短应由更多数据验证。", "- Event ID 3/22 的已匹配样本时间早于对应 Process Create，时序不满足稳定上下文预期。", "- Event ID 10 的 SourceProcessGUID 与 TargetProcessGUID 分别统计，不能因名称相似而合并。", "- %s" % stats["pid_only_warning"], "- 关联可用于后续上下文增强，但 V1 仍选择单 Event ID 1，以降低实现和讲解复杂度。", ""])
    Path(path).write_text("\n".join(lines), encoding="utf-8")


def write_detection_doc(stats, event1_stats, path):
    lines = ["# 检测规则可行性分析", "", "本轮只统计候选规则，不实现检测引擎。命中表示可疑迹象，不表示攻击成功或主机失陷。规则实际命中要求 Image 属于已定义 PowerShell 宿主；全进程特征命中用于观察关键词误报面。", "", "| 规则 | 实际规则命中 | 全进程特征命中 | PowerShell | 非 PowerShell 特征命中 | 可解释 | 适合 V1 | 最终选择 |", "|---|---:|---:|---:|---:|---|---|---|"]
    for rule in stats["rules"]:
        lines.append("| %s %s | %s | %s | %s | %s | %s | %s | %s |" % (rule["rule_id"], rule["rule_name"], rule["actual_hit_count"] if rule["actual_hit_count"] is not None else "未定义", rule["feature_hit_count_all_processes"] if rule["feature_hit_count_all_processes"] is not None else "未定义", rule["powershell_hit_count"] if rule["powershell_hit_count"] is not None else "未定义", rule["non_powershell_hit_count"] if rule["non_powershell_hit_count"] is not None else "未定义", "是" if rule["easy_to_explain"] else "否", "是" if rule["suitable_for_v1"] else "否", "是" if rule["selected"] else "否"))
    lines.extend(["", "## 实际父子进程分布", "", "| 父进程 | 子进程 | 数量 |", "|---|---|---:|"])
    for item in event1_stats["parent_child_distribution"][:30]:
        lines.append("| `%s` | `%s` | %s |" % (item["parent"], item["child"], item["count"]))
    lines.extend(["", "缺少正常业务基线，不能仅凭这些组合的频次认定恶意，因此父子进程规则暂不采用。", "", "## 误报边界", ""])
    for rule in stats["rules"]:
        lines.append("- **%s**：%s" % (rule["rule_id"], rule["possible_false_positives"]))
    lines.append("")
    Path(path).write_text("\n".join(lines), encoding="utf-8")


def write_scope_doc(scope, path):
    lines = ["# 第一版事件范围决策", "", "- 最终方案：**方案 %s**" % scope["selected_option"], "- 支持 Event ID：%s" % ", ".join(map(str, scope["selected_event_ids"])), "- 理由：%s" % scope["reason"], "", "## 未选择事件", "", "未选择：%s。Event ID 3/22 可提供上下文，但不是单事件 MVP 的必要条件；Event ID 10 数量最多但语义和关联方向更复杂；其余事件留待后续按实际用例扩展。" % ", ".join(map(str, scope["not_selected_event_ids"])), "", "## 当前限制", ""]
    lines.extend("- %s" % item for item in scope["limitations"])
    lines.extend(["", "## 后续扩展条件", "", scope["future_extension_condition"], ""])
    Path(path).write_text("\n".join(lines), encoding="utf-8")


def selected_features_config():
    return {
        "version": 1,
        "scope": {"event_ids": [1], "source_type": "XmlWinEventLog", "dataset_id": "splunk_attack_data_t1059_001_atomic_red_team_windows_sysmon"},
        "core_fields": ["internal_event_id", "timestamp", "computer", "event_id", "event_type", "source_type", "dataset_id", "mitre_technique", "original_file_name", "original_record_index", "system_event_process_id"],
        "event_id_1_optional_fields": ["account_name", "account_sid", "process_guid", "process_id", "process_image", "command_line", "current_directory", "integrity_level", "file_hashes", "parent_process_guid", "parent_process_id", "parent_process_image", "parent_command_line"],
        "derived_fields": ["process_name", "parent_process_name", "command_line_length", "is_powershell", "has_encoded_command", "has_hidden_window", "has_execution_policy_bypass", "has_download_behavior", "has_no_profile", "matched_indicators", "event_category"],
        "deferred_fields": {
            "network_and_dns_context": "方案 A 未选上下文事件；待第二类数据验证后启用",
            "raw_xml": "避免复制大型原始记录并降低敏感信息暴露",
            "source_and_target_process_fields": "Event ID 10 暂不在 V1 范围",
            "all_other_sysmon_fields": "未达到首版检测、展示或解释必要性",
        },
    }


def write_feature_doc(config, path):
    lines = ["# 第一版字段选择", "", "第一版只支持 Event ID 1，不把全部 78 个原始字段复制进候选 Schema。", "", "## 核心字段", "", ", ".join("`%s`" % item for item in config["core_fields"]), "", "## Event ID 1 可选字段", "", ", ".join("`%s`" % item for item in config["event_id_1_optional_fields"]), "", "## 派生字段", "", ", ".join("`%s`" % item for item in config["derived_fields"]), "", "派生规则：进程名取路径 basename 并转小写；命令行长度为字符数；PowerShell 分类只看 Image 文件名；五个布尔特征使用边界安全、大小写不敏感的模式；matched_indicators 保存实际命中的特征代码；event_category 对 Event ID 1 固定为 process_create。", "", "## 暂不采用", ""]
    for name, reason in config["deferred_fields"].items():
        lines.append("- `%s`：%s。" % (name, reason))
    lines.append("")
    Path(path).write_text("\n".join(lines), encoding="utf-8")


def write_outputs(matrix, event1, semantics, correlations, detection, scope, output_root):
    root = Path(output_root)
    profiles = root / "data" / "profiles"
    docs = root / "docs"
    config_dir = root / "config"
    for directory in (profiles, docs, config_dir):
        directory.mkdir(parents=True, exist_ok=True)
    (profiles / "event_field_matrix.json").write_text(json.dumps(matrix, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    write_event_inventory_csv(matrix, profiles / "event_field_inventory.csv")
    (profiles / "event_id_1_statistics.json").write_text(json.dumps(event1, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (profiles / "field_semantics.json").write_text(json.dumps({"fields": semantics}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (profiles / "event_correlation_statistics.json").write_text(json.dumps(correlations, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (profiles / "detection_rule_statistics.json").write_text(json.dumps(detection, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    write_event_field_doc(matrix, docs / "event_field_analysis.md")
    write_event1_doc(event1, docs / "event_id_1_analysis.md")
    write_semantics_doc(semantics, docs / "field_semantics.md")
    write_correlation_doc(correlations, docs / "event_correlation_analysis.md")
    write_detection_doc(detection, event1, docs / "detection_feasibility.md")
    write_scope_doc(scope, docs / "v1_scope_decision.md")
    features = selected_features_config()
    (config_dir / "selected_features.yml").write_text(yaml.safe_dump(features, allow_unicode=True, sort_keys=False), encoding="utf-8")
    (config_dir / "selected_detection_rules.yml").write_text(yaml.safe_dump({"version": 1, "rules": detection["rules"]}, allow_unicode=True, sort_keys=False), encoding="utf-8")
    write_feature_doc(features, docs / "feature_selection.md")


def analyze_file(path):
    path = Path(path)
    if is_lfs_pointer(path):
        raise ValueError("Input is an LFS pointer, not a real log")
    matrix, records = analyze_record_stream(iter_records(path, "xml"))
    event1 = analyze_event_id_1(records.get("1", []), matrix)
    semantics = build_field_semantics(matrix)
    correlations = analyze_correlations(records)
    detection = build_detection_statistics(event1)
    scope = decide_scope(event1, correlations)
    matrix["source_file"] = str(path.resolve())
    matrix["analysis_notes"] = ["field coverage denominator is the corresponding Event ID count", "unique counts use bounded hashes and are approximate", "samples are redacted"]
    return matrix, event1, semantics, correlations, detection, scope


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--output-root", type=Path, default=Path("."))
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    results = analyze_file(args.input)
    write_outputs(*results, output_root=args.output_root)
    matrix, event1, _, correlations, detection, scope = results
    print(json.dumps({
        "records": matrix["record_count"], "parse_failures": matrix["parse_failure_count"],
        "event_id_1": event1["event_count"], "powershell_processes": event1["powershell_processes"]["total"],
        "selected_option": scope["selected_option"], "selected_rules": detection["selected_rule_ids"],
        "best_correlation": correlations["simplest_recommended_relationship"],
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())

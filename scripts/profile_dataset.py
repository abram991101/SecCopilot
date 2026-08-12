#!/usr/bin/env python3
"""Stream a security log and write a small, redacted dataset profile."""

import argparse
import csv
import hashlib
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path

import yaml


LFS_HEADER = "version https://git-lfs.github.com/spec/v1"
MAX_SAMPLE_RECORDS = 3
MAX_SAMPLE_FIELDS = 30
MAX_FAILURE_DETAILS = 20

CANDIDATE_FIELDS = {
    "时间": ["System.TimeCreated.@SystemTime", "EventData.UtcTime", "timestamp", "time", "@timestamp"],
    "主机": ["System.Computer", "host", "hostname", "computer"],
    "用户": ["EventData.User", "EventData.TargetUserName", "EventData.SubjectUserName", "System.Security.@UserID", "user"],
    "Event ID": ["System.EventID", "EventID", "event_id", "event.code"],
    "provider": ["System.Provider.@Name", "provider", "ProviderName"],
    "channel": ["System.Channel", "channel"],
    "process image": ["EventData.Image", "process.image", "process_image"],
    "parent process image": ["EventData.ParentImage", "process.parent.image", "parent_process_image"],
    "command line": ["EventData.CommandLine", "process.command_line", "command_line"],
    "process ID": ["EventData.ProcessId", "System.Execution.@ProcessID", "process.pid", "process_id"],
    "process GUID": ["EventData.ProcessGuid", "process.entity_id", "process_guid"],
    "source IP": ["EventData.SourceIp", "source.ip", "src_ip", "source_ip"],
    "destination IP": ["EventData.DestinationIp", "destination.ip", "dest_ip", "destination_ip"],
    "destination port": ["EventData.DestinationPort", "destination.port", "dest_port", "destination_port"],
    "file path": ["EventData.TargetFilename", "EventData.ImageLoaded", "file.path", "file_path"],
    "file hash": ["EventData.Hashes", "EventData.Hash", "file.hash", "file_hash"],
    "DNS query": ["EventData.QueryName", "dns.question.name", "dns_query"],
    "raw event": ["_raw", "raw", "event.original", "raw_event"],
}

SENSITIVE_KEY_PARTS = (
    "user", "computer", "host", "ip", "guid", "command", "image", "path",
    "filename", "hash", "query", "raw", "domain", "account",
)


def is_lfs_pointer(path):
    """Return True only when a small file has the standard Git LFS pointer shape."""
    path = Path(path)
    if not path.is_file() or path.stat().st_size > 2048:
        return False
    try:
        text = path.read_text(encoding="ascii")
    except (UnicodeDecodeError, OSError):
        return False
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return (
        len(lines) >= 3
        and lines[0] == LFS_HEADER
        and bool(re.fullmatch(r"oid sha256:[0-9a-f]{64}", lines[1]))
        and bool(re.fullmatch(r"size [0-9]+", lines[2]))
    )


def lfs_pointer_info(path):
    if not is_lfs_pointer(path):
        return None
    values = {}
    for line in Path(path).read_text(encoding="ascii").splitlines():
        if line.startswith("oid sha256:"):
            values["sha256"] = line.split(":", 1)[1]
        elif line.startswith("size "):
            values["size"] = int(line.split()[1])
    return values


def read_metadata(path):
    """Load and minimally validate a Splunk Attack Data YAML metadata file."""
    with Path(path).open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    if not isinstance(data, dict):
        raise ValueError("YAML root must be a mapping")
    if not isinstance(data.get("datasets"), list):
        raise ValueError("YAML must contain a datasets list")
    return data


def detect_format(path):
    """Detect JSON Lines, JSON, XML, CSV, or plain text from a bounded sample."""
    with Path(path).open("r", encoding="utf-8-sig", errors="replace", newline="") as handle:
        sample = handle.read(65536)
    stripped = sample.lstrip()
    if not stripped:
        return "text"
    if stripped.startswith("<"):
        return "xml"
    nonempty = [line.strip() for line in sample.splitlines() if line.strip()][:10]
    if stripped.startswith("{"):
        # Multiple object starts strongly indicate JSON Lines, even when one
        # sampled record is malformed. This preserves per-record recovery.
        if sum(1 for line in nonempty if line.startswith("{")) >= 2:
            return "json_lines"
        parsed_lines = 0
        for line in nonempty:
            try:
                json.loads(line)
                parsed_lines += 1
            except json.JSONDecodeError:
                break
        if parsed_lines == len(nonempty) and parsed_lines > 0:
            return "json_lines"
        return "json"
    if stripped.startswith("["):
        return "json"
    try:
        dialect = csv.Sniffer().sniff(sample[:8192], delimiters=",\t;|")
        if dialect.delimiter and len(nonempty) >= 2:
            return "csv"
    except csv.Error:
        pass
    return "text"


def local_name(name):
    return name.rsplit("}", 1)[-1] if "}" in name else name


def xml_event_to_flat(element):
    result = {}

    def add(key, value):
        if value is None:
            return
        value = value.strip() if isinstance(value, str) else value
        if key in result:
            if not isinstance(result[key], list):
                result[key] = [result[key]]
            result[key].append(value)
        else:
            result[key] = value

    def walk(node, prefix=""):
        tag = local_name(node.tag)
        if not prefix and tag == "Event":
            path = ""
        else:
            path = "%s.%s" % (prefix, tag) if prefix else tag
        if tag == "Data" and node.attrib.get("Name") and prefix:
            add("%s.%s" % (prefix, node.attrib["Name"]), node.text or "")
            return
        for key, value in node.attrib.items():
            add("%s.@%s" % (path, local_name(key)), value)
        children = list(node)
        if children:
            for child in children:
                walk(child, path)
        elif path:
            add(path, node.text or "")

    walk(element)
    return result


def _iter_line_records(path, parser):
    with Path(path).open("r", encoding="utf-8-sig", errors="replace") as handle:
        record_number = 0
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            record_number += 1
            try:
                yield record_number, parser(line), None
            except Exception as exc:  # a bad record must not stop later records
                yield record_number, None, "line %d: %s" % (line_number, exc)


def _iter_json_document(path):
    """Incrementally decode a JSON array or a single JSON value."""
    decoder = json.JSONDecoder()
    with Path(path).open("r", encoding="utf-8-sig", errors="replace") as handle:
        buffer = ""
        eof = False
        started = False
        is_array = False
        record_number = 0
        while True:
            if not eof and len(buffer) < 131072:
                chunk = handle.read(65536)
                if chunk:
                    buffer += chunk
                else:
                    eof = True
            buffer = buffer.lstrip()
            if not started:
                if not buffer and eof:
                    return
                if not buffer:
                    continue
                is_array = buffer.startswith("[")
                if is_array:
                    buffer = buffer[1:]
                started = True
            buffer = buffer.lstrip()
            if is_array and buffer.startswith("]"):
                return
            if is_array and buffer.startswith(","):
                buffer = buffer[1:].lstrip()
            try:
                value, end = decoder.raw_decode(buffer)
            except json.JSONDecodeError as exc:
                if not eof:
                    continue
                yield record_number + 1, None, "JSON document: %s" % exc
                return
            record_number += 1
            yield record_number, value, None
            buffer = buffer[end:]
            if not is_array:
                return


def _iter_xml_events(path):
    """Yield one XML Event at a time, including events spanning physical lines."""
    buffer = []
    start_line = None
    record_number = 0
    with Path(path).open("r", encoding="utf-8-sig", errors="replace") as handle:
        for line_number, line in enumerate(handle, 1):
            stripped = line.strip()
            if not stripped and not buffer:
                continue
            starts_event = stripped.startswith("<Event")
            if starts_event:
                if buffer:
                    record_number += 1
                    yield record_number, None, "lines %d-%d: new Event before previous Event closed" % (start_line, line_number - 1)
                buffer = [line]
                start_line = line_number
            elif buffer:
                buffer.append(line)
            else:
                record_number += 1
                yield record_number, None, "line %d: content outside an Event" % line_number
                continue

            if buffer and "</Event>" in line:
                record_number += 1
                try:
                    yield record_number, xml_event_to_flat(ET.fromstring("".join(buffer))), None
                except Exception as exc:
                    yield record_number, None, "lines %d-%d: %s" % (start_line, line_number, exc)
                buffer = []
                start_line = None
        if buffer:
            record_number += 1
            yield record_number, None, "line %d-end: Event was not closed" % start_line


def iter_records(path, detected_format):
    if detected_format == "json_lines":
        for item in _iter_line_records(path, json.loads):
            yield item
    elif detected_format == "json":
        for item in _iter_json_document(path):
            yield item
    elif detected_format == "xml":
        for item in _iter_xml_events(path):
            yield item
    elif detected_format == "csv":
        with Path(path).open("r", encoding="utf-8-sig", errors="replace", newline="") as handle:
            reader = csv.DictReader(handle)
            for number, row in enumerate(reader, 1):
                try:
                    yield number, dict(row), None
                except Exception as exc:
                    yield number, None, "CSV record %d: %s" % (number, exc)
    else:
        def parse_text(line):
            return {"text": line.rstrip("\r\n")}
        for item in _iter_line_records(path, parse_text):
            yield item


def flatten_json(value, prefix=""):
    result = defaultdict(list)

    def walk(item, path):
        if isinstance(item, dict):
            if not item and path:
                result[path].append(item)
            for key, child in item.items():
                child_path = "%s.%s" % (path, key) if path else str(key)
                walk(child, child_path)
        elif isinstance(item, list):
            list_path = "%s[]" % path if path else "[]"
            if not item:
                result[list_path].append(item)
            for child in item:
                walk(child, list_path)
        elif path:
            result[path].append(item)

    walk(value, prefix)
    return dict(result)


def flat_values(record):
    if isinstance(record, dict) and all(not isinstance(v, dict) for v in record.values()):
        output = {}
        for key, value in record.items():
            output[key] = value if isinstance(value, list) else [value]
        return output
    return flatten_json(record)


def is_nonempty(value):
    return value is not None and value != "" and value != [] and value != {}


def matching_values(flat, selectors):
    values = []
    lowered = {key.lower(): key for key in flat}
    for selector in selectors:
        key = lowered.get(selector.lower())
        if key:
            values.extend(flat[key])
    return values


def first_event_type(flat):
    selectors = CANDIDATE_FIELDS["Event ID"] + ["event.type", "type", "record_type"]
    values = matching_values(flat, selectors)
    for value in values:
        if is_nonempty(value):
            return str(value)
    return "<未识别>"


def redact_value(key, value):
    text = str(value)
    if any(part in key.lower() for part in SENSITIVE_KEY_PARTS):
        digest = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:10]
        return "[REDACTED:%s]" % digest
    return text[:160] + ("…" if len(text) > 160 else "")


def build_redacted_sample(record_number, event_type, flat):
    fields = {}
    for key in sorted(flat)[:MAX_SAMPLE_FIELDS]:
        values = [redact_value(key, value) for value in flat[key][:2]]
        fields[key] = values[0] if len(values) == 1 else values
    return {"record_number": record_number, "event_type": event_type, "fields": fields}


def profile_file(path, sample_limit=MAX_SAMPLE_RECORDS):
    path = Path(path)
    if is_lfs_pointer(path):
        raise ValueError("Input is a Git LFS pointer, not real log content: %s" % path)
    detected_format = detect_format(path)
    field_present = Counter()
    field_nonempty = Counter()
    field_value_occurrences = Counter()
    event_types = Counter()
    candidate_present = Counter()
    failures = []
    samples = []
    total_records = 0
    parsed_records = 0
    failed_records = 0

    for record_number, record, error in iter_records(path, detected_format):
        total_records += 1
        if error is not None:
            failed_records += 1
            if len(failures) < MAX_FAILURE_DETAILS:
                failures.append({"record_number": record_number, "error": error[:500]})
            continue
        parsed_records += 1
        flat = flat_values(record)
        for key, values in flat.items():
            field_present[key] += 1
            field_value_occurrences[key] += len(values)
            if any(is_nonempty(value) for value in values):
                field_nonempty[key] += 1
        event_type = first_event_type(flat)
        event_types[event_type] += 1
        for label, selectors in CANDIDATE_FIELDS.items():
            if any(is_nonempty(value) for value in matching_values(flat, selectors)):
                candidate_present[label] += 1
        if len(samples) < sample_limit:
            samples.append(build_redacted_sample(record_number, event_type, flat))

    fields = []
    for key in sorted(field_present):
        fields.append({
            "field": key,
            "records_present": field_present[key],
            "value_occurrences": field_value_occurrences[key],
            "nonempty_records": field_nonempty[key],
            "presence_ratio": round(field_present[key] / parsed_records, 6) if parsed_records else None,
            "nonempty_ratio": round(field_nonempty[key] / parsed_records, 6) if parsed_records else None,
        })

    candidates = []
    for label, selectors in CANDIDATE_FIELDS.items():
        present = candidate_present[label]
        if parsed_records == 0:
            status = "当前无法确认"
        elif present == parsed_records:
            status = "已确认存在"
        elif present > 0:
            status = "仅部分事件存在"
        else:
            status = "不存在"
        candidates.append({
            "candidate": label,
            "status": status,
            "records_present": present,
            "coverage_ratio": round(present / parsed_records, 6) if parsed_records else None,
            "checked_fields": selectors,
        })

    return {
        "input_file": str(path.resolve()),
        "file_size_bytes": path.stat().st_size,
        "detected_format": detected_format,
        "is_lfs_pointer": False,
        "record_count": total_records,
        "parsed_records": parsed_records,
        "failed_records": failed_records,
        "parse_success_ratio": round(parsed_records / total_records, 6) if total_records else None,
        "event_type_field": "Event ID（若存在，否则尝试通用类型字段）",
        "event_type_distribution": dict(event_types.most_common()),
        "fields": fields,
        "candidate_fields": candidates,
        "parse_failure_examples": failures,
        "redacted_samples": samples,
    }


def repository_root_from_metadata(metadata_path):
    for parent in [metadata_path.parent] + list(metadata_path.parents):
        if (parent / "datasets").is_dir():
            return parent
    return None


def metadata_summary(metadata_path):
    metadata_path = Path(metadata_path)
    metadata = read_metadata(metadata_path)
    repo_root = repository_root_from_metadata(metadata_path)
    datasets = []
    for item in metadata["datasets"]:
        entry = {
            "name": item.get("name"),
            "path": item.get("path"),
            "sourcetype": item.get("sourcetype"),
            "source": item.get("source"),
            "candidate_size_bytes": None,
            "size_source": "文件不可用",
        }
        if repo_root and item.get("path"):
            candidate = repo_root / item["path"].lstrip("/\\")
            if candidate.is_file():
                pointer = lfs_pointer_info(candidate)
                if pointer:
                    entry["candidate_size_bytes"] = pointer["size"]
                    entry["size_source"] = "Git LFS pointer"
                else:
                    entry["candidate_size_bytes"] = candidate.stat().st_size
                    entry["size_source"] = "working tree file"
        datasets.append(entry)
    return {
        "author": metadata.get("author"),
        "description": metadata.get("description"),
        "mitre_technique": metadata.get("mitre_technique", []),
        "datasets": datasets,
    }


def write_outputs(profile, output_json, output_csv, output_samples, output_markdown, metadata=None, commit_sha=None):
    for path in (output_json, output_csv, output_samples, output_markdown):
        Path(path).parent.mkdir(parents=True, exist_ok=True)

    structured = dict(profile)
    structured["source_metadata"] = metadata
    structured["attack_data_commit_sha"] = commit_sha
    Path(output_json).write_text(json.dumps(structured, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    with Path(output_csv).open("w", encoding="utf-8-sig", newline="") as handle:
        columns = ["field", "records_present", "value_occurrences", "nonempty_records", "presence_ratio", "nonempty_ratio"]
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        writer.writerows(profile["fields"])

    with Path(output_samples).open("w", encoding="utf-8", newline="\n") as handle:
        for sample in profile["redacted_samples"]:
            handle.write(json.dumps(sample, ensure_ascii=False) + "\n")

    lines = [
        "# Splunk Attack Data 初步数据剖析",
        "",
        "本报告只描述本轮实际获取的单个日志，不代表整个 Splunk Attack Data。",
        "",
        "## 文件与解析概况",
        "",
        "- 文件：`%s`" % profile["input_file"],
        "- 文件大小：%d 字节" % profile["file_size_bytes"],
        "- 实际识别格式：`%s`" % profile["detected_format"],
        "- Git LFS 指针：否",
        "- 记录总数：%d" % profile["record_count"],
        "- 解析成功：%d" % profile["parsed_records"],
        "- 解析失败：%d" % profile["failed_records"],
        "- 解析成功率：%s" % ("%.2f%%" % (profile["parse_success_ratio"] * 100) if profile["parse_success_ratio"] is not None else "无法计算"),
        "- Attack Data 提交：`%s`" % (commit_sha or "未提供"),
        "",
    ]
    if metadata:
        lines.extend([
            "## YAML 元数据",
            "",
            "- MITRE 技术编号：%s" % ", ".join(metadata["mitre_technique"]),
            "- 数据集描述：%s" % metadata.get("description", ""),
            "",
            "| 日志名称 | 路径 | sourcetype | source | 候选大小（字节） | 大小依据 |",
            "|---|---|---|---|---:|---|",
        ])
        for item in metadata["datasets"]:
            lines.append("| %s | `%s` | `%s` | `%s` | %s | %s |" % (
                item.get("name", ""), item.get("path", ""), item.get("sourcetype", ""),
                item.get("source", ""), item.get("candidate_size_bytes") if item.get("candidate_size_bytes") is not None else "无法确认",
                item.get("size_source", ""),
            ))
        lines.append("")
    lines.extend([
        "## 事件类型分布",
        "",
        "| 事件类型 | 数量 |",
        "|---|---:|",
    ])
    for key, count in profile["event_type_distribution"].items():
        lines.append("| `%s` | %d |" % (key.replace("|", "\\|"), count))
    lines.extend([
        "",
        "## 重点候选信息",
        "",
        "状态按成功解析记录计算：覆盖率 100% 为“已确认存在”，0% 为“不存在”，介于两者之间为“仅部分事件存在”；无成功记录时为“当前无法确认”。",
        "",
        "| 候选信息 | 状态 | 出现记录数 | 覆盖率 |",
        "|---|---|---:|---:|",
    ])
    for item in profile["candidate_fields"]:
        ratio = "无法计算" if item["coverage_ratio"] is None else "%.2f%%" % (item["coverage_ratio"] * 100)
        lines.append("| %s | %s | %d | %s |" % (item["candidate"], item["status"], item["records_present"], ratio))
    lines.extend([
        "",
        "## 字段清单",
        "",
        "完整递归字段统计见 `data/profiles/field_inventory.csv`；结构化统计见 `data/profiles/dataset_profile.json`。",
        "",
        "## 脱敏样例",
        "",
        "仅保存 %d 条、每条最多 %d 个字段的脱敏样例，见 `data/samples/redacted_samples.jsonl`。原始日志未复制到项目数据目录。" % (len(profile["redacted_samples"]), MAX_SAMPLE_FIELDS),
        "",
        "## 解析失败",
        "",
        "- 失败记录数：%d" % profile["failed_records"],
    ])
    if profile["parse_failure_examples"]:
        for failure in profile["parse_failure_examples"]:
            lines.append("- 记录 %s：`%s`" % (failure["record_number"], failure["error"].replace("`", "'")))
    else:
        lines.append("- 本次未发现解析失败记录。")
    lines.extend([
        "",
        "## 边界",
        "",
        "本报告不确定最终标准事件 Schema，不推断未出现字段，也不证明攻击是否成功。",
        "",
    ])
    Path(output_markdown).write_text("\n".join(lines), encoding="utf-8")


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="real log file to profile")
    parser.add_argument("--metadata", type=Path)
    parser.add_argument("--commit-sha")
    parser.add_argument("--output-json", type=Path, default=Path("data/profiles/dataset_profile.json"))
    parser.add_argument("--output-csv", type=Path, default=Path("data/profiles/field_inventory.csv"))
    parser.add_argument("--output-samples", type=Path, default=Path("data/samples/redacted_samples.jsonl"))
    parser.add_argument("--output-markdown", type=Path, default=Path("docs/dataset_profile.md"))
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    profile = profile_file(args.input)
    metadata = metadata_summary(args.metadata) if args.metadata else None
    write_outputs(
        profile, args.output_json, args.output_csv, args.output_samples,
        args.output_markdown, metadata=metadata, commit_sha=args.commit_sha,
    )
    print(json.dumps({
        "format": profile["detected_format"],
        "records": profile["record_count"],
        "parsed": profile["parsed_records"],
        "failed": profile["failed_records"],
        "outputs": [str(args.output_markdown), str(args.output_json), str(args.output_csv), str(args.output_samples)],
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())

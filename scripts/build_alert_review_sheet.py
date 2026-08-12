#!/usr/bin/env python3
"""Build the 29-row human-review CSV with bounded redacted command context."""

import argparse
import csv
import json
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src.redaction import summarize_command_line  # noqa: E402
from src.schemas import CandidateSecurityAlert, ScoredSecurityAlert  # noqa: E402
from src.sysmon_parser import iter_candidate_events  # noqa: E402


DEFAULT_ALERTS = PROJECT_ROOT / "data" / "processed" / "v1_alerts.jsonl"
DEFAULT_SCORED_ALERTS = PROJECT_ROOT / "data" / "processed" / "v1_scored_alerts.jsonl"
DEFAULT_SOURCE_LOG = (
    PROJECT_ROOT
    / "third_party"
    / "attack_data"
    / "datasets"
    / "attack_techniques"
    / "T1059.001"
    / "atomic_red_team"
    / "windows-sysmon.log"
)
DEFAULT_OUTPUT = PROJECT_ROOT / "data" / "review" / "v1_alert_review.csv"

FIELDNAMES = [
    "alert_id",
    "alert_time",
    "computer",
    "account_name",
    "process_name",
    "process_image",
    "parent_process_name",
    "matched_rule_ids",
    "matched_rule_names",
    "matched_indicators",
    "command_line_length",
    "command_line_hash",
    "command_line_redacted_excerpt",
    "source_record_index",
    "system_risk_score",
    "system_risk_level",
    "event_schema_version",
    "alert_schema_version",
    "rule_set_version",
    "scoring_version",
    "pipeline_version",
    "review_status",
    "human_label",
    "human_severity",
    "review_reason",
    "reviewer_notes",
]


def _read_alerts(path):
    alerts = []
    with Path(path).open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                alerts.append(CandidateSecurityAlert.parse_raw(line))
    return alerts


def _read_scored(path):
    result = {}
    with Path(path).open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                item = ScoredSecurityAlert.parse_raw(line)
                result[str(item.alert.alert_id)] = item
    return result


def _source_commands(path, record_indexes):
    targets = set(record_indexes)
    commands = {}
    for item in iter_candidate_events(path):
        if item.original_record_index not in targets:
            continue
        if item.event is not None:
            commands[item.original_record_index] = item.event.command_line
        if len(commands) == len(targets):
            break
    return commands


def build_review_sheet(alerts_path, scored_alerts_path, source_log_path, output_path):
    alerts = _read_alerts(alerts_path)
    scored = _read_scored(scored_alerts_path)
    commands = _source_commands(source_log_path, [item.source_record_index for item in alerts])
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDNAMES, extrasaction="raise")
        writer.writeheader()
        for alert in alerts:
            scored_item = scored.get(str(alert.alert_id))
            if scored_item is None:
                raise ValueError("missing scored alert for %s" % alert.alert_id)
            summary = summarize_command_line(commands.get(alert.source_record_index)).to_dict()
            indicators = sorted({value for match in alert.matched_rules for value in match.matched_indicators})
            writer.writerow({
                "alert_id": str(alert.alert_id),
                "alert_time": alert.alert_time.isoformat(),
                "computer": alert.computer,
                "account_name": alert.account_name or "",
                "process_name": alert.process_name or "",
                "process_image": alert.process_image or "",
                "parent_process_name": alert.parent_process_name or "",
                "matched_rule_ids": ";".join(match.rule_id for match in alert.matched_rules),
                "matched_rule_names": ";".join(match.rule_name for match in alert.matched_rules),
                "matched_indicators": ";".join(indicators),
                "command_line_length": summary["command_line_length"],
                "command_line_hash": summary["command_line_hash"],
                "command_line_redacted_excerpt": summary["command_line_redacted_excerpt"],
                "source_record_index": alert.source_record_index,
                "system_risk_score": scored_item.risk_assessment.total_score,
                "system_risk_level": scored_item.risk_assessment.risk_level,
                "event_schema_version": scored_item.event_schema_version,
                "alert_schema_version": scored_item.alert_schema_version,
                "rule_set_version": scored_item.rule_set_version,
                "scoring_version": scored_item.scoring_version,
                "pipeline_version": scored_item.pipeline_version,
                "review_status": "unreviewed",
                "human_label": "",
                "human_severity": "",
                "review_reason": "",
                "reviewer_notes": "",
            })
    return {"alerts_read": len(alerts), "rows_written": len(alerts), "field_count": len(FIELDNAMES)}


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--alerts", type=Path, default=DEFAULT_ALERTS)
    parser.add_argument("--scored-alerts", type=Path, default=DEFAULT_SCORED_ALERTS)
    parser.add_argument("--source-log", type=Path, default=DEFAULT_SOURCE_LOG)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    result = build_review_sheet(args.alerts, args.scored_alerts, args.source_log, args.output)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

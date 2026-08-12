"""Minimal streaming V1 pipeline from Sysmon XML to aggregate alert JSONL."""

import json
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .detection_engine import DetectionEngine, build_alert
from .feature_extractor import extract_features
from .sysmon_parser import iter_candidate_events


@dataclass
class PipelineStatistics:
    total_events_read: int = 0
    event_id_1_count: int = 0
    converted_count: int = 0
    conversion_failed_count: int = 0
    parser_error_count: int = 0
    powershell_process_count: int = 0
    remote_management_host_count: int = 0
    encoded_feature_count: int = 0
    download_feature_count: int = 0
    sc_ps_001_match_count: int = 0
    sc_ps_004_match_count: int = 0
    both_rules_match_count: int = 0
    unique_alert_count: int = 0
    unmatched_event_id_1_count: int = 0
    non_powershell_keyword_events_filtered: int = 0
    errors: list = field(default_factory=list)

    def to_dict(self):
        return asdict(self)


def model_json(model):
    return model.json(ensure_ascii=False, separators=(",", ":"))


def run_pipeline(input_path, output_path, rules_config_path):
    input_path = Path(input_path)
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    engine = DetectionEngine(rules_config_path)
    stats = PipelineStatistics()
    alert_ids = set()

    with output_path.open("w", encoding="utf-8", newline="\n") as output:
        for item in iter_candidate_events(input_path):
            stats.total_events_read += 1
            if item.event_id == 1:
                stats.event_id_1_count += 1
            if item.error:
                stats.parser_error_count += 1
                if item.event_id == 1:
                    stats.conversion_failed_count += 1
                if len(stats.errors) < 20:
                    stats.errors.append({"record_index": item.original_record_index, "event_id": item.event_id, "error": item.error})
                continue
            if item.event is None:
                continue
            stats.converted_count += 1
            event = extract_features(item.event)
            if event.is_powershell:
                stats.powershell_process_count += 1
            if event.is_remote_management_host:
                stats.remote_management_host_count += 1
            if event.has_encoded_command:
                stats.encoded_feature_count += 1
            if event.has_download_behavior:
                stats.download_feature_count += 1
            if not event.is_powershell and (event.has_encoded_command or event.has_download_behavior):
                stats.non_powershell_keyword_events_filtered += 1

            matches = engine.evaluate(event)
            counts = Counter(match.rule_id for match in matches)
            stats.sc_ps_001_match_count += counts["SC-PS-001"]
            stats.sc_ps_004_match_count += counts["SC-PS-004"]
            if len(matches) == 2:
                stats.both_rules_match_count += 1
            if not matches:
                stats.unmatched_event_id_1_count += 1
                continue
            alert = build_alert(event, matches)
            alert_key = str(alert.alert_id)
            if alert_key in alert_ids:
                continue
            alert_ids.add(alert_key)
            output.write(model_json(alert) + "\n")
            stats.unique_alert_count += 1
    return stats

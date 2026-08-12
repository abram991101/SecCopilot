"""Independent V1.1 pipeline that preserves V1 detection/scoring semantics."""

from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .detection_engine import DetectionEngine, build_alert
from .feature_extractor import extract_features
from .risk_engine import RiskEngine
from .schemas import CandidateSecurityAlertV11, ScoredSecurityAlertV11
from .semantic_extractor import extract_security_semantics
from .sysmon_parser import iter_candidate_events


@dataclass
class PipelineV11Statistics:
    total_events_read: int = 0
    event_id_1_count: int = 0
    converted_count: int = 0
    conversion_failed_count: int = 0
    detection_alert_count: int = 0
    v1_1_alert_count: int = 0
    powershell_process_count: int = 0
    sc_ps_001_match_count: int = 0
    sc_ps_004_match_count: int = 0
    overlapping_match_count: int = 0
    decoded_attempt_count: int = 0
    decoded_success_count: int = 0
    decoded_failure_count: int = 0
    decoded_too_large_count: int = 0
    behavior_tag_counts: dict = field(default_factory=dict)
    decode_status_counts: dict = field(default_factory=dict)
    errors: list = field(default_factory=list)

    def to_dict(self):
        return asdict(self)


def _model_json(model):
    return model.json(ensure_ascii=False, separators=(",", ":"))


def run_pipeline_v1_1(input_path, alerts_output, scored_output, rules_config, scoring_config):
    input_path = Path(input_path)
    alerts_output = Path(alerts_output)
    scored_output = Path(scored_output)
    alerts_output.parent.mkdir(parents=True, exist_ok=True)
    scored_output.parent.mkdir(parents=True, exist_ok=True)
    detection = DetectionEngine(rules_config)
    risk = RiskEngine(scoring_config)
    stats = PipelineV11Statistics()
    tags = Counter()
    decode_statuses = Counter()
    alert_ids = set()

    with alerts_output.open("w", encoding="utf-8", newline="\n") as alert_handle, scored_output.open(
        "w", encoding="utf-8", newline="\n"
    ) as scored_handle:
        for item in iter_candidate_events(input_path):
            stats.total_events_read += 1
            if item.event_id == 1:
                stats.event_id_1_count += 1
            if item.error:
                if item.event_id == 1:
                    stats.conversion_failed_count += 1
                if len(stats.errors) < 20:
                    stats.errors.append({"record_index": item.original_record_index, "error": item.error})
                continue
            if item.event is None:
                continue
            stats.converted_count += 1
            event = extract_features(item.event)
            if event.is_powershell:
                stats.powershell_process_count += 1
            matches = detection.evaluate(event)
            match_counts = Counter(match.rule_id for match in matches)
            stats.sc_ps_001_match_count += match_counts["SC-PS-001"]
            stats.sc_ps_004_match_count += match_counts["SC-PS-004"]
            if len(matches) == 2:
                stats.overlapping_match_count += 1
            if not matches:
                continue
            base_alert = build_alert(event, matches)
            alert_key = str(base_alert.alert_id)
            if alert_key in alert_ids:
                continue
            alert_ids.add(alert_key)
            stats.detection_alert_count += 1

            semantic_summary = extract_security_semantics(event)
            v11_alert = CandidateSecurityAlertV11(
                alert=base_alert,
                semantic_summary=semantic_summary,
            )
            risk_assessment = risk.assess(base_alert)
            scored = ScoredSecurityAlertV11(alert=v11_alert, risk_assessment=risk_assessment)
            alert_handle.write(_model_json(v11_alert) + "\n")
            scored_handle.write(_model_json(scored) + "\n")
            stats.v1_1_alert_count += 1

            tags.update(semantic_summary.behavior_tags)
            decode_statuses[semantic_summary.decode_status] += 1
            if semantic_summary.decode_status != "not_present":
                stats.decoded_attempt_count += 1
            if semantic_summary.decoded_payload_available:
                stats.decoded_success_count += 1
            elif semantic_summary.decode_status in {"payload_too_large", "decoded_too_large"}:
                stats.decoded_too_large_count += 1
            elif semantic_summary.decode_status != "not_present":
                stats.decoded_failure_count += 1

    stats.behavior_tag_counts = dict(sorted(tags.items()))
    stats.decode_status_counts = dict(sorted(decode_statuses.items()))
    return stats

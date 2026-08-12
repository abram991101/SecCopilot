"""Two deterministic V1 PowerShell rules and one-event alert aggregation."""

import hashlib
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

import yaml

from .feature_extractor import DOWNLOAD_INDICATORS, ENCODED_INDICATORS
from .schemas import CandidateSecurityAlert, CandidateSecurityEvent, DetectionMatch


SELECTED_RULE_IDS = {"SC-PS-001", "SC-PS-004"}


def command_line_summary(command_line):
    text = command_line or ""
    digest = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:16]
    return "sha256:%s;length:%d" % (digest, len(text))


class DetectionEngine:
    def __init__(self, config_path):
        config_path = Path(config_path)
        with config_path.open("r", encoding="utf-8") as handle:
            config = yaml.safe_load(handle)
        configured = {item["rule_id"]: item for item in config.get("rules", []) if item.get("selected")}
        missing = SELECTED_RULE_IDS.difference(configured)
        unexpected = set(configured).difference(SELECTED_RULE_IDS)
        if missing or unexpected:
            raise ValueError("selected rule configuration mismatch; missing=%s unexpected=%s" % (sorted(missing), sorted(unexpected)))
        self.rules = configured

    def _match(self, event, rule_id, indicators):
        rule = self.rules[rule_id]
        return DetectionMatch(
            rule_id=rule_id,
            rule_name=rule["rule_name"],
            rule_description=rule.get("rule_description") or rule.get("purpose"),
            base_severity=rule.get("base_severity", "medium"),
            matched_indicators=sorted(indicators),
            evidence={
                "process_name": event.process_name,
                "matched_indicators": sorted(indicators),
                "command_line_summary": command_line_summary(event.command_line),
                "parent_process_name": event.parent_process_name,
                "original_record_index": event.original_record_index,
            },
            false_positive_notes=rule["possible_false_positives"],
        )

    def evaluate(self, event):
        matches = []
        if not event.is_powershell:
            return matches
        indicators = set(event.matched_indicators)
        encoded = indicators.intersection(ENCODED_INDICATORS)
        if event.has_encoded_command and encoded:
            matches.append(self._match(event, "SC-PS-001", encoded))
        download = indicators.intersection(DOWNLOAD_INDICATORS)
        if event.has_download_behavior and download:
            matches.append(self._match(event, "SC-PS-004", download))
        return matches


def build_alert(event, matches):
    if not matches:
        return None
    sorted_matches = sorted(matches, key=lambda item: item.rule_id)
    alert_id = uuid5(NAMESPACE_URL, "SecCopilot-alert|%s" % event.internal_event_id)
    all_indicators = sorted({indicator for match in sorted_matches for indicator in match.matched_indicators})
    return CandidateSecurityAlert(
        alert_id=alert_id,
        alert_time=event.timestamp,
        title="PowerShell 可疑命令需要人工复核",
        source_event_id=event.internal_event_id,
        computer=event.computer,
        account_name=event.account_name,
        process_name=event.process_name,
        process_image=event.process_image,
        command_line_summary=command_line_summary(event.command_line),
        parent_process_name=event.parent_process_name,
        mitre_technique=event.mitre_technique,
        matched_rules=sorted_matches,
        evidence={
            "matched_rule_ids": [match.rule_id for match in sorted_matches],
            "matched_indicators": all_indicators,
            "source_record_index": event.original_record_index,
            "note": "规则命中表示可疑迹象，需要人工确认，不表示攻击成功。",
        },
        source_file=event.original_file_name,
        source_record_index=event.original_record_index,
        status="needs_review",
    )

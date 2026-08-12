#!/usr/bin/env python3
"""Score existing V1 candidate alerts without changing the detection baseline."""

import argparse
import json
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src.risk_engine import RiskEngine  # noqa: E402
from src.schemas import CandidateSecurityAlert, ScoredSecurityAlert  # noqa: E402
from src.version import version_info  # noqa: E402


DEFAULT_ALERTS = PROJECT_ROOT / "data" / "processed" / "v1_alerts.jsonl"
DEFAULT_OUTPUT = PROJECT_ROOT / "data" / "processed" / "v1_scored_alerts.jsonl"
DEFAULT_DISTRIBUTION = PROJECT_ROOT / "data" / "profiles" / "v1_risk_distribution.json"
DEFAULT_CONFIG = PROJECT_ROOT / "config" / "risk_scoring_v1.yml"


def _model_json(model):
    return model.json(ensure_ascii=False, separators=(",", ":"))


def score_alert_file(alerts_path, output_path, distribution_path, config_path):
    alerts_path = Path(alerts_path)
    output_path = Path(output_path)
    distribution_path = Path(distribution_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    distribution_path.parent.mkdir(parents=True, exist_ok=True)
    engine = RiskEngine(config_path)
    scores = []
    levels = Counter()
    score_frequencies = Counter()
    rule_scores = defaultdict(list)
    multi_rule_scores = []
    failures = []
    read_count = 0

    with alerts_path.open("r", encoding="utf-8") as source, output_path.open("w", encoding="utf-8", newline="\n") as output:
        for line_number, line in enumerate(source, 1):
            if not line.strip():
                continue
            read_count += 1
            try:
                alert = CandidateSecurityAlert.parse_raw(line)
                assessment = engine.assess(alert)
                scored = ScoredSecurityAlert(alert=alert, risk_assessment=assessment)
                output.write(_model_json(scored) + "\n")
                scores.append(assessment.total_score)
                levels[assessment.risk_level] += 1
                score_frequencies[str(assessment.total_score)] += 1
                for match in alert.matched_rules:
                    rule_scores[match.rule_id].append(assessment.total_score)
                if len(alert.matched_rules) > 1:
                    multi_rule_scores.append(assessment.total_score)
            except Exception as exc:  # A single bad alert must not hide other scoring results.
                failures.append({"line_number": line_number, "error": str(exc)[:500]})

    statistics_summary = {
        "alerts_read": read_count,
        "successfully_scored": len(scores),
        "scoring_failures": len(failures),
        "low_alerts": levels["low"],
        "medium_alerts": levels["medium"],
        "high_alerts": levels["high"],
        "critical_alerts": levels["critical"],
        "average_score": round(statistics.mean(scores), 2) if scores else None,
        "median_score": statistics.median(scores) if scores else None,
        "minimum_score": min(scores) if scores else None,
        "maximum_score": max(scores) if scores else None,
        "multi_rule_alerts": len(multi_rule_scores),
        "multi_rule_scores": sorted(multi_rule_scores),
    }
    distribution = {
        "versions": version_info(),
        "statistics": statistics_summary,
        "score_frequencies": dict(sorted(score_frequencies.items(), key=lambda item: int(item[0]))),
        "rule_score_ranges": {
            rule_id: {"minimum": min(values), "maximum": max(values), "alert_count": len(values)}
            for rule_id, values in sorted(rule_scores.items())
        },
        "failures": failures,
        "interpretation": "风险等级只表示人工处置优先级，不代表攻击成功或主机失陷。",
    }
    distribution_path.write_text(json.dumps(distribution, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return distribution


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=DEFAULT_ALERTS)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--distribution", type=Path, default=DEFAULT_DISTRIBUTION)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    result = score_alert_file(args.input, args.output, args.distribution, args.config)
    print(json.dumps(result["statistics"], ensure_ascii=False, indent=2))
    return 0 if result["statistics"]["scoring_failures"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

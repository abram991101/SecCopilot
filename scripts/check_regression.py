#!/usr/bin/env python3
"""Re-run V1 detection and compare detection/risk results with a fixed baseline."""

import argparse
import json
import sys
import tempfile
from pathlib import Path

import yaml


PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src.pipeline import run_pipeline  # noqa: E402


DEFAULT_BASELINE = PROJECT_ROOT / "config" / "v1_regression_baseline.yml"
DEFAULT_RISK_DISTRIBUTION = PROJECT_ROOT / "data" / "profiles" / "v1_risk_distribution.json"
DEFAULT_RULES = PROJECT_ROOT / "config" / "selected_detection_rules.yml"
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


def compare_sections(expected, actual):
    differences = []
    for section in ("detection", "risk_distribution"):
        expected_section = expected.get(section, {})
        actual_section = actual.get(section, {})
        for key, expected_value in expected_section.items():
            actual_value = actual_section.get(key)
            if actual_value != expected_value:
                differences.append({
                    "section": section,
                    "metric": key,
                    "expected": expected_value,
                    "actual": actual_value,
                })
    return differences


def collect_actual(source_log, rules_config, risk_distribution_path):
    with tempfile.TemporaryDirectory() as directory:
        stats = run_pipeline(source_log, Path(directory) / "regression-alerts.jsonl", rules_config)
    risk = json.loads(Path(risk_distribution_path).read_text(encoding="utf-8"))["statistics"]
    return {
        "detection": {
            "logical_events": stats.total_events_read,
            "event_id_1_events": stats.event_id_1_count,
            "converted_events": stats.converted_count,
            "powershell_processes": stats.powershell_process_count,
            "sc_ps_001_matches": stats.sc_ps_001_match_count,
            "sc_ps_004_matches": stats.sc_ps_004_match_count,
            "overlapping_matches": stats.both_rules_match_count,
            "unique_alerts": stats.unique_alert_count,
        },
        "risk_distribution": {
            "low_alerts": risk["low_alerts"],
            "medium_alerts": risk["medium_alerts"],
            "high_alerts": risk["high_alerts"],
            "critical_alerts": risk["critical_alerts"],
            "minimum_score": risk["minimum_score"],
            "maximum_score": risk["maximum_score"],
        },
    }


def run_regression_check(baseline_path, source_log, rules_config, risk_distribution_path):
    with Path(baseline_path).open("r", encoding="utf-8") as handle:
        expected = yaml.safe_load(handle)
    actual = collect_actual(source_log, rules_config, risk_distribution_path)
    differences = compare_sections(expected, actual)
    return {"passed": not differences, "differences": differences, "actual": actual}


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    parser.add_argument("--source-log", type=Path, default=DEFAULT_SOURCE_LOG)
    parser.add_argument("--rules", type=Path, default=DEFAULT_RULES)
    parser.add_argument("--risk-distribution", type=Path, default=DEFAULT_RISK_DISTRIBUTION)
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    result = run_regression_check(args.baseline, args.source_log, args.rules, args.risk_distribution)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Run the independent V1.1 semantic-enhanced Event ID 1 pipeline."""

import argparse
import json
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src.pipeline_v1_1 import run_pipeline_v1_1  # noqa: E402


DEFAULT_INPUT = PROJECT_ROOT / "third_party/attack_data/datasets/attack_techniques/T1059.001/atomic_red_team/windows-sysmon.log"
DEFAULT_ALERTS = PROJECT_ROOT / "data/processed/v1_1_alerts.jsonl"
DEFAULT_SCORED = PROJECT_ROOT / "data/processed/v1_1_scored_alerts.jsonl"
DEFAULT_RULES = PROJECT_ROOT / "config/selected_detection_rules.yml"
DEFAULT_SCORING = PROJECT_ROOT / "config/risk_scoring_v1.yml"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--alerts-output", type=Path, default=DEFAULT_ALERTS)
    parser.add_argument("--scored-output", type=Path, default=DEFAULT_SCORED)
    parser.add_argument("--rules", type=Path, default=DEFAULT_RULES)
    parser.add_argument("--scoring", type=Path, default=DEFAULT_SCORING)
    args = parser.parse_args(argv)
    stats = run_pipeline_v1_1(
        args.input, args.alerts_output, args.scored_output, args.rules, args.scoring
    )
    print(json.dumps(stats.to_dict(), ensure_ascii=False, indent=2))
    return 0 if not stats.errors and stats.v1_1_alert_count == stats.detection_alert_count else 1


if __name__ == "__main__":
    raise SystemExit(main())

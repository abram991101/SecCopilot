#!/usr/bin/env python3
"""Validate and analyze the completed V1 human-review CSV without modifying it."""

import argparse
import json
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src.review_analysis import (  # noqa: E402
    analyze_review,
    read_jsonl,
    read_review_csv,
    sha256_file,
    write_outputs,
)


DEFAULT_REVIEW = PROJECT_ROOT / "data" / "review" / "v1_alert_review.csv"
DEFAULT_ALERTS = PROJECT_ROOT / "data" / "processed" / "v1_alerts.jsonl"
DEFAULT_SCORED_ALERTS = PROJECT_ROOT / "data" / "processed" / "v1_scored_alerts.jsonl"
DEFAULT_SUMMARY = PROJECT_ROOT / "data" / "profiles" / "v1_human_review_summary.json"
DEFAULT_RULE_STATS = PROJECT_ROOT / "data" / "profiles" / "v1_rule_review_statistics.csv"
DEFAULT_COMPARISON = PROJECT_ROOT / "data" / "profiles" / "v1_risk_human_comparison.csv"


def run_analysis(review_path, alerts_path, scored_alerts_path, summary_path, rule_stats_path, comparison_path):
    before_hash = sha256_file(review_path)
    rows, encoding, decoding_errors = read_review_csv(review_path)
    summary = analyze_review(
        rows,
        read_jsonl(alerts_path),
        read_jsonl(scored_alerts_path),
        encoding,
        decoding_errors,
    )
    summary["source_review_csv"] = {
        "path": str(Path(review_path).resolve()),
        "sha256_before": before_hash,
        "detected_encoding": encoding,
    }
    write_outputs(summary, rows, summary_path, rule_stats_path, comparison_path)
    after_hash = sha256_file(review_path)
    if before_hash != after_hash:
        raise RuntimeError("source review CSV changed during analysis")
    summary["source_review_csv"]["sha256_after"] = after_hash
    summary["source_review_csv"]["unchanged"] = True
    Path(summary_path).write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return summary


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--review", type=Path, default=DEFAULT_REVIEW)
    parser.add_argument("--alerts", type=Path, default=DEFAULT_ALERTS)
    parser.add_argument("--scored-alerts", type=Path, default=DEFAULT_SCORED_ALERTS)
    parser.add_argument("--summary", type=Path, default=DEFAULT_SUMMARY)
    parser.add_argument("--rule-statistics", type=Path, default=DEFAULT_RULE_STATS)
    parser.add_argument("--comparison", type=Path, default=DEFAULT_COMPARISON)
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    result = run_analysis(
        args.review,
        args.alerts,
        args.scored_alerts,
        args.summary,
        args.rule_statistics,
        args.comparison,
    )
    console = {
        "total_alerts": result["total_alerts"],
        "reviewed_alerts": result["reviewed_alerts"],
        "validation_passed": result["validation"]["is_valid"],
        "validation_errors": len(result["validation"]["errors"]),
        "labels": {key: value["count"] for key, value in result["label_distribution"].items()},
        "human_severities": {key: value["count"] for key, value in result["human_severity_distribution"].items()},
        "risk_alignment": {
            key: result["risk_alignment"][key]
            for key in ("aligned_count", "system_higher_count", "system_lower_count", "difference_over_one_level_count")
        },
        "source_csv_unchanged": result["source_review_csv"]["unchanged"],
    }
    print(json.dumps(console, ensure_ascii=False, indent=2))
    return 0 if result["validation"]["is_valid"] else 1


if __name__ == "__main__":
    sys.exit(main())

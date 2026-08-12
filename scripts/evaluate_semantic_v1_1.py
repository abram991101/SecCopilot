#!/usr/bin/env python3
"""Offline comparison of frozen V1 and semantic-enhanced V1.1."""

import argparse
import json
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src.semantic_evaluation import evaluate_semantic_v1_1, read_jsonl, write_semantic_evaluation  # noqa: E402


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gold", type=Path, default=PROJECT_ROOT / "data/evaluation/v1_1_semantic_gold.json")
    parser.add_argument("--metrics", type=Path, default=PROJECT_ROOT / "data/profiles/v1_1_semantic_metrics.json")
    parser.add_argument("--comparison", type=Path, default=PROJECT_ROOT / "data/profiles/v1_1_semantic_comparison.csv")
    parser.add_argument("--knowledge", type=Path, default=PROJECT_ROOT / "data/profiles/v1_1_knowledge_retrieval_statistics.csv")
    parser.add_argument("--document", type=Path, default=PROJECT_ROOT / "docs/semantic_summary_v1_1_evaluation.md")
    args = parser.parse_args(argv)
    gold = json.loads(args.gold.read_text(encoding="utf-8"))
    metrics = evaluate_semantic_v1_1(
        gold=gold,
        v1_alerts=read_jsonl(PROJECT_ROOT / "data/processed/v1_alerts.jsonl"),
        v11_alerts=read_jsonl(PROJECT_ROOT / "data/processed/v1_1_alerts.jsonl"),
        v1_scored=read_jsonl(PROJECT_ROOT / "data/processed/v1_scored_alerts.jsonl"),
        v11_scored=read_jsonl(PROJECT_ROOT / "data/processed/v1_1_scored_alerts.jsonl"),
        v1_assessments=read_jsonl(PROJECT_ROOT / "data/processed/v1_assessments.jsonl"),
        v11_assessments=read_jsonl(PROJECT_ROOT / "data/processed/v1_1_assessments.jsonl"),
        reports_directory=PROJECT_ROOT / "data/reports/v1_1/alerts",
        runtime_source_paths=[
            PROJECT_ROOT / "src/semantic_extractor.py",
            PROJECT_ROOT / "src/pipeline_v1_1.py",
            PROJECT_ROOT / "src/context_extractor.py",
            PROJECT_ROOT / "src/assessment_engine.py",
            PROJECT_ROOT / "scripts/run_pipeline_v1_1.py",
            PROJECT_ROOT / "scripts/generate_assessments_v1_1.py",
        ],
    )
    write_semantic_evaluation(metrics, args.metrics, args.comparison, args.knowledge, args.document)
    summary = {
        "v1_1_alerts": metrics["v1_1_alert_count"],
        "v1_1_assessments": metrics["v1_1_assessment_count"],
        "v1_1_reports": metrics["v1_1_report_count"],
        "ids_equal": metrics["v1_invariants"]["alert_ids_equal"],
        "rule_differences": metrics["v1_invariants"]["rule_difference_count"],
        "risk_differences": metrics["v1_invariants"]["risk_difference_count"],
        "behavior_tag_metrics": metrics["behavior_tag_metrics"],
        "report_quality": metrics["report_quality"],
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    quality = metrics["report_quality"]
    passed = (
        metrics["v1_invariants"]["alert_ids_equal"]
        and not metrics["v1_invariants"]["rule_difference_count"]
        and not metrics["v1_invariants"]["risk_difference_count"]
        and metrics["v1_1_assessment_count"] == 29
        and metrics["v1_1_report_count"] == 29
        and not quality["prohibited_verdict_occurrences"]
        and not quality["human_review_leakage_occurrences"]
        and not quality["long_base64_token_count"]
        and not quality["unsafe_command_or_payload_field_count"]
        and not quality["runtime_forbidden_references"]
    )
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())

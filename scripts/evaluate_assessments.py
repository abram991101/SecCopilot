"""Offline-only evaluation of generated assessments against review observations."""

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.assessment_evaluation import evaluate_assessments, write_evaluation_outputs
from src.review_analysis import read_review_csv
from src.schemas import RuleBasedAssessment


def load_assessments(path):
    with Path(path).open("r", encoding="utf-8") as handle:
        return [RuleBasedAssessment.parse_obj(json.loads(line)) for line in handle if line.strip()]


def main():
    parser = argparse.ArgumentParser(description="离线评估 V1 规则化研判，不影响运行时输出")
    parser.add_argument("--assessments", type=Path, default=PROJECT_ROOT / "data/processed/v1_assessments.jsonl")
    parser.add_argument("--review", type=Path, default=PROJECT_ROOT / "data/review/v1_alert_review.csv")
    parser.add_argument("--reports", type=Path, default=PROJECT_ROOT / "data/reports/v1/alerts")
    parser.add_argument("--metrics", type=Path, default=PROJECT_ROOT / "data/profiles/v1_assessment_metrics.json")
    parser.add_argument("--knowledge-statistics", type=Path, default=PROJECT_ROOT / "data/profiles/v1_knowledge_retrieval_statistics.csv")
    parser.add_argument("--document", type=Path, default=PROJECT_ROOT / "docs/assessment_evaluation.md")
    args = parser.parse_args()
    assessments = load_assessments(args.assessments)
    review_rows, encoding, decoding_errors = read_review_csv(args.review)
    metrics = evaluate_assessments(assessments, review_rows, args.reports)
    metrics["offline_review_source"] = {
        "row_count": len(review_rows),
        "encoding": encoding,
        "decoding_fallback_used": bool(decoding_errors),
        "used_after_generation_only": True,
    }
    write_evaluation_outputs(
        metrics, assessments, args.metrics, args.knowledge_statistics, args.document
    )
    print("研判数量: %d" % metrics["assessment_count"])
    print("知识检索覆盖率: %.2f%%" % metrics["knowledge_retrieval"]["coverage_percentage"])
    print("报告完整率: %.2f%%" % metrics["report_completeness"]["complete_percentage"])
    print("禁止性确定结论: %d" % sum(metrics["safety"]["prohibited_verdict_occurrences"].values()))
    print("人工字段泄漏: %d" % sum(metrics["safety"]["human_review_leakage_occurrences"].values()))
    return 0 if metrics["all_alerts_assessed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

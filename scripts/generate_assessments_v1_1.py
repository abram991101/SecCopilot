#!/usr/bin/env python3
"""Generate V1.1 assessments and reports from semantic-enhanced scored alerts."""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src.assessment_engine import RuleBasedAssessmentEngine  # noqa: E402
from src.report_generator import write_reports_v1_1  # noqa: E402
from src.schemas import ScoredSecurityAlertV11  # noqa: E402


DEFAULT_INPUT = PROJECT_ROOT / "data/processed/v1_1_scored_alerts.jsonl"
DEFAULT_OUTPUT = PROJECT_ROOT / "data/processed/v1_1_assessments.jsonl"
DEFAULT_KNOWLEDGE = PROJECT_ROOT / "knowledge/entries"
DEFAULT_REPORTS = PROJECT_ROOT / "data/reports/v1_1/alerts"
DEFAULT_SUMMARY = PROJECT_ROOT / "data/reports/v1_1/summary.md"


def generate_assessments_v1_1(input_path, output_path, knowledge_dir, reports_dir, summary_path):
    engine = RuleBasedAssessmentEngine.from_knowledge_directory(Path(knowledge_dir))
    assessments = []
    failures = []
    seen = set()
    with Path(input_path).open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                scored = ScoredSecurityAlertV11.parse_raw(line)
                assessment = engine.assess_v1_1(scored)
                if assessment.alert_id in seen:
                    raise ValueError("duplicate alert_id")
                seen.add(assessment.alert_id)
                assessments.append(assessment)
            except Exception as exc:
                failures.append({"line": line_number, "error": str(exc)[:500]})
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with Path(output_path).open("w", encoding="utf-8", newline="\n") as output:
        for assessment in assessments:
            output.write(assessment.json(ensure_ascii=False, sort_keys=True) + "\n")
    write_reports_v1_1(assessments, reports_dir, summary_path)
    return assessments, failures


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--knowledge", type=Path, default=DEFAULT_KNOWLEDGE)
    parser.add_argument("--reports", type=Path, default=DEFAULT_REPORTS)
    parser.add_argument("--summary", type=Path, default=DEFAULT_SUMMARY)
    args = parser.parse_args(argv)
    assessments, failures = generate_assessments_v1_1(
        args.input, args.output, args.knowledge, args.reports, args.summary
    )
    confidence = Counter(item.confidence for item in assessments)
    print(json.dumps({
        "assessments_generated": len(assessments),
        "failures": len(failures),
        "reports_generated": len(assessments),
        "confidence_distribution": dict(sorted(confidence.items())),
    }, ensure_ascii=False, indent=2))
    if failures:
        print(json.dumps(failures[:5], ensure_ascii=False, indent=2))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())

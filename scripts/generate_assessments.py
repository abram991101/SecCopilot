"""Generate deterministic V1 assessments and Markdown reports."""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.assessment_engine import RuleBasedAssessmentEngine
from src.report_generator import write_reports
from src.schemas import ScoredSecurityAlert


def generate_assessments(input_path, output_path, knowledge_dir, alerts_dir, summary_path):
    engine = RuleBasedAssessmentEngine.from_knowledge_directory(Path(knowledge_dir))
    assessments = []
    seen = set()
    failures = []
    with Path(input_path).open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                scored = ScoredSecurityAlert.parse_obj(json.loads(line))
                assessment = engine.assess(scored)
                if assessment.alert_id in seen:
                    raise ValueError("duplicate alert_id")
                seen.add(assessment.alert_id)
                assessments.append(assessment)
            except Exception as exc:
                failures.append({"line": line_number, "error": str(exc)})
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with Path(output_path).open("w", encoding="utf-8", newline="\n") as handle:
        for assessment in assessments:
            handle.write(assessment.json(ensure_ascii=False, sort_keys=True) + "\n")
    write_reports(assessments, Path(alerts_dir), Path(summary_path))
    return assessments, failures


def main():
    parser = argparse.ArgumentParser(description="生成 SecCopilot V1 规则化研判与 Markdown 报告")
    parser.add_argument("--input", type=Path, default=PROJECT_ROOT / "data/processed/v1_scored_alerts.jsonl")
    parser.add_argument("--output", type=Path, default=PROJECT_ROOT / "data/processed/v1_assessments.jsonl")
    parser.add_argument("--knowledge-dir", type=Path, default=PROJECT_ROOT / "knowledge/entries")
    parser.add_argument("--alerts-dir", type=Path, default=PROJECT_ROOT / "data/reports/v1/alerts")
    parser.add_argument("--summary", type=Path, default=PROJECT_ROOT / "data/reports/v1/summary.md")
    args = parser.parse_args()
    assessments, failures = generate_assessments(
        args.input, args.output, args.knowledge_dir, args.alerts_dir, args.summary
    )
    confidences = Counter(item.confidence for item in assessments)
    print("读取评分告警数量: %d" % (len(assessments) + len(failures)))
    print("成功生成研判数量: %d" % len(assessments))
    print("生成失败数量: %d" % len(failures))
    print("上下文置信度: %s" % dict(sorted(confidences.items())))
    print("单条报告数量: %d" % len(assessments))
    if failures:
        for failure in failures[:5]:
            print("第 %(line)d 行失败: %(error)s" % failure)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

import csv
import json
import tempfile
import unittest
from pathlib import Path

from scripts.evaluate_assessments import load_assessments
from src.assessment_evaluation import evaluate_assessments, write_evaluation_outputs
from src.review_analysis import read_review_csv


PROJECT_ROOT = Path(__file__).resolve().parents[1]
ASSESSMENTS = PROJECT_ROOT / "data" / "processed" / "v1_assessments.jsonl"
REPORTS = PROJECT_ROOT / "data" / "reports" / "v1" / "alerts"
REVIEW = PROJECT_ROOT / "data" / "review" / "v1_alert_review.csv"


class AssessmentEvaluationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.assessments = load_assessments(ASSESSMENTS)
        cls.review_rows, _, _ = read_review_csv(REVIEW)
        cls.metrics = evaluate_assessments(cls.assessments, cls.review_rows, REPORTS)

    def test_all_29_assessments_have_knowledge(self):
        self.assertTrue(self.metrics["all_alerts_assessed"])
        self.assertEqual(self.metrics["knowledge_retrieval"]["at_least_one_count"], 29)
        self.assertEqual(self.metrics["knowledge_retrieval"]["within_top_three_limit_count"], 29)
        self.assertTrue(all(1 <= len(item.knowledge_references) <= 3 for item in self.assessments))

    def test_reports_are_complete_and_safe(self):
        self.assertEqual(self.metrics["report_completeness"]["markdown_report_count"], 29)
        self.assertEqual(self.metrics["report_completeness"]["complete_percentage"], 100.0)
        self.assertEqual(self.metrics["safety"]["prohibited_verdict_occurrences"], {})
        self.assertEqual(self.metrics["safety"]["human_review_leakage_occurrences"], {})
        self.assertEqual(self.metrics["safety"]["unsafe_command_summary_alert_ids"], [])

    def test_offline_semantic_gap_is_explicit(self):
        semantic = self.metrics["semantic_coverage_observation"]
        self.assertGreater(semantic["KB-PS-CREDENTIAL-DUMP"]["expected"], 0)
        self.assertEqual(semantic["KB-PS-CREDENTIAL-DUMP"]["retrieved"], 0)
        self.assertGreater(semantic["KB-PS-DOMAIN-RECON"]["expected"], 0)
        self.assertEqual(semantic["KB-PS-DOMAIN-RECON"]["retrieved"], 0)

    def test_evaluation_json_and_csv_formats(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            metrics_path = root / "metrics.json"
            statistics_path = root / "stats.csv"
            document_path = root / "evaluation.md"
            write_evaluation_outputs(
                self.metrics, self.assessments, metrics_path, statistics_path, document_path
            )
            payload = json.loads(metrics_path.read_text(encoding="utf-8"))
            with statistics_path.open(encoding="utf-8-sig", newline="") as handle:
                rows = list(csv.DictReader(handle))
            document = document_path.read_text(encoding="utf-8")
        self.assertEqual(payload["assessment_count"], 29)
        self.assertTrue(rows)
        self.assertIn("knowledge_id", rows[0])
        self.assertIn("离线评估", document)


if __name__ == "__main__":
    unittest.main()

import copy
import csv
import json
import tempfile
import unittest
from pathlib import Path

from scripts.analyze_human_review import run_analysis
from src.review_analysis import (
    ALLOWED_LABELS,
    ALLOWED_SEVERITIES,
    SEVERITY_ORDER,
    analyze_review,
    build_multi_rule_analysis,
    build_risk_alignment,
    build_rule_statistics,
    read_jsonl,
    read_review_csv,
    sha256_file,
    validate_review_rows,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
REVIEW = PROJECT_ROOT / "data" / "review" / "v1_alert_review.csv"
ALERTS = PROJECT_ROOT / "data" / "processed" / "v1_alerts.jsonl"
SCORED = PROJECT_ROOT / "data" / "processed" / "v1_scored_alerts.jsonl"


class HumanReviewAnalysisTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows, cls.encoding, cls.decoding_errors = read_review_csv(REVIEW)
        cls.alerts = read_jsonl(ALERTS)
        cls.scored = read_jsonl(SCORED)

    def validation_for(self, rows):
        return validate_review_rows(rows, self.alerts, self.scored, self.encoding, self.decoding_errors)

    def test_reads_29_human_review_records(self):
        self.assertEqual(len(self.rows), 29)
        self.assertEqual(self.encoding, "gb18030")

    def test_alert_ids_are_unique_and_match_baseline(self):
        validation = self.validation_for(self.rows)
        self.assertEqual(validation["unique_alert_id_count"], 29)
        self.assertTrue(validation["matches_all_baseline_alerts"])

    def test_human_label_values_are_valid(self):
        self.assertTrue({row["human_label"] for row in self.rows}.issubset(ALLOWED_LABELS))
        changed = copy.deepcopy(self.rows)
        changed[0]["human_label"] = "invalid_label"
        codes = [item["code"] for item in self.validation_for(changed)["errors"]]
        self.assertIn("invalid_human_label", codes)

    def test_human_severity_values_are_valid(self):
        self.assertTrue({row["human_severity"] for row in self.rows}.issubset(ALLOWED_SEVERITIES))
        changed = copy.deepcopy(self.rows)
        changed[0]["human_severity"] = "severe"
        codes = [item["code"] for item in self.validation_for(changed)["errors"]]
        self.assertIn("invalid_human_severity", codes)

    def test_unreviewed_record_is_detected(self):
        changed = copy.deepcopy(self.rows)
        changed[0]["review_status"] = "unreviewed"
        validation = self.validation_for(changed)
        self.assertIn(changed[0]["alert_id"], validation["unreviewed_alert_ids"])
        self.assertEqual(validation["reviewed_alert_count"], 28)

    def test_empty_review_reason_is_detected(self):
        changed = copy.deepcopy(self.rows)
        changed[0]["review_reason"] = "  "
        codes = [item["code"] for item in self.validation_for(changed)["errors"]]
        self.assertIn("empty_review_reason", codes)

    def test_rule_label_statistics(self):
        stats = build_rule_statistics(self.rows)
        self.assertEqual(stats["SC-PS-001"]["alert_count"], 7)
        self.assertEqual(stats["SC-PS-001"]["label_distribution"]["unclear"], 2)
        self.assertEqual(stats["SC-PS-004"]["alert_count"], 25)
        self.assertEqual(stats["SC-PS-004"]["label_distribution"]["likely_true_positive"], 25)

    def test_multi_rule_alert_statistics(self):
        result = build_multi_rule_analysis(self.rows)
        self.assertEqual(result["alert_count"], 3)
        self.assertFalse(result["supports_unconditional_15_point_bonus"])
        self.assertTrue(all(item["system_risk_score"] == 72 for item in result["details"]))
        self.assertTrue(all(item["human_severity"] == "medium" for item in result["details"]))

    def test_system_and_human_severity_comparison(self):
        result = build_risk_alignment(self.rows)
        self.assertEqual(result["aligned_count"], 2)
        self.assertEqual(result["system_higher_count"], 5)
        self.assertEqual(result["system_lower_count"], 22)
        self.assertEqual(result["difference_over_one_level_count"], 8)

    def test_severity_difference_order(self):
        self.assertEqual(SEVERITY_ORDER["critical"] - SEVERITY_ORDER["medium"], 2)
        result = build_risk_alignment(self.rows)
        marker = next(item for item in result["comparisons"] if item["source_record_index"] == 2843)
        reverse_shell = next(item for item in result["comparisons"] if item["source_record_index"] == 16530)
        self.assertEqual(marker["severity_difference"], 2)
        self.assertEqual(reverse_shell["severity_difference"], -2)

    def test_source_review_csv_is_not_modified(self):
        before = sha256_file(REVIEW)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result = run_analysis(
                REVIEW, ALERTS, SCORED,
                root / "summary.json", root / "rules.csv", root / "comparison.csv",
            )
        self.assertEqual(sha256_file(REVIEW), before)
        self.assertTrue(result["source_review_csv"]["unchanged"])

    def test_output_json_and_csv_formats(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            summary_path = root / "summary.json"
            rules_path = root / "rules.csv"
            comparison_path = root / "comparison.csv"
            run_analysis(REVIEW, ALERTS, SCORED, summary_path, rules_path, comparison_path)
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            with rules_path.open(encoding="utf-8-sig", newline="") as handle:
                rule_rows = list(csv.DictReader(handle))
            with comparison_path.open(encoding="utf-8-sig", newline="") as handle:
                comparison_rows = list(csv.DictReader(handle))
        self.assertEqual(summary["total_alerts"], 29)
        self.assertEqual(len(rule_rows), 2)
        self.assertEqual(len(comparison_rows), 29)
        self.assertNotIn("command_line", comparison_rows[0])

    def test_complete_analysis_contains_required_sections(self):
        result = analyze_review(self.rows, self.alerts, self.scored, self.encoding, self.decoding_errors)
        for key in (
            "total_alerts", "reviewed_alerts", "label_distribution", "human_severity_distribution",
            "rule_statistics", "risk_alignment", "multi_rule_analysis", "scoring_recommendation",
        ):
            self.assertIn(key, result)


if __name__ == "__main__":
    unittest.main()

import json
import tempfile
import unittest
from pathlib import Path

from scripts.generate_assessments_v1_1 import generate_assessments_v1_1
from src.pipeline_v1_1 import run_pipeline_v1_1
from src.review_analysis import read_review_csv
from src.schemas import (
    CandidateSecurityAlert,
    CandidateSecurityAlertV11,
    ScoredSecurityAlert,
    ScoredSecurityAlertV11,
)
from src.semantic_evaluation import evaluate_semantic_v1_1, read_jsonl


PROJECT_ROOT = Path(__file__).resolve().parents[1]
LOG = PROJECT_ROOT / "third_party/attack_data/datasets/attack_techniques/T1059.001/atomic_red_team/windows-sysmon.log"
RULES = PROJECT_ROOT / "config/selected_detection_rules.yml"
SCORING = PROJECT_ROOT / "config/risk_scoring_v1.yml"
V1_ALERTS = PROJECT_ROOT / "data/processed/v1_alerts.jsonl"
V1_SCORED = PROJECT_ROOT / "data/processed/v1_scored_alerts.jsonl"
V11_ALERTS = PROJECT_ROOT / "data/processed/v1_1_alerts.jsonl"
V11_SCORED = PROJECT_ROOT / "data/processed/v1_1_scored_alerts.jsonl"
V11_ASSESSMENTS = PROJECT_ROOT / "data/processed/v1_1_assessments.jsonl"
GOLD = PROJECT_ROOT / "data/evaluation/v1_1_semantic_gold.json"
KNOWLEDGE = PROJECT_ROOT / "knowledge/entries"


class V11ArtifactTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v1_alerts = [CandidateSecurityAlert.parse_raw(line) for line in V1_ALERTS.read_text(encoding="utf-8").splitlines() if line]
        cls.v11_alerts = [CandidateSecurityAlertV11.parse_raw(line) for line in V11_ALERTS.read_text(encoding="utf-8").splitlines() if line]
        cls.v1_scored = [ScoredSecurityAlert.parse_raw(line) for line in V1_SCORED.read_text(encoding="utf-8").splitlines() if line]
        cls.v11_scored = [ScoredSecurityAlertV11.parse_raw(line) for line in V11_SCORED.read_text(encoding="utf-8").splitlines() if line]

    def test_29_v1_1_alerts(self):
        self.assertEqual(len(self.v11_alerts), 29)

    def test_v1_and_v1_1_alert_ids_match(self):
        self.assertEqual(
            {item.alert_id for item in self.v1_alerts},
            {item.alert.alert_id for item in self.v11_alerts},
        )

    def test_v1_and_v1_1_rules_match(self):
        v1 = {item.alert_id: [match.rule_id for match in item.matched_rules] for item in self.v1_alerts}
        for item in self.v11_alerts:
            self.assertEqual(v1[item.alert.alert_id], [match.rule_id for match in item.alert.matched_rules])

    def test_v1_and_v1_1_risk_results_match(self):
        v1 = {item.alert.alert_id: item.risk_assessment for item in self.v1_scored}
        for item in self.v11_scored:
            expected = v1[item.alert.alert.alert_id]
            self.assertEqual(expected.total_score, item.risk_assessment.total_score)
            self.assertEqual(expected.risk_level, item.risk_assessment.risk_level)

    def test_no_full_command_or_decoded_payload_in_v1_1_jsonl(self):
        text = V11_ALERTS.read_text(encoding="utf-8") + V11_SCORED.read_text(encoding="utf-8")
        self.assertNotIn('"command_line":', text)
        self.assertNotIn('"decoded_text":', text)
        self.assertNotRegex(text, r"[A-Za-z0-9+/]{100,}={0,2}")

    def test_29_v1_1_assessments_and_reports(self):
        assessments = read_jsonl(V11_ASSESSMENTS)
        reports = list((PROJECT_ROOT / "data/reports/v1_1/alerts").glob("*.md"))
        self.assertEqual(len(assessments), 29)
        self.assertEqual(len(reports), 29)

    def test_semantic_knowledge_match(self):
        assessments = {item["alert_id"]: item for item in read_jsonl(V11_ASSESSMENTS)}
        credential = next(item for item in self.v11_alerts if "credential_dumping" in item.semantic_summary.behavior_tags)
        refs = [item["knowledge_id"] for item in assessments[str(credential.alert.alert_id)]["knowledge_references"]]
        self.assertEqual(refs[0], "KB-PS-CREDENTIAL-DUMP")

    def test_gold_file_is_offline_only_and_has_29_records(self):
        payload = json.loads(GOLD.read_text(encoding="utf-8"))
        self.assertTrue(payload["runtime_use_forbidden"])
        self.assertEqual(payload["record_count"], 29)
        runtime = "\n".join((PROJECT_ROOT / path).read_text(encoding="utf-8") for path in (
            "src/semantic_extractor.py", "src/pipeline_v1_1.py", "scripts/run_pipeline_v1_1.py",
        ))
        self.assertNotIn("semantic_gold", runtime)
        self.assertNotIn("v1_alert_review", runtime)

    @unittest.skipUnless(
        LOG.is_file(),
        "requires the optional Splunk Attack Data windows-sysmon.log integration fixture",
    )
    def test_changing_unused_review_copy_does_not_change_pipeline(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            review_copy = root / "review.csv"
            review_copy.write_bytes((PROJECT_ROOT / "data/review/v1_alert_review.csv").read_bytes())
            first_alerts, first_scored = root / "first.jsonl", root / "first_scored.jsonl"
            second_alerts, second_scored = root / "second.jsonl", root / "second_scored.jsonl"
            run_pipeline_v1_1(LOG, first_alerts, first_scored, RULES, SCORING)
            review_copy.write_text("human_label,changed\nlikely_benign,yes\n", encoding="utf-8")
            run_pipeline_v1_1(LOG, second_alerts, second_scored, RULES, SCORING)
            self.assertEqual(first_alerts.read_bytes(), second_alerts.read_bytes())
            self.assertEqual(first_scored.read_bytes(), second_scored.read_bytes())

    def test_temp_assessment_generation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            assessments, failures = generate_assessments_v1_1(
                V11_SCORED, root / "a.jsonl", KNOWLEDGE, root / "reports", root / "summary.md"
            )
            self.assertEqual(failures, [])
            self.assertEqual(len(assessments), 29)
            self.assertEqual(len(list((root / "reports").glob("*.md"))), 29)


class SemanticGoldMetricsTests(unittest.TestCase):
    def test_expected_gold_counts(self):
        payload = json.loads(GOLD.read_text(encoding="utf-8"))
        counts = {}
        for tag in (
            "credential_dumping", "domain_recon", "reverse_shell", "low_impact_test_marker",
            "wmi_parent_execution", "encoded_payload_unknown", "app_path_bypass",
            "registry_script_execution", "ntfs_ads_execution",
        ):
            counts[tag] = sum(tag in item["expected_behavior_tags"] for item in payload["records"])
        self.assertEqual(counts, {
            "credential_dumping": 3, "domain_recon": 3, "reverse_shell": 2,
            "low_impact_test_marker": 3, "wmi_parent_execution": 2,
            "encoded_payload_unknown": 2, "app_path_bypass": 3,
            "registry_script_execution": 3, "ntfs_ads_execution": 1,
        })


if __name__ == "__main__":
    unittest.main()

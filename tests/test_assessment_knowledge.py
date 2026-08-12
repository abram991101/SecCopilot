import copy
import json
import tempfile
import unittest
from pathlib import Path

import yaml

from scripts.generate_assessments import generate_assessments
from src.assessment_engine import BANNED_VERDICTS, RuleBasedAssessmentEngine
from src.assessment_versions import assessment_version_info
from src.context_extractor import extract_behavior_context
from src.knowledge_base import KnowledgeEntry, LocalKnowledgeBase
from src.report_generator import render_alert_report
from src.schemas import ScoredSecurityAlert


PROJECT_ROOT = Path(__file__).resolve().parents[1]
KNOWLEDGE_DIR = PROJECT_ROOT / "knowledge" / "entries"
SCORED_PATH = PROJECT_ROOT / "data" / "processed" / "v1_scored_alerts.jsonl"
REVIEW_PATH = PROJECT_ROOT / "data" / "review" / "v1_alert_review.csv"


def load_first_scored(summary=None, parent=None):
    payload = json.loads(SCORED_PATH.read_text(encoding="utf-8").splitlines()[0])
    if summary is not None:
        payload["alert"]["command_line_summary"] = summary
        for match in payload["alert"]["matched_rules"]:
            match["evidence"]["command_line_summary"] = summary
    if parent is not None:
        payload["alert"]["parent_process_name"] = parent
        for match in payload["alert"]["matched_rules"]:
            match["evidence"]["parent_process_name"] = parent
    return ScoredSecurityAlert.parse_obj(payload)


class KnowledgeBaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.knowledge = LocalKnowledgeBase.from_directory(KNOWLEDGE_DIR)

    def test_all_yaml_entries_validate(self):
        self.assertEqual(len(self.knowledge.entries), 11)
        self.assertTrue(all(entry.references for entry in self.knowledge.entries))

    def test_duplicate_knowledge_id_is_rejected(self):
        duplicated = [self.knowledge.entries[0]] * 8
        with self.assertRaisesRegex(ValueError, "duplicate knowledge_id"):
            LocalKnowledgeBase(duplicated)

    def test_rule_id_knowledge_match(self):
        scored = load_first_scored()
        context = extract_behavior_context(scored)
        references = self.knowledge.retrieve(scored, context)
        self.assertEqual(references[0].knowledge_id, "KB-PS-DOWNLOAD-EXECUTE")
        self.assertTrue(any("规则 ID 匹配" in reason for reason in references[0].match_reasons))

    def test_exact_behavior_tag_outranks_generic_rule_match(self):
        scored = load_first_scored("powershell Invoke-Mimikatz -DumpCreds")
        context = extract_behavior_context(scored)
        references = self.knowledge.retrieve(scored, context)
        self.assertEqual(references[0].knowledge_id, "KB-PS-CREDENTIAL-DUMP")

    def test_tfidf_ranking_is_stable(self):
        scored = load_first_scored("PowerShell WebClient DownloadString Invoke-Expression")
        context = extract_behavior_context(scored)
        first = [item.dict() for item in self.knowledge.retrieve(scored, context)]
        second = [item.dict() for item in self.knowledge.retrieve(scored, context)]
        self.assertEqual(first, second)


class ContextExtractionTests(unittest.TestCase):
    def test_mimikatz_context(self):
        context = extract_behavior_context(load_first_scored("Invoke-Mimikatz -DumpCreds"))
        self.assertIn("credential_dumping", context.behavior_tags)
        self.assertIn("Mimikatz", context.specific_tool_names)

    def test_sharphound_context(self):
        context = extract_behavior_context(load_first_scored("Remote download of SharpHound.ps1 into memory"))
        self.assertIn("domain_recon", context.behavior_tags)

    def test_tcpclient_requires_execution_semantics(self):
        weak = extract_behavior_context(load_first_scored("TCPClient documentation"))
        strong = extract_behavior_context(load_first_scored("TCPClient.GetStream(); stream.Read(); IEX"))
        self.assertNotIn("reverse_shell", weak.behavior_tags)
        self.assertIn("reverse_shell", strong.behavior_tags)

    def test_wmi_parent_context(self):
        context = extract_behavior_context(load_first_scored(parent="wmiprvse.exe"))
        self.assertIn("wmi_parent_execution", context.behavior_tags)
        self.assertNotIn("wmiprvse.exe", context.specific_tool_names)

    def test_encoded_payload_unknown(self):
        lines = SCORED_PATH.read_text(encoding="utf-8").splitlines()
        payload = next(json.loads(line) for line in lines if any(
            match["rule_id"] == "SC-PS-001" for match in json.loads(line)["alert"]["matched_rules"]
        ))
        context = extract_behavior_context(ScoredSecurityAlert.parse_obj(payload))
        self.assertIn("encoded_payload_unknown", context.behavior_tags)
        self.assertEqual(context.payload_visibility, "not_available")

    def test_low_impact_marker_requires_explicit_text(self):
        absent = extract_behavior_context(load_first_scored("test command"))
        present = extract_behavior_context(load_first_scored("Atomic Red Team low impact test marker"))
        self.assertNotIn("low_impact_test_marker", absent.behavior_tags)
        self.assertIn("low_impact_test_marker", present.behavior_tags)


class AssessmentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = RuleBasedAssessmentEngine.from_knowledge_directory(KNOWLEDGE_DIR)

    def test_uncertainties_are_generated(self):
        assessment = self.engine.assess(load_first_scored())
        self.assertTrue(assessment.uncertainties)
        self.assertTrue(any("业务" in item or "授权" in item for item in assessment.uncertainties))

    def test_facts_and_inferences_are_separated(self):
        assessment = self.engine.assess(load_first_scored("Invoke-Mimikatz -DumpCreds"))
        self.assertNotIn("credential_dumping", assessment.facts)
        self.assertIn("credential_dumping", assessment.behavior_context.behavior_tags)

    def test_investigation_steps_are_contextual_and_bounded(self):
        assessment = self.engine.assess(load_first_scored("TCPClient.GetStream(); stream.Read(); IEX"))
        self.assertGreaterEqual(len(assessment.investigation_steps), 3)
        self.assertLessEqual(len(assessment.investigation_steps), 6)
        self.assertTrue(any("网络" in item for item in assessment.investigation_steps))

    def test_prohibited_verdicts_are_absent(self):
        assessment = self.engine.assess(load_first_scored())
        text = assessment.json(ensure_ascii=False)
        self.assertTrue(all(phrase not in text for phrase in BANNED_VERDICTS))

    def test_human_review_fields_are_absent(self):
        assessment = self.engine.assess(load_first_scored())
        text = assessment.json(ensure_ascii=False)
        for field in ("human_label", "human_severity", "review_reason", "reviewer_notes", "review_status"):
            self.assertNotIn(field, text)

    def test_versions_are_complete(self):
        assessment = self.engine.assess(load_first_scored())
        expected = assessment_version_info()
        self.assertEqual(assessment.versions.dict(), {
            key: expected[key] for key in (
                "rule_set_version", "scoring_version", "knowledge_base_version",
                "assessment_schema_version", "report_template_version", "pipeline_version",
            )
        })

    def test_same_input_produces_same_assessment(self):
        scored = load_first_scored()
        self.assertEqual(self.engine.assess(scored).dict(), self.engine.assess(scored).dict())

    def test_report_does_not_contain_full_command(self):
        assessment = self.engine.assess(load_first_scored())
        report = render_alert_report(assessment)
        self.assertIn("sha256:", report)
        self.assertNotIn("powershell.exe -EncodedCommand", report)


class AssessmentPipelineTests(unittest.TestCase):
    def test_generates_one_assessment_and_report_per_alert(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            assessments, failures = generate_assessments(
                SCORED_PATH, root / "assessments.jsonl", KNOWLEDGE_DIR,
                root / "alerts", root / "summary.md",
            )
            report_count = len(list((root / "alerts").glob("*.md")))
            output_count = len((root / "assessments.jsonl").read_text(encoding="utf-8").splitlines())
        self.assertEqual(failures, [])
        self.assertEqual(len(assessments), 29)
        self.assertEqual(len({item.alert_id for item in assessments}), 29)
        self.assertEqual(output_count, 29)
        self.assertEqual(report_count, 29)

    def test_summary_report_is_generated(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            generate_assessments(
                SCORED_PATH, root / "a.jsonl", KNOWLEDGE_DIR, root / "alerts", root / "summary.md"
            )
            summary = (root / "summary.md").read_text(encoding="utf-8")
        self.assertIn("Splunk Attack Data", summary)
        self.assertIn("不是生产环境安全态势报告", summary)

    def test_changing_unused_review_copy_does_not_change_runtime_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first = root / "first.jsonl"
            second = root / "second.jsonl"
            review_copy = root / "review.csv"
            review_copy.write_bytes(REVIEW_PATH.read_bytes())
            generate_assessments(SCORED_PATH, first, KNOWLEDGE_DIR, root / "r1", root / "s1.md")
            review_copy.write_text("human_label,changed\nlikely_benign,yes\n", encoding="utf-8")
            generate_assessments(SCORED_PATH, second, KNOWLEDGE_DIR, root / "r2", root / "s2.md")
            self.assertEqual(first.read_bytes(), second.read_bytes())


if __name__ == "__main__":
    unittest.main()

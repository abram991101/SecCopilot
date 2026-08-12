import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

from src.risk_engine import RiskEngine
from src.schemas import ScoredSecurityAlert
from src.version import (
    ALERT_SCHEMA_VERSION,
    EVENT_SCHEMA_VERSION,
    PIPELINE_VERSION,
    RULE_SET_VERSION,
    SCORING_VERSION,
    version_info,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCORING_CONFIG = PROJECT_ROOT / "config" / "risk_scoring_v1.yml"


def match(rule_id, indicators):
    return SimpleNamespace(rule_id=rule_id, matched_indicators=indicators)


def alert(matches):
    return SimpleNamespace(alert_id=uuid4(), matched_rules=matches)


class RiskEngineTests(unittest.TestCase):
    def setUp(self):
        self.engine = RiskEngine(SCORING_CONFIG)

    def test_rule_base_scores(self):
        encoded = self.engine.assess(alert([match("SC-PS-001", ["encoded_command_short"])]))
        download = self.engine.assess(alert([match("SC-PS-004", ["iex"])]))
        self.assertEqual(encoded.base_rule_score, 55)
        self.assertEqual(download.base_rule_score, 45)

    def test_two_rules_use_highest_base_score(self):
        result = self.engine.assess(alert([
            match("SC-PS-001", ["encoded_command_short"]),
            match("SC-PS-004", ["iex"]),
        ]))
        self.assertEqual(result.base_rule_id, "SC-PS-001")
        self.assertEqual(result.base_rule_score, 55)

    def test_multi_rule_bonus(self):
        result = self.engine.assess(alert([
            match("SC-PS-001", ["encoded_command_short"]),
            match("SC-PS-004", ["iex"]),
        ]))
        self.assertEqual(result.multi_rule_bonus, 15)

    def test_additional_distinct_indicator_bonus(self):
        result = self.engine.assess(alert([match("SC-PS-004", ["iex", "download_string", "web_client"])]))
        self.assertEqual(result.indicator_count, 3)
        self.assertEqual(result.indicator_bonus, 4)

    def test_indicator_bonus_is_capped(self):
        indicators = ["indicator-%d" % value for value in range(9)]
        result = self.engine.assess(alert([match("SC-PS-004", indicators)]))
        self.assertEqual(result.indicator_bonus, 10)

    def test_total_score_is_capped_at_100(self):
        text = SCORING_CONFIG.read_text(encoding="utf-8").replace("SC-PS-001: 55", "SC-PS-001: 95")
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "scoring.yml"
            config.write_text(text, encoding="utf-8")
            engine = RiskEngine(config)
            result = engine.assess(alert([
                match("SC-PS-001", ["a", "b", "c", "d", "e", "f"]),
                match("SC-PS-004", ["g"]),
            ]))
        self.assertEqual(result.total_score, 100)

    def test_risk_level_boundaries(self):
        expected = {
            0: "low", 29: "low", 30: "medium", 49: "medium",
            50: "high", 69: "high", 70: "critical", 100: "critical",
        }
        self.assertEqual({score: self.engine.risk_level_for_score(score) for score in expected}, expected)

    def test_same_input_is_deterministic(self):
        source = alert([match("SC-PS-004", ["web_client", "iex", "iex"] )])
        first = self.engine.assess(source)
        second = self.engine.assess(source)
        self.assertEqual(first.dict(), second.dict())

    def test_alert_without_rules_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "without matched rules"):
            self.engine.assess(alert([]))

    def test_unknown_rule_id_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "unknown rule IDs"):
            self.engine.assess(alert([match("SC-UNKNOWN", ["x"])]))

    def test_version_information_has_one_central_value_set(self):
        self.assertEqual(version_info(), {
            "event_schema_version": EVENT_SCHEMA_VERSION,
            "alert_schema_version": ALERT_SCHEMA_VERSION,
            "rule_set_version": RULE_SET_VERSION,
            "scoring_version": SCORING_VERSION,
            "pipeline_version": PIPELINE_VERSION,
        })
        self.assertTrue(all(value == "1.0" for value in version_info().values()))

    def test_scored_alert_rejects_mismatched_alert_ids(self):
        from src.schemas import CandidateSecurityAlert, DetectionMatch
        source_alert = CandidateSecurityAlert(
            alert_id=uuid4(), alert_time="2021-03-01T00:00:00Z", title="review",
            source_event_id=uuid4(), computer="fixture", mitre_technique="T1059.001",
            command_line_summary="sha256:fixture;length:0",
            matched_rules=[DetectionMatch(
                rule_id="SC-PS-004", rule_name="download", rule_description="review",
                base_severity="medium", matched_indicators=["iex"], evidence={},
                false_positive_notes="legitimate administration",
            )], evidence={}, source_file="fixture.xml", source_record_index=1,
        )
        assessment = self.engine.assess(source_alert)
        assessment.alert_id = uuid4()
        with self.assertRaises(ValueError):
            ScoredSecurityAlert(alert=source_alert, risk_assessment=assessment)


if __name__ == "__main__":
    unittest.main()

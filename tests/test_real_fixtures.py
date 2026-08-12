import json
import tempfile
import unittest
from pathlib import Path

from src.pipeline import run_pipeline
from src.feature_extractor import extract_features
from src.sysmon_parser import iter_candidate_events


PROJECT_ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIR = PROJECT_ROOT / "tests" / "fixtures"
FIXTURE_LOG = FIXTURE_DIR / "sysmon_event_id_1_samples.xml"
EXPECTED_EVENTS = FIXTURE_DIR / "expected_events.json"
EXPECTED_ALERTS = FIXTURE_DIR / "expected_alerts.json"
RULES = PROJECT_ROOT / "config" / "selected_detection_rules.yml"


class RealFixtureTests(unittest.TestCase):
    def test_fixture_has_required_real_derived_categories(self):
        rows = json.loads(EXPECTED_EVENTS.read_text(encoding="utf-8"))
        categories = [row["category"] for row in rows]
        self.assertGreaterEqual(categories.count("encoded_only") + categories.count("both_rules"), 2)
        self.assertGreaterEqual(categories.count("download_only") + categories.count("both_rules"), 2)
        self.assertGreaterEqual(categories.count("unmatched_powershell"), 2)
        self.assertGreaterEqual(categories.count("unmatched_non_powershell"), 2)
        self.assertEqual(categories.count("optional_fields_removed_boundary"), 1)
        self.assertTrue(all(row["derived_from_real_log"] for row in rows))

    def test_fixture_normalized_events_match_gold_file(self):
        expected = json.loads(EXPECTED_EVENTS.read_text(encoding="utf-8"))
        actual = []
        for item in iter_candidate_events(FIXTURE_LOG):
            self.assertIsNone(item.error)
            actual.append(json.loads(extract_features(item.event).json()))
        self.assertEqual(actual, [row["event"] for row in expected])

    def test_fixture_alert_jsonl_matches_gold_file(self):
        expected = [row["alert"] for row in json.loads(EXPECTED_ALERTS.read_text(encoding="utf-8"))]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "alerts.jsonl"
            stats = run_pipeline(FIXTURE_LOG, output, RULES)
            actual = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(actual, expected)
        self.assertEqual(stats.unique_alert_count, len(expected))


if __name__ == "__main__":
    unittest.main()

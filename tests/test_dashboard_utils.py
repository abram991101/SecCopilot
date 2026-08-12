import tempfile
import unittest
from pathlib import Path

from src.dashboard_filters import (
    SORT_SCORE_DESC,
    SORT_TIME_ASC,
    filter_alert_rows,
)
from src.dashboard_utils import (
    RISK_LEVEL_ORDER,
    ordered_counts,
    read_safe_report,
    safe_mapping_for_display,
    safe_report_path,
    version_rows,
)
from src.v1_1_versions import v1_1_version_info


ALERT_A = "00000000-0000-4000-8000-000000000001"
ALERT_B = "00000000-0000-4000-8000-000000000002"
ROWS = [
    {
        "alert_id": ALERT_A,
        "alert_time": "2021-01-01T00:00:00+00:00",
        "computer": "host-a",
        "process_name": "powershell.exe",
        "parent_process_name": "cmd.exe",
        "matched_rule_ids": ["SC-PS-001", "SC-PS-004"],
        "behavior_tags": ["credential_dumping"],
        "semantic_confidence": "high",
        "system_risk_level": "critical",
        "system_risk_score": 72,
    },
    {
        "alert_id": ALERT_B,
        "alert_time": "2021-01-02T00:00:00+00:00",
        "computer": "host-b",
        "process_name": "powershell.exe",
        "parent_process_name": "wmiprvse.exe",
        "matched_rule_ids": ["SC-PS-001"],
        "behavior_tags": ["encoded_payload_unknown"],
        "semantic_confidence": "low",
        "system_risk_level": "high",
        "system_risk_score": 55,
    },
]


class DashboardFilterTests(unittest.TestCase):
    def test_risk_level_order_is_fixed(self):
        self.assertEqual(("critical", "high", "medium", "low"), RISK_LEVEL_ORDER)
        self.assertEqual(
            ["critical", "high", "medium", "low"],
            list(ordered_counts(["medium", "critical"])),
        )

    def test_risk_and_rule_filter(self):
        result = filter_alert_rows(ROWS, risk_levels=["critical"], rule_ids=["SC-PS-004"])
        self.assertEqual([ALERT_A], [row["alert_id"] for row in result])

    def test_multi_rule_filter(self):
        result = filter_alert_rows(ROWS, multi_rule_only=True)
        self.assertEqual([ALERT_A], [row["alert_id"] for row in result])

    def test_behavior_tag_filter(self):
        result = filter_alert_rows(ROWS, behavior_tags=["encoded_payload_unknown"])
        self.assertEqual([ALERT_B], [row["alert_id"] for row in result])

    def test_alert_id_search_is_case_insensitive(self):
        result = filter_alert_rows(ROWS, alert_search=ALERT_B.upper())
        self.assertEqual([ALERT_B], [row["alert_id"] for row in result])

    def test_sorting(self):
        self.assertEqual(ALERT_A, filter_alert_rows(ROWS, sort_mode=SORT_SCORE_DESC)[0]["alert_id"])
        self.assertEqual(ALERT_A, filter_alert_rows(ROWS, sort_mode=SORT_TIME_ASC)[0]["alert_id"])


class DashboardSafetyTests(unittest.TestCase):
    def test_safe_markdown_report_path(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            report = root / (ALERT_A + ".md")
            report.write_text("# safe", encoding="utf-8")
            self.assertEqual(report.resolve(), safe_report_path(root, ALERT_A))
            self.assertEqual("# safe", read_safe_report(root, ALERT_A))

    def test_report_path_traversal_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(ValueError):
                safe_report_path(Path(temporary), "../../data/review/v1_alert_review.csv")

    def test_sensitive_raw_fields_are_not_displayed(self):
        safe = safe_mapping_for_display({
            "computer": "host",
            "command_line": "secret",
            "decoded_payload": "secret",
            "raw_xml": "secret",
        })
        self.assertEqual({"computer": "host"}, safe)

    def test_v1_1_version_information(self):
        versions = v1_1_version_info()
        self.assertEqual("1.1", versions["alert_schema_version"])
        self.assertEqual("1.1", versions["pipeline_version"])
        self.assertEqual("1.0", versions["scoring_version"])
        self.assertEqual(9, len(version_rows(versions)))


if __name__ == "__main__":
    unittest.main()

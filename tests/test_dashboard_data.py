import csv
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from src.dashboard_data import (
    DashboardDataError,
    build_alert_rows,
    compare_alert_ids,
    ensure_unique_alert_ids,
    load_dashboard_data,
    read_csv_rows,
    read_jsonl,
)


ROOT = Path(__file__).resolve().parents[1]
PROTECTED = [
    ROOT / "data/processed/v1_alerts.jsonl",
    ROOT / "data/processed/v1_scored_alerts.jsonl",
    ROOT / "data/processed/v1_assessments.jsonl",
    ROOT / "data/processed/v1_1_alerts.jsonl",
    ROOT / "data/processed/v1_1_scored_alerts.jsonl",
    ROOT / "data/processed/v1_1_assessments.jsonl",
    ROOT / "data/review/v1_alert_review.csv",
]


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class DashboardDataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.before = {path: sha256(path) for path in PROTECTED}
        cls.bundle = load_dashboard_data(ROOT)

    @classmethod
    def tearDownClass(cls):
        after = {path: sha256(path) for path in PROTECTED}
        if cls.before != after:
            raise AssertionError("dashboard loading modified a protected artifact")

    def test_jsonl_data_loading(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "sample.jsonl"
            path.write_text('{"alert_id":"a"}\n{"alert_id":"b"}\n', encoding="utf-8")
            self.assertEqual(["a", "b"], [row["alert_id"] for row in read_jsonl(path)])

    def test_bad_jsonl_has_clear_line_error(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "bad.jsonl"
            path.write_text('{"ok":1}\nnot-json\n', encoding="utf-8")
            with self.assertRaisesRegex(DashboardDataError, "第 2 行"):
                read_jsonl(path)

    def test_gb18030_review_csv_loading(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "review.csv"
            text = "alert_id,review_reason\na,合法运维核验\n"
            path.write_bytes(text.encode("gb18030"))
            rows = read_csv_rows(path)
            self.assertEqual("合法运维核验", rows[0]["review_reason"])

    def test_duplicate_alert_id_is_rejected(self):
        rows = [{"alert_id": "a"}, {"alert_id": "a"}]
        with self.assertRaisesRegex(DashboardDataError, "重复 alert_id"):
            ensure_unique_alert_ids(rows, lambda item: item["alert_id"], "测试")

    def test_v1_and_v1_1_alert_ids_are_consistent(self):
        result = compare_alert_ids(self.bundle.v1_scored_alerts, self.bundle.v1_1_scored_alerts)
        self.assertEqual({"missing_in_v1_1": [], "additional_in_v1_1": []}, result)

    def test_real_dashboard_counts(self):
        self.assertEqual(29, len(self.bundle.v1_1_scored_alerts))
        self.assertEqual(29, len(self.bundle.v1_1_assessments))
        self.assertEqual(29, len(self.bundle.review_rows))
        self.assertEqual(29, len(self.bundle.report_ids))
        self.assertEqual([], self.bundle.errors)

    def test_missing_files_are_reported_without_crash(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = load_dashboard_data(Path(temporary))
            self.assertGreaterEqual(len(bundle.errors), 2)
            self.assertIn("缺少关键文件", bundle.errors[0])

    def test_loading_does_not_modify_sources(self):
        load_dashboard_data(ROOT)
        self.assertEqual(self.before, {path: sha256(path) for path in PROTECTED})

    def test_runtime_rows_do_not_contain_human_labels(self):
        rows = build_alert_rows(self.bundle)
        self.assertEqual(29, len(rows))
        for row in rows:
            self.assertNotIn("human_label", row)
            self.assertNotIn("human_severity", row)
            self.assertNotIn("review_reason", row)

    def test_dashboard_never_reads_raw_sysmon_log(self):
        source = (ROOT / "src/dashboard_data.py").read_text(encoding="utf-8").lower()
        self.assertNotIn("third_party", source)
        self.assertNotIn("windows-sysmon.log", source)
        self.assertNotIn("from .pipeline", source)
        self.assertNotIn("import subprocess", source)


class DashboardModuleImportTests(unittest.TestCase):
    def test_view_and_app_modules_import(self):
        import app
        import src.dashboard_views

        self.assertEqual(7, len(app.PAGES))

    def test_streamlit_app_smoke(self):
        from streamlit.testing.v1 import AppTest

        app_test = AppTest.from_file(str(ROOT / "app.py"), default_timeout=30)
        app_test.run()
        self.assertEqual([], list(app_test.exception))
        self.assertTrue(any(item.value == "SecCopilot 安全告警智能研判系统" for item in app_test.title))


if __name__ == "__main__":
    unittest.main()

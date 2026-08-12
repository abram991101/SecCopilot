import tempfile
import unittest
from pathlib import Path

from src.pipeline import run_pipeline


PROJECT_ROOT = Path(__file__).resolve().parents[1]
REAL_LOG = PROJECT_ROOT / "third_party" / "attack_data" / "datasets" / "attack_techniques" / "T1059.001" / "atomic_red_team" / "windows-sysmon.log"
RULES = PROJECT_ROOT / "config" / "selected_detection_rules.yml"


class FullRealLogPipelineTests(unittest.TestCase):
    @unittest.skipUnless(
        REAL_LOG.is_file(),
        "requires the optional Splunk Attack Data windows-sysmon.log integration fixture",
    )
    def test_complete_real_log_statistics(self):
        with tempfile.TemporaryDirectory() as directory:
            stats = run_pipeline(REAL_LOG, Path(directory) / "alerts.jsonl", RULES)
        self.assertEqual(stats.total_events_read, 21926)
        self.assertEqual(stats.event_id_1_count, 406)
        self.assertEqual(stats.converted_count, 406)
        self.assertEqual(stats.conversion_failed_count, 0)
        self.assertEqual(stats.powershell_process_count, 118)
        self.assertEqual(stats.remote_management_host_count, 1)
        self.assertEqual(stats.sc_ps_001_match_count, 7)
        self.assertEqual(stats.sc_ps_004_match_count, 25)
        self.assertEqual(stats.both_rules_match_count, 3)
        self.assertEqual(stats.unique_alert_count, 29)
        self.assertEqual(stats.non_powershell_keyword_events_filtered, 9)


if __name__ == "__main__":
    unittest.main()

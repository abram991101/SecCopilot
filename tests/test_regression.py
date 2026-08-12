import json
import tempfile
import unittest
from pathlib import Path

import yaml

from scripts.check_regression import compare_sections, main, run_regression_check


PROJECT_ROOT = Path(__file__).resolve().parents[1]
BASELINE = PROJECT_ROOT / "config" / "v1_regression_baseline.yml"
REAL_LOG = PROJECT_ROOT / "third_party" / "attack_data" / "datasets" / "attack_techniques" / "T1059.001" / "atomic_red_team" / "windows-sysmon.log"
RULES = PROJECT_ROOT / "config" / "selected_detection_rules.yml"
RISK_DISTRIBUTION = PROJECT_ROOT / "data" / "profiles" / "v1_risk_distribution.json"


class RegressionTests(unittest.TestCase):
    @unittest.skipUnless(
        REAL_LOG.is_file(),
        "requires the optional Splunk Attack Data windows-sysmon.log integration fixture",
    )
    def test_current_detection_and_risk_baseline_passes(self):
        result = run_regression_check(BASELINE, REAL_LOG, RULES, RISK_DISTRIBUTION)
        self.assertTrue(result["passed"])
        self.assertEqual(result["differences"], [])

    def test_baseline_difference_is_reported_as_failure(self):
        expected = {
            "detection": {"unique_alerts": 29},
            "risk_distribution": {"maximum_score": 72},
        }
        actual = {
            "detection": {"unique_alerts": 30},
            "risk_distribution": {"maximum_score": 71},
        }
        differences = compare_sections(expected, actual)
        self.assertEqual(len(differences), 2)
        self.assertEqual(differences[0]["expected"], 29)
        self.assertEqual(differences[0]["actual"], 30)

    def test_baseline_matches_saved_distribution(self):
        baseline = yaml.safe_load(BASELINE.read_text(encoding="utf-8"))
        risk = json.loads(RISK_DISTRIBUTION.read_text(encoding="utf-8"))["statistics"]
        for metric, expected in baseline["risk_distribution"].items():
            self.assertEqual(risk[metric], expected)

    @unittest.skipUnless(
        REAL_LOG.is_file(),
        "requires the optional Splunk Attack Data windows-sysmon.log integration fixture",
    )
    def test_changed_baseline_returns_nonzero(self):
        changed = BASELINE.read_text(encoding="utf-8").replace("unique_alerts: 29", "unique_alerts: 30")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "changed.yml"
            path.write_text(changed, encoding="utf-8")
            exit_code = main(["--baseline", str(path)])
        self.assertEqual(exit_code, 1)


if __name__ == "__main__":
    unittest.main()

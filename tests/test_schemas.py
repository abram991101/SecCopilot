import unittest
from uuid import uuid4

try:
    from pydantic.v1 import ValidationError
except ImportError:
    from pydantic import ValidationError

from src.schemas import CandidateSecurityEvent


def valid_core():
    return {
        "internal_event_id": str(uuid4()),
        "timestamp": "2021-03-01T00:00:00Z",
        "computer": "host-a",
        "event_id": 1,
        "event_type": "process_create",
        "source_type": "XmlWinEventLog",
        "dataset_id": "splunk_attack_data_t1059_001_atomic_red_team_windows_sysmon",
        "mitre_technique": "T1059.001",
        "original_file_name": "windows-sysmon.log",
        "original_record_index": 1,
    }


class CandidateSchemaTests(unittest.TestCase):
    def test_core_only_allows_optional_fields_to_be_missing(self):
        model = CandidateSecurityEvent(**valid_core())
        self.assertIsNone(model.process_guid)
        self.assertEqual(model.event_id, 1)

    def test_valid_event_id_1_fields_and_braced_guids(self):
        values = valid_core()
        values.update({
            "system_event_process_id": 1936,
            "account_sid": "S-1-5-18",
            "process_guid": "{11111111-1111-1111-1111-111111111111}",
            "process_id": 4328,
            "process_image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "process_name": "powershell.exe",
            "command_line": "powershell.exe -NoProfile",
            "command_line_length": len("powershell.exe -NoProfile"),
            "file_hashes": {"SHA256": "a" * 64},
        })
        model = CandidateSecurityEvent(**values)
        self.assertEqual(str(model.process_guid), "11111111-1111-1111-1111-111111111111")

    def test_wrong_integer_type_is_rejected(self):
        values = valid_core()
        values["process_id"] = "not-an-integer"
        with self.assertRaises(ValidationError):
            CandidateSecurityEvent(**values)

    def test_invalid_time_is_rejected(self):
        values = valid_core()
        values["timestamp"] = "not-a-time"
        with self.assertRaises(ValidationError):
            CandidateSecurityEvent(**values)

    def test_timestamp_without_timezone_is_rejected(self):
        values = valid_core()
        values["timestamp"] = "2021-03-01T00:00:00"
        with self.assertRaises(ValidationError):
            CandidateSecurityEvent(**values)

    def test_invalid_guid_is_rejected(self):
        values = valid_core()
        values["process_guid"] = "not-a-guid"
        with self.assertRaises(ValidationError):
            CandidateSecurityEvent(**values)

    def test_unsupported_event_id_is_rejected(self):
        values = valid_core()
        values["event_id"] = 3
        with self.assertRaises(ValidationError):
            CandidateSecurityEvent(**values)

    def test_extra_alert_or_risk_field_is_rejected(self):
        values = valid_core()
        values["risk_score"] = 90
        with self.assertRaises(ValidationError):
            CandidateSecurityEvent(**values)

    def test_inconsistent_command_length_is_rejected(self):
        values = valid_core()
        values.update({"command_line": "abc", "command_line_length": 99})
        with self.assertRaises(ValidationError):
            CandidateSecurityEvent(**values)


if __name__ == "__main__":
    unittest.main()

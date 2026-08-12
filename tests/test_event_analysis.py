import sys
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

from analyze_event_fields import (  # noqa: E402
    analyze_event_id_1,
    analyze_record_stream,
    build_field_semantics,
    classify_powershell_process,
    extract_process_name,
    match_command_features,
)
from profile_dataset import xml_event_to_flat  # noqa: E402


def event(event_id="1", image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", command="powershell.exe -NoProfile"):
    return {
        "System.EventID": event_id,
        "System.Provider.@Name": "Microsoft-Windows-Sysmon",
        "System.Computer": "host-a",
        "System.TimeCreated.@SystemTime": "2021-03-01T00:00:00Z",
        "System.Execution.@ProcessID": "100",
        "System.Security.@UserID": "S-1-5-18",
        "EventData.UtcTime": "2021-03-01 00:00:00.000",
        "EventData.User": r"DOMAIN\alice",
        "EventData.ProcessGuid": "{11111111-1111-1111-1111-111111111111}",
        "EventData.ProcessId": "200",
        "EventData.Image": image,
        "EventData.CommandLine": command,
        "EventData.ParentImage": r"C:\Windows\explorer.exe",
    }


class EventAnalysisTests(unittest.TestCase):
    def test_xml_field_path_extraction(self):
        root = ET.fromstring("<Event><System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>1</EventID></System><EventData><Data Name='CommandLine'>x</Data></EventData></Event>")
        flat = xml_event_to_flat(root)
        self.assertEqual(flat["System.Provider.@Name"], "Microsoft-Windows-Sysmon")
        self.assertEqual(flat["EventData.CommandLine"], "x")

    def test_groups_field_coverage_by_event_id(self):
        matrix, _ = analyze_record_stream([(1, event("1"), None), (2, event("1", command=""), None), (3, event("3"), None)])
        command = next(item for item in matrix["event_ids"]["1"]["fields"] if item["field"] == "EventData.CommandLine")
        self.assertEqual(matrix["event_ids"]["1"]["event_count"], 2)
        self.assertEqual(command["coverage_ratio"], 1.0)
        self.assertEqual(command["nonempty_ratio"], 0.5)

    def test_event_id_1_field_recognition(self):
        matrix, records = analyze_record_stream([(1, event(), None)])
        result = analyze_event_id_1(records["1"], matrix)
        fields = {item["name"]: item for item in result["focus_field_coverage"]}
        self.assertEqual(fields["CommandLine"]["coverage_ratio"], 1.0)
        self.assertEqual(result["event_count"], 1)

    def test_extract_process_name_from_full_path(self):
        self.assertEqual(extract_process_name(r"C:\Program Files\PowerShell\7\PwSh.ExE"), "pwsh.exe")

    def test_powershell_process_name_is_case_insensitive(self):
        self.assertEqual(classify_powershell_process(r"C:\X\PoWeRsHeLl.ExE"), "powershell.exe")
        self.assertEqual(classify_powershell_process(r"C:\X\pwsh.EXE"), "pwsh.exe")
        self.assertEqual(classify_powershell_process(r"C:\X\PowerShell_ISE.EXE"), "other_powershell_host")
        self.assertEqual(classify_powershell_process(r"C:\X\wsmprovhost.exe"), "not_powershell")
        self.assertEqual(classify_powershell_process(r"C:\X\splunk-powershell.exe"), "not_powershell")

    def test_non_powershell_command_mention_does_not_change_image_classification(self):
        self.assertEqual(classify_powershell_process(r"C:\Windows\cmd.exe"), "not_powershell")
        matrix, records = analyze_record_stream([(1, event(image=r"C:\Windows\cmd.exe", command="echo powershell"), None)])
        stats = analyze_event_id_1(records["1"], matrix)
        self.assertEqual(stats["powershell_processes"]["total"], 0)

    def test_command_feature_matching_is_case_insensitive(self):
        matched = match_command_features("PoWeRsHeLl -EnCoDeDcOmMaNd AAA -WINDOWSTYLE hidden")
        self.assertIn("encoded_command", matched)
        self.assertIn("hidden_window", matched)

    def test_short_parameter_boundaries(self):
        self.assertIn("encoded_command", match_command_features("powershell -enc AAA"))
        self.assertNotIn("encoded_command", match_command_features("tool -encryption value"))
        self.assertIn("download_or_memory", match_command_features("powershell iwr https://example.invalid"))
        self.assertNotIn("download_or_memory", match_command_features("C:\\tools\\iwr-helper.exe"))
        self.assertNotIn("download_or_memory", match_command_features("C:\\tools\\iex-helper.exe"))

    def test_field_semantics_mapping(self):
        matrix, _ = analyze_record_stream([(1, event(), None)])
        semantics = {item["raw_field_path"]: item for item in build_field_semantics(matrix)}
        self.assertEqual(semantics["System.Execution.@ProcessID"]["chinese_name"], "事件记录进程 PID")
        self.assertEqual(semantics["EventData.ProcessId"]["chinese_name"], "行为进程 PID")
        self.assertTrue(semantics["System.TimeCreated.@SystemTime"]["included_in_v1_schema"])


if __name__ == "__main__":
    unittest.main()

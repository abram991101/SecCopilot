import json
import sys
import tempfile
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

from profile_dataset import is_lfs_pointer, profile_file, read_metadata  # noqa: E402


class ProfileDatasetTests(unittest.TestCase):
    def test_detects_git_lfs_pointer(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.log"
            path.write_text(
                "version https://git-lfs.github.com/spec/v1\n"
                "oid sha256:" + "a" * 64 + "\n"
                "size 12345\n",
                encoding="ascii",
            )
            self.assertTrue(is_lfs_pointer(path))

    def test_reads_yaml_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "metadata.yml"
            path.write_text(
                "description: test metadata\n"
                "mitre_technique:\n  - T1059.001\n"
                "datasets:\n  - name: sample\n    path: /sample.log\n",
                encoding="utf-8",
            )
            metadata = read_metadata(path)
            self.assertEqual(metadata["mitre_technique"], ["T1059.001"])
            self.assertEqual(metadata["datasets"][0]["name"], "sample")

    def test_profiles_small_xml_log(self):
        event = (
            "<Event><System><Provider Name='Test'/><EventID>1</EventID>"
            "<Computer>host-a</Computer></System><EventData>"
            "<Data Name='User'>alice</Data></EventData></Event>\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.log"
            path.write_text(event + event.replace("<EventID>1", "<EventID>2"), encoding="utf-8")
            result = profile_file(path)
            self.assertEqual(result["detected_format"], "xml")
            self.assertEqual(result["record_count"], 2)
            self.assertEqual(result["parsed_records"], 2)
            self.assertEqual(result["event_type_distribution"], {"1": 1, "2": 1})

    def test_profiles_multiline_xml_event_as_one_record(self):
        event = (
            "<Event><System><EventID>1</EventID></System><EventData>\n"
            "<Data Name='CommandLine'>line one\nline two</Data>\n"
            "</EventData></Event>\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "multiline.log"
            path.write_text(event, encoding="utf-8")
            result = profile_file(path)
            self.assertEqual(result["record_count"], 1)
            self.assertEqual(result["parsed_records"], 1)
            self.assertEqual(result["failed_records"], 0)

    def test_bad_json_line_does_not_abort(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.jsonl"
            path.write_text(
                json.dumps({"event_id": 1, "user": "alice"}) + "\n"
                "{not valid json}\n"
                + json.dumps({"event_id": 2, "user": "bob"}) + "\n",
                encoding="utf-8",
            )
            result = profile_file(path)
            self.assertEqual(result["record_count"], 3)
            self.assertEqual(result["parsed_records"], 2)
            self.assertEqual(result["failed_records"], 1)
            self.assertEqual(result["event_type_distribution"], {"1": 1, "2": 1})


if __name__ == "__main__":
    unittest.main()

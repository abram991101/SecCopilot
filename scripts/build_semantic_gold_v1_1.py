#!/usr/bin/env python3
"""Offline-only builder for the V1.1 semantic gold set from final human review."""

import argparse
import json
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src.review_analysis import categorize_behavior, read_review_csv, split_values  # noqa: E402


DEFAULT_REVIEW = PROJECT_ROOT / "data/review/v1_alert_review.csv"
DEFAULT_OUTPUT = PROJECT_ROOT / "data/evaluation/v1_1_semantic_gold.json"


CATEGORY_TAGS = {
    "credential_dump_mimikatz": ["credential_dumping"],
    "domain_recon_sharphound": ["domain_recon"],
    "reverse_shell_channel": ["reverse_shell"],
    "app_path_bypass": ["app_path_bypass"],
    "registry_script_execution": ["registry_script_execution"],
    "ntfs_alternate_data_stream": ["ntfs_ads_execution"],
    "wmi_encoded_execution": ["wmi_parent_execution"],
    "atomic_marker_encoded_iex": ["low_impact_test_marker"],
    "encoded_payload_unknown": ["encoded_payload_unknown"],
}

CATEGORY_TOOLS = {
    "credential_dump_mimikatz": ["mimikatz"],
    "domain_recon_sharphound": ["sharphound"],
}


def build_gold(review_path, output_path):
    rows, encoding, decoding_errors = read_review_csv(review_path)
    records = []
    for row in rows:
        category = categorize_behavior(row)
        rule_ids = set(split_values(row.get("matched_rule_ids")))
        indicators = set(split_values(row.get("matched_indicators")))
        tags = []
        if "SC-PS-001" in rule_ids:
            tags.append("encoded_command")
        if "SC-PS-004" in rule_ids:
            tags.extend(["download_execute", "memory_execution"])
        tags.extend(CATEGORY_TAGS.get(category, []))
        records.append({
            "alert_id": row["alert_id"],
            "source_record_index": int(row["source_record_index"]),
            "expected_behavior_tags": list(dict.fromkeys(tags)),
            "expected_tool_indicators": CATEGORY_TOOLS.get(category, []),
            "expected_execution_indicators": sorted(indicators),
            "evaluation_notes": "最终人工复核离线类别：%s；仅用于评估，禁止运行时读取。" % category,
        })
    payload = {
        "gold_version": "1.0",
        "scope": "Splunk Attack Data T1059.001 的29条V1告警；不是生产准确率基准。",
        "source": "最终人工复核 data/review/v1_alert_review.csv，仅离线使用。",
        "runtime_use_forbidden": True,
        "source_encoding": encoding,
        "decoding_fallback_used": bool(decoding_errors),
        "record_count": len(records),
        "records": records,
    }
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return payload


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--review", type=Path, default=DEFAULT_REVIEW)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)
    payload = build_gold(args.review, args.output)
    print(json.dumps({"records": payload["record_count"], "output": str(args.output)}, ensure_ascii=False))
    return 0 if payload["record_count"] == 29 else 1


if __name__ == "__main__":
    raise SystemExit(main())

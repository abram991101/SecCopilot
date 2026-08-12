"""Offline V1/V1.1 semantic comparison; never imported by runtime pipelines."""

import csv
import json
import re
from collections import Counter
from pathlib import Path

from .assessment_engine import BANNED_VERDICTS


FOCUS_TAGS = [
    "credential_dumping",
    "domain_recon",
    "reverse_shell",
    "app_path_bypass",
    "registry_script_execution",
    "ntfs_ads_execution",
    "wmi_parent_execution",
    "low_impact_test_marker",
    "encoded_payload_unknown",
]

KNOWLEDGE_BY_TAG = {
    "credential_dumping": "KB-PS-CREDENTIAL-DUMP",
    "domain_recon": "KB-PS-DOMAIN-RECON",
    "reverse_shell": "KB-PS-REVERSE-SHELL",
    "app_path_bypass": "KB-PS-APP-PATH-BYPASS",
    "registry_script_execution": "KB-PS-REGISTRY-EXECUTION",
    "ntfs_ads_execution": "KB-PS-NTFS-ADS",
    "wmi_parent_execution": "KB-PS-WMI-PARENT",
    "low_impact_test_marker": "KB-PS-LOW-IMPACT-MARKER",
    "encoded_payload_unknown": "KB-PS-ENCODED-CONTEXT-LIMIT",
}

STEP_KEYWORDS = {
    "credential_dumping": ("凭据", "账户"),
    "domain_recon": ("域",),
    "reverse_shell": ("网络", "连接"),
    "app_path_bypass": ("绕过", "路径"),
    "registry_script_execution": ("注册表", "键值"),
    "ntfs_ads_execution": ("备用数据流",),
    "wmi_parent_execution": ("WMI",),
    "low_impact_test_marker": ("测试工单", "测试"),
    "encoded_payload_unknown": ("完整 PowerShell", "编码载荷"),
}


def read_jsonl(path):
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


def _rules(alert):
    return [match["rule_id"] for match in alert["matched_rules"]]


def _knowledge_ids(assessment):
    return [item["knowledge_id"] for item in assessment["knowledge_references"]]


def evaluate_semantic_v1_1(
    gold,
    v1_alerts,
    v11_alerts,
    v1_scored,
    v11_scored,
    v1_assessments,
    v11_assessments,
    reports_directory,
    runtime_source_paths,
):
    gold_by_id = {item["alert_id"]: item for item in gold["records"]}
    v1_by_id = {item["alert_id"]: item for item in v1_alerts}
    v11_by_id = {item["alert"]["alert_id"]: item for item in v11_alerts}
    s1_by_id = {item["alert"]["alert_id"]: item for item in v1_scored}
    s11_by_id = {item["alert"]["alert"]["alert_id"]: item for item in v11_scored}
    a1_by_id = {item["alert_id"]: item for item in v1_assessments}
    a11_by_id = {item["alert_id"]: item for item in v11_assessments}
    all_ids_equal = set(v1_by_id) == set(v11_by_id) == set(gold_by_id)

    rule_differences = []
    risk_differences = []
    rows = []
    for alert_id in sorted(gold_by_id):
        expected = set(gold_by_id[alert_id]["expected_behavior_tags"])
        expected_tools = set(gold_by_id[alert_id]["expected_tool_indicators"])
        summary = v11_by_id.get(alert_id, {}).get("semantic_summary", {})
        actual = set(summary.get("behavior_tags", []))
        actual_tools = set(summary.get("tool_indicators", []))
        if alert_id in v1_by_id and alert_id in v11_by_id:
            if _rules(v1_by_id[alert_id]) != _rules(v11_by_id[alert_id]["alert"]):
                rule_differences.append(alert_id)
        if alert_id in s1_by_id and alert_id in s11_by_id:
            first = s1_by_id[alert_id]["risk_assessment"]
            second = s11_by_id[alert_id]["risk_assessment"]
            if (first["total_score"], first["risk_level"]) != (second["total_score"], second["risk_level"]):
                risk_differences.append(alert_id)
        rows.append({
            "alert_id": alert_id,
            "source_record_index": gold_by_id[alert_id]["source_record_index"],
            "expected_behavior_tags": sorted(expected),
            "actual_behavior_tags": sorted(actual),
            "correct_behavior_tags": sorted(expected & actual),
            "missing_behavior_tags": sorted(expected - actual),
            "unexpected_behavior_tags": sorted(actual - expected),
            "expected_tool_indicators": sorted(expected_tools),
            "actual_tool_indicators": sorted(actual_tools),
            "missing_tool_indicators": sorted(expected_tools - actual_tools),
            "unexpected_tool_indicators": sorted(actual_tools - expected_tools),
        })

    tag_metrics = {}
    for tag in FOCUS_TAGS:
        expected_ids = {item["alert_id"] for item in gold["records"] if tag in item["expected_behavior_tags"]}
        actual_ids = {
            alert_id for alert_id, item in v11_by_id.items()
            if tag in item["semantic_summary"]["behavior_tags"]
        }
        tag_metrics[tag] = {
            "expected_count": len(expected_ids),
            "actual_count": len(actual_ids),
            "correct_count": len(expected_ids & actual_ids),
            "missed_count": len(expected_ids - actual_ids),
            "unexpected_count": len(actual_ids - expected_ids),
        }

    tool_metrics = {}
    for tool in ("mimikatz", "sharphound"):
        expected_ids = {item["alert_id"] for item in gold["records"] if tool in item["expected_tool_indicators"]}
        actual_ids = {
            alert_id for alert_id, item in v11_by_id.items()
            if tool in item["semantic_summary"]["tool_indicators"]
        }
        tool_metrics[tool] = {
            "expected_count": len(expected_ids),
            "actual_count": len(actual_ids),
            "correct_count": len(expected_ids & actual_ids),
            "missed_count": len(expected_ids - actual_ids),
            "unexpected_count": len(actual_ids - expected_ids),
        }

    knowledge_comparison = {}
    knowledge_rows = []
    for tag, knowledge_id in KNOWLEDGE_BY_TAG.items():
        expected_ids = {item["alert_id"] for item in gold["records"] if tag in item["expected_behavior_tags"]}
        values = {
            "knowledge_id": knowledge_id,
            "gold_expected": len(expected_ids),
            "v1_top1": sum(
                bool(a1_by_id.get(alert_id, {}).get("knowledge_references"))
                and _knowledge_ids(a1_by_id[alert_id])[0] == knowledge_id
                for alert_id in expected_ids
            ),
            "v1_top3": sum(
                knowledge_id in _knowledge_ids(a1_by_id.get(alert_id, {"knowledge_references": []}))
                for alert_id in expected_ids
            ),
            "v1_1_top1": sum(
                bool(a11_by_id.get(alert_id, {}).get("knowledge_references"))
                and _knowledge_ids(a11_by_id[alert_id])[0] == knowledge_id
                for alert_id in expected_ids
            ),
            "v1_1_top3": sum(
                knowledge_id in _knowledge_ids(a11_by_id.get(alert_id, {"knowledge_references": []}))
                for alert_id in expected_ids
            ),
        }
        knowledge_comparison[tag] = values
        knowledge_rows.append({"behavior_tag": tag, **values})

    confidence_v1 = Counter(item["confidence"] for item in v1_assessments)
    confidence_v11 = Counter(item["confidence"] for item in v11_assessments)

    report_paths = sorted(Path(reports_directory).glob("*.md"))
    report_text = "\n".join(path.read_text(encoding="utf-8") for path in report_paths)
    assessment_text = "\n".join(json.dumps(item, ensure_ascii=False) for item in v11_assessments)
    prohibited = {phrase: report_text.count(phrase) + assessment_text.count(phrase) for phrase in BANNED_VERDICTS}
    prohibited = {key: value for key, value in prohibited.items() if value}
    human_terms = ("human_label", "human_severity", "review_reason", "reviewer_notes", "likely_true_positive", "likely_benign")
    human_leaks = {term: report_text.count(term) + assessment_text.count(term) for term in human_terms}
    human_leaks = {key: value for key, value in human_leaks.items() if value}
    long_base64_tokens = re.findall(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{80,}={0,2}(?![A-Za-z0-9+/])", report_text + assessment_text)
    unsafe_command_fields = sum(
        key in {"command_line", "parent_command_line", "decoded_payload", "decoded_text"}
        for item in v11_alerts + v11_assessments
        for key in _recursive_keys(item)
    )
    runtime_sources = "\n".join(Path(path).read_text(encoding="utf-8") for path in runtime_source_paths)
    runtime_forbidden_references = [
        term for term in ("v1_alert_review", "semantic_gold", "human_label", "review_reason")
        if term in runtime_sources
    ]

    specific_step_failures = []
    for alert_id, assessment in a11_by_id.items():
        tags = set(assessment["behavior_context"]["behavior_tags"])
        step_text = " ".join(assessment["investigation_steps"])
        for tag in tags.intersection(STEP_KEYWORDS):
            if not any(keyword in step_text for keyword in STEP_KEYWORDS[tag]):
                specific_step_failures.append({"alert_id": alert_id, "behavior_tag": tag})

    decode_status = Counter(
        item["semantic_summary"]["decode_status"] for item in v11_by_id.values()
    )
    decoded_success = sum(
        item["semantic_summary"]["decoded_payload_available"] for item in v11_by_id.values()
    )
    risk_levels = Counter(item["risk_assessment"]["risk_level"] for item in v11_scored)
    scores = [item["risk_assessment"]["total_score"] for item in v11_scored]

    return {
        "scope_statement": "基于29条 Splunk Attack Data 测试告警的离线语义覆盖评估，不是生产准确率。",
        "gold_record_count": len(gold["records"]),
        "v1_1_alert_count": len(v11_alerts),
        "v1_1_scored_alert_count": len(v11_scored),
        "v1_1_assessment_count": len(v11_assessments),
        "v1_1_report_count": len(report_paths),
        "v1_invariants": {
            "alert_ids_equal": all_ids_equal,
            "rule_difference_count": len(rule_differences),
            "rule_difference_alert_ids": rule_differences,
            "risk_difference_count": len(risk_differences),
            "risk_difference_alert_ids": risk_differences,
            "risk_distribution": dict(sorted(risk_levels.items())),
            "minimum_score": min(scores) if scores else None,
            "maximum_score": max(scores) if scores else None,
        },
        "behavior_tag_metrics": tag_metrics,
        "tool_metrics": tool_metrics,
        "decode_metrics": {
            "attempted_count": sum(status != "not_present" for status in decode_status.elements()),
            "success_count": decoded_success,
            "failure_count": sum(
                count for status, count in decode_status.items()
                if status not in {"not_present", "success_utf16le", "success_utf8", "payload_too_large", "decoded_too_large"}
            ),
            "too_large_count": decode_status["payload_too_large"] + decode_status["decoded_too_large"],
            "status_distribution": dict(sorted(decode_status.items())),
            "payload_executed": False,
            "full_payload_persisted": False,
        },
        "knowledge_retrieval_comparison": knowledge_comparison,
        "confidence_comparison": {
            "v1": {level: confidence_v1[level] for level in ("low", "medium", "high")},
            "v1_1": {level: confidence_v11[level] for level in ("low", "medium", "high")},
        },
        "report_quality": {
            "reports_generated": len(report_paths),
            "behavior_specific_step_failures": specific_step_failures,
            "prohibited_verdict_occurrences": prohibited,
            "human_review_leakage_occurrences": human_leaks,
            "long_base64_token_count": len(long_base64_tokens),
            "unsafe_command_or_payload_field_count": unsafe_command_fields,
            "runtime_forbidden_references": runtime_forbidden_references,
        },
        "per_alert_comparison": rows,
        "knowledge_statistics_rows": knowledge_rows,
    }


def _recursive_keys(value):
    keys = []
    if isinstance(value, dict):
        for key, item in value.items():
            keys.append(key)
            keys.extend(_recursive_keys(item))
    elif isinstance(value, list):
        for item in value:
            keys.extend(_recursive_keys(item))
    return keys


def write_semantic_evaluation(metrics, metrics_path, comparison_path, knowledge_path, document_path):
    Path(metrics_path).parent.mkdir(parents=True, exist_ok=True)
    Path(metrics_path).write_text(json.dumps(metrics, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    with Path(comparison_path).open("w", encoding="utf-8-sig", newline="") as handle:
        fields = [
            "alert_id", "source_record_index", "expected_behavior_tags", "actual_behavior_tags",
            "correct_behavior_tags", "missing_behavior_tags", "unexpected_behavior_tags",
            "expected_tool_indicators", "actual_tool_indicators", "missing_tool_indicators",
            "unexpected_tool_indicators",
        ]
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for row in metrics["per_alert_comparison"]:
            writer.writerow({key: ";".join(value) if isinstance(value, list) else value for key, value in row.items()})

    with Path(knowledge_path).open("w", encoding="utf-8-sig", newline="") as handle:
        fields = ["behavior_tag", "knowledge_id", "gold_expected", "v1_top1", "v1_top3", "v1_1_top1", "v1_1_top3"]
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(metrics["knowledge_statistics_rows"])

    tag_lines = "\n".join(
        "- `%s`：期望 %d，实际 %d，正确 %d，漏识别 %d，非预期 %d。"
        % (
            tag, values["expected_count"], values["actual_count"], values["correct_count"],
            values["missed_count"], values["unexpected_count"],
        )
        for tag, values in metrics["behavior_tag_metrics"].items()
    )
    knowledge_lines = "\n".join(
        "- `%s`：V1 Top1/Top3 = %d/%d；V1.1 Top1/Top3 = %d/%d；期望 %d。"
        % (
            tag, values["v1_top1"], values["v1_top3"], values["v1_1_top1"],
            values["v1_1_top3"], values["gold_expected"],
        )
        for tag, values in metrics["knowledge_retrieval_comparison"].items()
    )
    document = """# V1.1 安全语义摘要离线评估

> 本评估基于 Splunk Attack Data 攻击测试样本和最终人工复核黄金标签，仅用于离线覆盖观察，不是生产环境准确率。

## V1 冻结基线

- 告警 ID 完全一致：{ids_equal}
- 规则差异：{rule_diff}
- 风险差异：{risk_diff}
- V1.1 风险分布：{risk_distribution}
- 风险范围：{minimum}–{maximum}

## 行为标签覆盖

{tag_lines}

## 工具识别

- Mimikatz：{mimikatz}
- SharpHound：{sharphound}

## 安全解码

- 尝试：{attempted}
- 成功：{success}
- 失败：{failed}
- 超限：{too_large}
- 状态：{decode_status}
- 未执行载荷，未保存完整解码文本。

## 知识检索变化

{knowledge_lines}

## 研判置信度

- V1：{confidence_v1}
- V1.1：{confidence_v11}

## 报告与隔离检查

- 报告：{reports}/29
- 行为特定排查步骤缺失：{step_failures}
- 禁止性确定结论：{banned}
- 人工字段泄漏：{human_leaks}
- 长 Base64 载荷：{base64_leaks}
- 不安全命令/载荷字段：{unsafe_fields}
- 运行时引用人工 CSV 或黄金集：{runtime_refs}

## 结论

V1.1 在不改变规则和评分的前提下，把原始命令仍在内存时可确认的行为语义转换为结构化摘要。黄金标签只参与本评估，不参与运行时推断。
""".format(
        ids_equal=metrics["v1_invariants"]["alert_ids_equal"],
        rule_diff=metrics["v1_invariants"]["rule_difference_count"],
        risk_diff=metrics["v1_invariants"]["risk_difference_count"],
        risk_distribution=metrics["v1_invariants"]["risk_distribution"],
        minimum=metrics["v1_invariants"]["minimum_score"],
        maximum=metrics["v1_invariants"]["maximum_score"],
        tag_lines=tag_lines,
        mimikatz=metrics["tool_metrics"]["mimikatz"],
        sharphound=metrics["tool_metrics"]["sharphound"],
        attempted=metrics["decode_metrics"]["attempted_count"],
        success=metrics["decode_metrics"]["success_count"],
        failed=metrics["decode_metrics"]["failure_count"],
        too_large=metrics["decode_metrics"]["too_large_count"],
        decode_status=metrics["decode_metrics"]["status_distribution"],
        knowledge_lines=knowledge_lines,
        confidence_v1=metrics["confidence_comparison"]["v1"],
        confidence_v11=metrics["confidence_comparison"]["v1_1"],
        reports=metrics["report_quality"]["reports_generated"],
        step_failures=len(metrics["report_quality"]["behavior_specific_step_failures"]),
        banned=sum(metrics["report_quality"]["prohibited_verdict_occurrences"].values()),
        human_leaks=sum(metrics["report_quality"]["human_review_leakage_occurrences"].values()),
        base64_leaks=metrics["report_quality"]["long_base64_token_count"],
        unsafe_fields=metrics["report_quality"]["unsafe_command_or_payload_field_count"],
        runtime_refs=metrics["report_quality"]["runtime_forbidden_references"],
    )
    Path(document_path).parent.mkdir(parents=True, exist_ok=True)
    Path(document_path).write_text(document, encoding="utf-8")

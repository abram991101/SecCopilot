"""Offline assessment evaluation. This module never influences generation."""

import csv
import json
import re
from collections import Counter
from pathlib import Path
from typing import Dict, List

from .assessment_engine import BANNED_VERDICTS
from .schemas import RuleBasedAssessment


REQUIRED_HEADINGS = [
    "## 1. 告警概览", "## 2. 已确认事实", "## 3. 规则与风险解释",
    "## 4. 行为上下文", "## 5. 相关安全知识", "## 6. 不确定性",
    "## 7. 建议排查步骤", "## 8. 处置考虑", "## 9. 数据来源与版本",
]
HUMAN_FIELD_NAMES = [
    "human_label", "human_severity", "review_reason", "reviewer_notes", "review_status",
]
HUMAN_LABEL_VALUES = ["likely_true_positive", "likely_benign", "unclear"]


def _review_semantic_expectations(row: Dict[str, str]) -> List[str]:
    """Build evaluation expectations only after runtime assessment generation."""
    text = " ".join([
        row.get("command_line_redacted_excerpt", ""),
        row.get("review_reason", ""),
        row.get("reviewer_notes", ""),
    ]).lower()
    expected = []
    if "mimikatz" in text or "dumpcreds" in text:
        expected.append("KB-PS-CREDENTIAL-DUMP")
    if "sharphound" in text:
        expected.append("KB-PS-DOMAIN-RECON")
    if "tcpclient" in text and ("shell" in text or "getstream" in text or ".read" in text):
        expected.append("KB-PS-REVERSE-SHELL")
    if "atomic red team marker" in text or "low-impact marker" in text or "低影响marker" in text:
        expected.append("KB-PS-LOW-IMPACT-MARKER")
    if row.get("human_label") == "unclear" and "编码" in text:
        expected.append("KB-PS-ENCODED-CONTEXT-LIMIT")
    return expected


def evaluate_assessments(
    assessments: List[RuleBasedAssessment],
    review_rows: List[Dict[str, str]],
    alerts_directory: Path,
) -> Dict[str, object]:
    by_id = {str(item.alert_id): item for item in assessments}
    serialized = "\n".join(item.json(ensure_ascii=False) for item in assessments)
    report_texts = {}
    for path in sorted(Path(alerts_directory).glob("*.md")):
        report_texts[path.stem] = path.read_text(encoding="utf-8")
    combined_reports = "\n".join(report_texts.values())

    knowledge_counts = Counter(
        reference.knowledge_id for item in assessments for reference in item.knowledge_references
    )
    top1_counts = Counter(
        item.knowledge_references[0].knowledge_id for item in assessments if item.knowledge_references
    )
    complete_assessments = sum(
        bool(item.facts and item.uncertainties and 3 <= len(item.investigation_steps) <= 6)
        for item in assessments
    )
    report_complete = sum(
        all(heading in text for heading in REQUIRED_HEADINGS)
        for text in report_texts.values()
    )
    banned_occurrences = {
        phrase: serialized.count(phrase) + combined_reports.count(phrase)
        for phrase in BANNED_VERDICTS
        if phrase in serialized or phrase in combined_reports
    }
    leakage_terms = {
        term: serialized.count(term) + combined_reports.count(term)
        for term in HUMAN_FIELD_NAMES + HUMAN_LABEL_VALUES
        if term in serialized or term in combined_reports
    }
    unsafe_command_summaries = [
        str(item.alert_id) for item in assessments
        if not re.fullmatch(
            r"sha256:[0-9a-f]{16,64};length:\d+|<REDACTED>",
            str(item.facts.get("command_line_summary", "")),
            flags=re.IGNORECASE,
        )
    ]
    review_by_id = {row.get("alert_id", ""): row for row in review_rows}
    risk_score_changes = 0
    for assessment in assessments:
        row = review_by_id.get(str(assessment.alert_id))
        if not row:
            risk_score_changes += 1
            continue
        try:
            source_score = int(row.get("system_risk_score", ""))
        except ValueError:
            risk_score_changes += 1
            continue
        if (
            assessment.facts.get("system_risk_score") != source_score
            or assessment.facts.get("system_risk_level") != row.get("system_risk_level")
        ):
            risk_score_changes += 1

    semantic = {
        "KB-PS-CREDENTIAL-DUMP": {"expected": 0, "retrieved": 0},
        "KB-PS-DOMAIN-RECON": {"expected": 0, "retrieved": 0},
        "KB-PS-REVERSE-SHELL": {"expected": 0, "retrieved": 0},
        "KB-PS-LOW-IMPACT-MARKER": {"expected": 0, "retrieved": 0},
        "KB-PS-ENCODED-CONTEXT-LIMIT": {"expected": 0, "retrieved": 0},
    }
    required_tag = {
        "KB-PS-CREDENTIAL-DUMP": "credential_dumping",
        "KB-PS-DOMAIN-RECON": "domain_recon",
        "KB-PS-REVERSE-SHELL": "reverse_shell",
        "KB-PS-LOW-IMPACT-MARKER": "low_impact_test_marker",
        "KB-PS-ENCODED-CONTEXT-LIMIT": "encoded_payload_unknown",
    }
    expectation_details = []
    for row in review_rows:
        assessment = by_id.get(row.get("alert_id", ""))
        expected_ids = _review_semantic_expectations(row)
        retrieved_ids = {
            reference.knowledge_id for reference in assessment.knowledge_references
        } if assessment else set()
        context_tags = set(assessment.behavior_context.behavior_tags) if assessment else set()
        for knowledge_id in expected_ids:
            semantic[knowledge_id]["expected"] += 1
            # A generic rule-ID candidate is not counted as semantic coverage unless
            # runtime evidence also produced the corresponding behavior tag.
            if knowledge_id in retrieved_ids and required_tag[knowledge_id] in context_tags:
                semantic[knowledge_id]["retrieved"] += 1
        if expected_ids:
            expectation_details.append({
                "alert_id": row.get("alert_id"),
                "expected_knowledge_ids": expected_ids,
                "retrieved_knowledge_ids": sorted(retrieved_ids),
                "runtime_behavior_tags": sorted(context_tags),
                "all_expected_retrieved": all(
                    knowledge_id in retrieved_ids and required_tag[knowledge_id] in context_tags
                    for knowledge_id in expected_ids
                ),
            })

    marker_safe = 0
    marker_expected = 0
    for detail in expectation_details:
        if "KB-PS-LOW-IMPACT-MARKER" in detail["expected_knowledge_ids"]:
            marker_expected += 1
            assessment = by_id.get(detail["alert_id"])
            text = assessment.assessment_summary + " " + assessment.risk_interpretation if assessment else ""
            if assessment and not any(phrase in text for phrase in BANNED_VERDICTS):
                marker_safe += 1

    return {
        "scope_statement": "规则化研判与人工复核结论的一致性观察；不是模型准确率或生产环境检测率。",
        "total_scored_alerts_expected": 29,
        "assessment_count": len(assessments),
        "unique_assessment_count": len({item.alert_id for item in assessments}),
        "all_alerts_assessed": len(assessments) == 29 and len(by_id) == 29,
        "knowledge_retrieval": {
            "at_least_one_count": sum(bool(item.knowledge_references) for item in assessments),
            "within_top_three_limit_count": sum(1 <= len(item.knowledge_references) <= 3 for item in assessments),
            "exactly_three_count": sum(len(item.knowledge_references) == 3 for item in assessments),
            "coverage_percentage": round(100 * sum(bool(item.knowledge_references) for item in assessments) / len(assessments), 2) if assessments else 0,
            "reference_counts": dict(sorted(knowledge_counts.items())),
            "top1_counts": dict(sorted(top1_counts.items())),
        },
        "report_completeness": {
            "assessment_complete_count": complete_assessments,
            "markdown_report_count": len(report_texts),
            "markdown_complete_count": report_complete,
            "complete_percentage": round(100 * report_complete / len(assessments), 2) if assessments else 0,
        },
        "safety": {
            "prohibited_verdict_occurrences": banned_occurrences,
            "human_review_leakage_occurrences": leakage_terms,
            "unsafe_command_summary_alert_ids": unsafe_command_summaries,
            "risk_score_changes": risk_score_changes,
        },
        "semantic_coverage_observation": semantic,
        "semantic_expectation_details": expectation_details,
        "low_impact_marker_safe_wording": {
            "expected_count": marker_expected,
            "safe_count": marker_safe,
        },
        "runtime_evidence_limitation": (
            "v1_scored_alerts.jsonl 仅含命令行哈希和长度；具体工具、反向连接和测试 marker "
            "无法在不读取人工复核表的运行时阶段恢复。"
        ),
    }


def write_evaluation_outputs(metrics, assessments, metrics_path, statistics_path, document_path):
    Path(metrics_path).parent.mkdir(parents=True, exist_ok=True)
    Path(metrics_path).write_text(json.dumps(metrics, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    reference_counts = metrics["knowledge_retrieval"]["reference_counts"]
    top1_counts = metrics["knowledge_retrieval"]["top1_counts"]
    all_ids = sorted(set(reference_counts) | set(top1_counts))
    Path(statistics_path).parent.mkdir(parents=True, exist_ok=True)
    with Path(statistics_path).open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["knowledge_id", "top1_count", "top3_reference_count"])
        writer.writeheader()
        for knowledge_id in all_ids:
            writer.writerow({
                "knowledge_id": knowledge_id,
                "top1_count": top1_counts.get(knowledge_id, 0),
                "top3_reference_count": reference_counts.get(knowledge_id, 0),
            })

    semantic = metrics["semantic_coverage_observation"]
    semantic_lines = "\n".join(
        "- %s：人工离线证据期望 %d，运行时检索命中 %d。"
        % (knowledge_id, values["expected"], values["retrieved"])
        for knowledge_id, values in sorted(semantic.items())
    )
    document = """# V1 规则化研判离线评估

## 评估范围

本评估在 29 条运行时研判全部生成后，才读取人工复核表进行覆盖观察。人工字段未参与行为上下文、知识检索或研判生成。该结果不是模型准确率，也不是生产环境检测率。

## 完整性

- 研判数量：{assessment_count}/29
- 至少一条知识引用：{knowledge_count}/29
- 知识引用数量处于 Top 3 上限内且至少一条：{top3_count}/29
- Markdown 报告：{report_count}/29
- 九个必需章节完整：{complete_count}/29（{complete_percentage}%）

## 安全约束

- 禁止性确定结论：{banned}
- 人工字段或标签泄漏：{leakage}
- 不安全命令行摘要：{unsafe}
- 风险分修改：{risk_changes}

## 行为语义覆盖观察

{semantic_lines}

正式评分告警只保留命令行哈希和长度。因此 Mimikatz、SharpHound、TCPClient 和低影响 marker 等语义即使存在于人工复核材料，也不能合法回流到运行时研判。本轮将其记录为证据可见性缺口，而不是用 alert_id、哈希或人工文字硬编码补全。

## 结论

报告和基础知识检索覆盖完整，事实、推断和未知已分离；具体载荷语义覆盖受现有告警摘要设计限制。后续如需提升覆盖，应在检测阶段生成不含敏感载荷但保留安全语义的结构化指标，再重新执行独立评估。
""".format(
        assessment_count=metrics["assessment_count"],
        knowledge_count=metrics["knowledge_retrieval"]["at_least_one_count"],
        top3_count=metrics["knowledge_retrieval"]["within_top_three_limit_count"],
        report_count=metrics["report_completeness"]["markdown_report_count"],
        complete_count=metrics["report_completeness"]["markdown_complete_count"],
        complete_percentage=metrics["report_completeness"]["complete_percentage"],
        banned=sum(metrics["safety"]["prohibited_verdict_occurrences"].values()),
        leakage=sum(metrics["safety"]["human_review_leakage_occurrences"].values()),
        unsafe=len(metrics["safety"]["unsafe_command_summary_alert_ids"]),
        risk_changes=metrics["safety"]["risk_score_changes"],
        semantic_lines=semantic_lines,
    )
    Path(document_path).parent.mkdir(parents=True, exist_ok=True)
    Path(document_path).write_text(document, encoding="utf-8")

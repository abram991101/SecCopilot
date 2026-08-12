"""Markdown rendering for rule-based assessments."""

from collections import Counter
from pathlib import Path
from typing import Iterable, List

from .schemas import RuleBasedAssessment, RuleBasedAssessmentV11


def _bullet(values: Iterable[str]) -> str:
    return "\n".join("- %s" % value for value in values)


def render_alert_report(assessment: RuleBasedAssessment) -> str:
    facts = assessment.facts
    rule_ids = facts.get("matched_rule_ids", [])
    indicators = facts.get("matched_indicators", [])
    context = assessment.behavior_context
    knowledge = "\n".join(
        "- **%s**（%s，检索分 %.3f）：%s\n  - 命中原因：%s"
        % (
            item.title,
            item.knowledge_id,
            item.retrieval_score,
            item.summary,
            "；".join(item.match_reasons),
        )
        for item in assessment.knowledge_references
    )
    versions = assessment.versions
    return """# 告警研判报告

## 1. 告警概览

- 告警 ID：{alert_id}
- 时间：{alert_time}
- 主机：{computer}
- 系统风险：{risk_score}（{risk_level}）
- 状态：{status}

## 2. 已确认事实

- 账户：{account}
- 进程：{process}
- 进程路径：{image}
- 父进程：{parent}
- 命中规则：{rules}
- 命中指标：{indicators}
- 命令追溯摘要：{command_summary}
- 源记录：{source_file} / #{record_index}

## 3. 规则与风险解释

{risk_interpretation}

## 4. 行为上下文

- 行为标签：{tags}
- 载荷可见性：{visibility}
- 上下文置信度：{confidence}
- 提取依据：
{context_reasons}

## 5. 相关安全知识

{knowledge}

## 6. 不确定性

{uncertainties}

## 7. 建议排查步骤

{investigation_steps}

## 8. 处置考虑

{response_considerations}

## 9. 数据来源与版本

- 数据来源：Splunk Attack Data，T1059.001 PowerShell 测试样本
- rule_set_version：{rule_version}
- scoring_version：{scoring_version}
- knowledge_base_version：{knowledge_version}
- assessment_schema_version：{assessment_version}
- report_template_version：{report_version}
- pipeline_version：{pipeline_version}

> 本报告由确定性规则模板生成，仅用于人工复核；不包含人工标签，也不执行自动处置。
""".format(
        alert_id=assessment.alert_id,
        alert_time=facts.get("alert_time"),
        computer=facts.get("computer") or "未知",
        risk_score=facts.get("system_risk_score"),
        risk_level=facts.get("system_risk_level"),
        status=assessment.status,
        account=facts.get("account_name") or "未知",
        process=facts.get("process_name") or "未知",
        image=facts.get("process_image") or "未知",
        parent=facts.get("parent_process_name") or "未知",
        rules="、".join(rule_ids),
        indicators="、".join(indicators),
        command_summary=facts.get("command_line_summary") or "不可用",
        source_file=facts.get("source_file"),
        record_index=facts.get("source_record_index"),
        risk_interpretation=assessment.risk_interpretation,
        tags="、".join(context.behavior_tags),
        visibility=context.payload_visibility,
        confidence=assessment.confidence,
        context_reasons=_bullet(context.context_reasons),
        knowledge=knowledge,
        uncertainties=_bullet(assessment.uncertainties),
        investigation_steps="\n".join(
            "%d. %s" % (index, value)
            for index, value in enumerate(assessment.investigation_steps, 1)
        ),
        response_considerations=_bullet(assessment.response_considerations),
        rule_version=versions.rule_set_version,
        scoring_version=versions.scoring_version,
        knowledge_version=versions.knowledge_base_version,
        assessment_version=versions.assessment_schema_version,
        report_version=versions.report_template_version,
        pipeline_version=versions.pipeline_version,
    )


def render_summary_report(assessments: List[RuleBasedAssessment]) -> str:
    risk_counts = Counter(item.facts.get("system_risk_level") for item in assessments)
    rule_counts = Counter(
        rule for item in assessments for rule in item.facts.get("matched_rule_ids", [])
    )
    tag_counts = Counter(
        tag for item in assessments for tag in item.behavior_context.behavior_tags
    )
    knowledge_counts = Counter(
        reference.knowledge_id for item in assessments for reference in item.knowledge_references
    )
    high_priority = [
        item for item in assessments
        if item.facts.get("system_risk_level") in ("high", "critical")
    ]
    insufficient = [
        item for item in assessments
        if item.confidence == "low" or "encoded_payload_unknown" in item.behavior_context.behavior_tags
    ]

    def counter_lines(counter):
        return _bullet("%s：%d" % pair for pair in sorted(counter.items(), key=lambda pair: str(pair[0])))

    return """# SecCopilot V1 规则化研判汇总

> 本报告基于 Splunk Attack Data 攻击测试样本，不是生产环境安全态势报告。

## 告警总数

{total}

## 风险等级分布

{risk}

## 规则分布

{rules}

## 行为标签分布

{tags}

## 知识条目引用分布

{knowledge}

## 高优先级告警摘要

- high/critical 告警数量：{high_count}
- 告警 ID：{high_ids}

## 证据不足告警摘要

- 低上下文置信度或编码载荷未知：{insufficient_count}
- 告警 ID：{insufficient_ids}

## 当前限制

- 运行时告警仅保留命令行哈希和长度，无法从当前 29 条输出识别具体工具或载荷语义。
- 缺少生产环境正常行为基线、真实资产重要性、网络和后续进程上下文。
- 系统风险等级仅表示人工处置优先级。

## 后续人工复核重点

- 在授权流程中核验完整命令、父进程、启动账户和脚本来源。
- 检查相邻时间的网络、文件、注册表和后续进程事件。
- 核验合法运维、软件部署或安全测试工单。
""".format(
        total=len(assessments),
        risk=counter_lines(risk_counts),
        rules=counter_lines(rule_counts),
        tags=counter_lines(tag_counts),
        knowledge=counter_lines(knowledge_counts),
        high_count=len(high_priority),
        high_ids="、".join(str(item.alert_id) for item in high_priority) or "无",
        insufficient_count=len(insufficient),
        insufficient_ids="、".join(str(item.alert_id) for item in insufficient) or "无",
    )


def write_reports(
    assessments: List[RuleBasedAssessment],
    alerts_directory: Path,
    summary_path: Path,
) -> None:
    alerts_directory.mkdir(parents=True, exist_ok=True)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    for assessment in assessments:
        name = "%s.md" % assessment.alert_id
        (alerts_directory / name).write_text(render_alert_report(assessment), encoding="utf-8")
    summary_path.write_text(render_summary_report(assessments), encoding="utf-8")


def render_alert_report_v1_1(assessment: RuleBasedAssessmentV11) -> str:
    report = render_alert_report(assessment)
    semantic_line = "- semantic_summary_version：%s\n" % assessment.versions.semantic_summary_version
    return report.replace(
        "- pipeline_version：%s\n" % assessment.versions.pipeline_version,
        "- pipeline_version：%s\n%s" % (assessment.versions.pipeline_version, semantic_line),
    )


def render_summary_report_v1_1(assessments: List[RuleBasedAssessmentV11]) -> str:
    risk_counts = Counter(item.facts.get("system_risk_level") for item in assessments)
    rule_counts = Counter(
        rule for item in assessments for rule in item.facts.get("matched_rule_ids", [])
    )
    tag_counts = Counter(
        tag for item in assessments for tag in item.behavior_context.behavior_tags
    )
    knowledge_counts = Counter(
        reference.knowledge_id for item in assessments for reference in item.knowledge_references
    )
    confidence_counts = Counter(item.confidence for item in assessments)

    def counter_lines(counter):
        return _bullet("%s：%d" % pair for pair in sorted(counter.items()))

    return """# SecCopilot V1.1 结构化语义研判汇总

> 本报告基于 Splunk Attack Data 攻击测试样本，不是生产环境安全态势报告。

## 告警总数

{total}

## 风险等级分布

{risk}

## 规则分布

{rules}

## 结构化行为标签分布

{tags}

## 研判置信度分布

{confidence}

## 知识条目引用分布

{knowledge}

## V1.1 数据保护

- 完整命令行未进入告警、研判或报告。
- 解码载荷只在内存中用于确定性分析，仅保留长度和 SHA-256。
- 人工标签和复核理由不参与运行时生成。
- 新语义不参与风险评分，风险等级仍表示人工调查优先级。

## 当前限制

- 缺少生产正常行为基线、真实资产重要性和跨事件结果上下文。
- 行为标签表示字符串及组合证据，不证明对应行为执行成功。
""".format(
        total=len(assessments),
        risk=counter_lines(risk_counts),
        rules=counter_lines(rule_counts),
        tags=counter_lines(tag_counts),
        confidence=counter_lines(confidence_counts),
        knowledge=counter_lines(knowledge_counts),
    )


def write_reports_v1_1(assessments, alerts_directory, summary_path):
    alerts_directory = Path(alerts_directory)
    summary_path = Path(summary_path)
    alerts_directory.mkdir(parents=True, exist_ok=True)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    for assessment in assessments:
        (alerts_directory / ("%s.md" % assessment.alert_id)).write_text(
            render_alert_report_v1_1(assessment), encoding="utf-8"
        )
    summary_path.write_text(render_summary_report_v1_1(assessments), encoding="utf-8")

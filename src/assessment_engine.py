"""Deterministic Chinese assessment templates for scored V1 alerts."""

from pathlib import Path
from typing import Dict, List
from uuid import NAMESPACE_URL, uuid5

from .assessment_versions import ASSESSMENT_SCHEMA_VERSION
from .context_extractor import extract_behavior_context, extract_behavior_context_v1_1
from .knowledge_base import LocalKnowledgeBase
from .schemas import (
    AssessmentVersions,
    AssessmentVersionsV11,
    RuleBasedAssessment,
    RuleBasedAssessmentV11,
    ScoredSecurityAlert,
    ScoredSecurityAlertV11,
)
from .v1_1_versions import PIPELINE_VERSION_V11


BANNED_VERDICTS = (
    "确认遭到攻击",
    "攻击已经成功",
    "主机已失陷",
    "凭据已经泄露",
    "攻击者已经控制系统",
)


class RuleBasedAssessmentEngine:
    def __init__(self, knowledge_base: LocalKnowledgeBase):
        self.knowledge_base = knowledge_base

    @classmethod
    def from_knowledge_directory(cls, directory: Path) -> "RuleBasedAssessmentEngine":
        return cls(LocalKnowledgeBase.from_directory(directory))

    @staticmethod
    def _facts(scored: ScoredSecurityAlert) -> Dict[str, object]:
        alert = scored.alert
        return {
            "alert_time": alert.alert_time.isoformat(),
            "computer": alert.computer,
            "account_name": alert.account_name,
            "process_name": alert.process_name,
            "process_image": alert.process_image,
            "parent_process_name": alert.parent_process_name,
            "mitre_technique": alert.mitre_technique,
            "matched_rule_ids": [match.rule_id for match in alert.matched_rules],
            "matched_indicators": list(dict.fromkeys(
                indicator for match in alert.matched_rules for indicator in match.matched_indicators
            )),
            "system_risk_score": scored.risk_assessment.total_score,
            "system_risk_level": scored.risk_assessment.risk_level,
            "source_file": alert.source_file,
            "source_record_index": alert.source_record_index,
            "command_line_summary": alert.command_line_summary,
        }

    @staticmethod
    def _investigation_steps(context) -> List[str]:
        steps: List[str] = []
        tags = set(context.behavior_tags)
        if "encoded_payload_unknown" in tags:
            steps.append("在授权取证流程中获取完整 PowerShell 命令并核验编码载荷来源。")
        elif "encoded_command" in tags:
            steps.append("核验 PowerShell 编码参数对应脚本内容及其授权来源。")
        if "download_execute" in tags:
            steps.append("核验下载来源、相关文件哈希、数字签名和软件部署记录。")
        if "credential_dumping" in tags:
            steps.append("核验相关账户在相邻时间的使用记录和凭据访问证据。")
        if "domain_recon" in tags:
            steps.append("核验域信息采集范围、输出文件及授权安全评估工单。")
        if "reverse_shell" in tags:
            steps.append("检查同一时间窗口的网络连接、目标地址和后续命令活动。")
        if "app_path_bypass" in tags:
            steps.append("核验应用路径绕过调用、目标程序路径及相关测试授权。")
        if "registry_modification" in tags or "registry_script_execution" in tags:
            steps.append("检查同一主机相邻时间的 Sysmon 注册表事件和具体键值。")
        if "ntfs_ads_execution" in tags:
            steps.append("核验涉及的文件、备用数据流、哈希及其创建来源。")
        if "wmi_parent_execution" in tags:
            steps.append("核验 WMI 调用账户、来源主机及对应远程管理工单。")
        if "low_impact_test_marker" in tags:
            steps.append("核验测试工单、执行人员、时间窗口和目标范围。")
        steps.extend([
            "核验父进程、启动账户与脚本来源是否符合已批准的运维或测试活动。",
            "检查同一主机相邻时间的进程、网络、文件和注册表事件。",
            "保留告警、源记录索引和相关日志，供人工复核与后续取证。",
        ])
        return list(dict.fromkeys(steps))[:6]

    @staticmethod
    def _response_considerations(context) -> List[str]:
        tags = set(context.behavior_tags)
        items = ["如确认未经授权，提升该告警的人工调查优先级并保留相关日志证据。"]
        if "credential_dumping" in tags:
            items.append("如后续证据支持凭据风险，考虑重置相关凭据并检查账户使用情况。")
        if "reverse_shell" in tags or "download_execute" in tags:
            items.append("在完成业务影响评估后，再考虑隔离主机或限制相关脚本执行。")
        else:
            items.append("如后续证据支持恶意行为，再评估限制执行或隔离主机的必要性。")
        return items

    def assess(self, scored: ScoredSecurityAlert) -> RuleBasedAssessment:
        context = extract_behavior_context(scored)
        references = self.knowledge_base.retrieve(scored, context, top_k=3)
        alert = scored.alert
        rules = "、".join(match.rule_id for match in alert.matched_rules)
        tags = "、".join(context.specific_behavior_names or context.behavior_tags)
        risk = scored.risk_assessment
        missing = "；".join(context.uncertainties[:3])
        risk_interpretation = (
            "该告警命中 %s，系统按 scoring_version %s 计算为 %d 分（%s）。"
            "规则和指标用于确定人工调查优先级，不代表行为结果。当前主要缺失信息：%s。"
            % (rules, risk.scoring_version, risk.total_score, risk.risk_level, missing)
        )
        summary = (
            "该告警显示出%s。现有证据与%s行为特征一致。"
            "建议优先核验父进程、启动账户、脚本来源及相邻时间事件。"
            "当前证据不足以判断行为是否得到授权或是否造成实际影响。"
            % (tags or "PowerShell 可疑命令", rules)
        )
        for phrase in BANNED_VERDICTS:
            if phrase in risk_interpretation or phrase in summary:
                raise ValueError("assessment contains a prohibited deterministic verdict")
        assessment_id = uuid5(
            NAMESPACE_URL,
            "seccopilot:assessment:%s:%s" % (alert.alert_id, ASSESSMENT_SCHEMA_VERSION),
        )
        return RuleBasedAssessment(
            assessment_id=assessment_id,
            alert_id=alert.alert_id,
            assessment_time=alert.alert_time,
            facts=self._facts(scored),
            behavior_context=context,
            risk_interpretation=risk_interpretation,
            knowledge_references=references,
            assessment_summary=summary,
            uncertainties=context.uncertainties,
            investigation_steps=self._investigation_steps(context),
            response_considerations=self._response_considerations(context),
            confidence=context.context_confidence,
            status="needs_review",
            versions=AssessmentVersions(),
        )

    @staticmethod
    def _facts_v1_1(scored: ScoredSecurityAlertV11) -> Dict[str, object]:
        alert = scored.alert.alert
        facts = RuleBasedAssessmentEngine._facts(
            type("V1CompatibleScored", (), {
                "alert": alert,
                "risk_assessment": scored.risk_assessment,
            })()
        )
        semantic = scored.alert.semantic_summary
        facts.update({
            "tool_indicators": list(semantic.tool_indicators),
            "semantic_behavior_tags": list(semantic.behavior_tags),
            "semantic_technique_indicators": list(semantic.technique_indicators),
            "semantic_execution_indicators": list(semantic.execution_indicators),
            "payload_visibility": semantic.payload_visibility,
            "decoded_payload_available": semantic.decoded_payload_available,
            "decoded_payload_length": semantic.decoded_payload_length,
            "decoded_payload_sha256": semantic.decoded_payload_sha256,
        })
        return facts

    def assess_v1_1(self, scored: ScoredSecurityAlertV11) -> RuleBasedAssessmentV11:
        context = extract_behavior_context_v1_1(scored)
        references = self.knowledge_base.retrieve(scored, context, top_k=3)
        alert = scored.alert.alert
        rules = "、".join(match.rule_id for match in alert.matched_rules)
        tags = "、".join(context.specific_behavior_names or context.behavior_tags)
        risk = scored.risk_assessment
        missing = "；".join(context.uncertainties[:3])
        risk_interpretation = (
            "该告警命中 %s，系统风险仍由 scoring_version %s 计算为 %d 分（%s）。"
            "V1.1 语义摘要只增强调查上下文，不参与加减分。当前主要缺失信息：%s。"
            % (rules, risk.scoring_version, risk.total_score, risk.risk_level, missing)
        )
        summary = (
            "该告警显示出%s。现有结构化证据与上述行为特征一致。"
            "建议优先核验脚本来源、启动主体及相邻事件。"
            "当前证据不足以判断行为是否得到授权或是否造成实际影响。"
            % (tags or "PowerShell 可疑命令")
        )
        for phrase in BANNED_VERDICTS:
            if phrase in risk_interpretation or phrase in summary:
                raise ValueError("assessment contains a prohibited deterministic verdict")
        assessment_id = uuid5(
            NAMESPACE_URL,
            "seccopilot:assessment:%s:%s:%s"
            % (alert.alert_id, ASSESSMENT_SCHEMA_VERSION, PIPELINE_VERSION_V11),
        )
        return RuleBasedAssessmentV11(
            assessment_id=assessment_id,
            alert_id=alert.alert_id,
            assessment_time=alert.alert_time,
            facts=self._facts_v1_1(scored),
            behavior_context=context,
            risk_interpretation=risk_interpretation,
            knowledge_references=references,
            assessment_summary=summary,
            uncertainties=context.uncertainties,
            investigation_steps=self._investigation_steps(context),
            response_considerations=self._response_considerations(context),
            confidence=context.context_confidence,
            status="needs_review",
            versions=AssessmentVersionsV11(),
        )

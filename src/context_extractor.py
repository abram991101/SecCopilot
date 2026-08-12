"""Deterministic behavior context derived only from scored alert evidence."""

import re
from typing import Iterable, List

from .schemas import BehaviorContext, ScoredSecurityAlert, ScoredSecurityAlertV11


HASH_ONLY_RE = re.compile(r"^sha256:[0-9a-f]{16,64};length:\d+$", re.IGNORECASE)


def _unique(values: Iterable[str]) -> List[str]:
    return list(dict.fromkeys(value for value in values if value))


def _search(text: str, pattern: str) -> bool:
    return re.search(pattern, text, flags=re.IGNORECASE) is not None


def _payload_visibility(summary: str) -> str:
    if not summary or HASH_ONLY_RE.fullmatch(summary.strip()):
        return "not_available"
    if _search(summary, r"<ENCODED_PAYLOAD(?::length=\d+)?>|<REDACTED>|<[^>]+>"):
        return "partially_visible"
    return "visible_redacted"


def extract_behavior_context(scored_alert: ScoredSecurityAlert) -> BehaviorContext:
    """Extract explainable context without reading human-review data."""

    alert = scored_alert.alert
    rule_ids = [match.rule_id for match in alert.matched_rules]
    indicators = _unique(
        indicator
        for match in alert.matched_rules
        for indicator in match.matched_indicators
    )
    text = " ".join(
        [
            alert.command_line_summary or "",
            " ".join(indicators),
            " ".join(rule_ids),
            alert.process_name or "",
            alert.parent_process_name or "",
        ]
    )
    summary_text = alert.command_line_summary or ""
    visibility = _payload_visibility(summary_text)
    tags: List[str] = []
    tools: List[str] = []
    behaviors: List[str] = []
    reasons: List[str] = []

    if "SC-PS-001" in rule_ids or any(item in indicators for item in ("encoded_command", "from_base64_string")):
        tags.append("encoded_command")
        behaviors.append("PowerShell 编码命令")
        reasons.append("规则或指标确认存在 PowerShell 编码命令特征")

    download_indicators = {
        "download_string", "download_file", "invoke_web_request", "iwr", "web_client"
    }
    memory_indicators = {"invoke_expression", "iex", "from_base64_string"}
    if "SC-PS-004" in rule_ids or download_indicators.intersection(indicators):
        tags.append("download_execute")
        behaviors.append("PowerShell 下载或执行迹象")
        reasons.append("SC-PS-004 或其指标确认存在下载/执行相关关键字")
    if memory_indicators.intersection(indicators):
        tags.append("memory_execution")
        behaviors.append("内存执行或解码迹象")

    if _search(summary_text, r"\b(?:invoke-)?mimikatz\b|\bdumpcreds\b"):
        tags.append("credential_dumping")
        tools.append("Mimikatz")
        behaviors.append("凭据访问工具语义")
        reasons.append("脱敏摘要明确包含 Mimikatz 或 DumpCreds")
    if _search(summary_text, r"\bsharphound\b"):
        tags.append("domain_recon")
        tools.append("SharpHound")
        behaviors.append("域环境侦察语义")
        reasons.append("脱敏摘要明确包含 SharpHound")

    has_tcp_client = _search(summary_text, r"\btcpclient\b")
    has_stream_or_exec = _search(
        summary_text,
        r"\b(?:networkstream|getstream|invoke-expression|iex)\b|\.read\s*\(|\.write\s*\(",
    )
    if has_tcp_client and has_stream_or_exec:
        tags.append("reverse_shell")
        behaviors.append("交互式反向连接候选语义")
        reasons.append("脱敏摘要同时包含 TCPClient 与网络流读写或命令执行语义")

    if _search(summary_text, r"\bapp(?:lication)?[ _-]?path[ _-]?bypass\b"):
        tags.append("app_path_bypass")
        behaviors.append("应用路径绕过语义")
    if _search(summary_text, r"\b(?:set|new)-itemproperty\b|\bwscript\.shell\b|\breg(?:istry|\.exe)\b"):
        tags.append("registry_modification")
        behaviors.append("注册表访问或修改语义")
    if _search(summary_text, r"alternate data stream|\bntfs[ _-]?ads\b|:\$data\b"):
        tags.append("ntfs_ads_execution")
        behaviors.append("NTFS 备用数据流语义")

    if (alert.parent_process_name or "").lower() == "wmiprvse.exe":
        tags.append("wmi_parent_execution")
        behaviors.append("WMI 父进程启动上下文")
        reasons.append("父进程名称明确为 wmiprvse.exe")

    if _search(summary_text, r"\batomic red team\b.*\b(?:marker|test)\b|\blow[ _-]?impact[ _-]?test[ _-]?marker\b"):
        tags.append("low_impact_test_marker")
        behaviors.append("明确低影响测试标记")
        reasons.append("脱敏摘要保留了可验证的 Atomic Red Team 低影响测试标记")

    specific_tags = {
        "credential_dumping", "domain_recon", "reverse_shell", "app_path_bypass",
        "registry_modification", "ntfs_ads_execution", "low_impact_test_marker",
    }
    if "encoded_command" in tags and visibility != "visible_redacted" and not specific_tags.intersection(tags):
        tags.append("encoded_payload_unknown")
        behaviors.append("编码载荷语义未知")
        reasons.append("编码命令已命中，但运行时摘要未保留可解析载荷")

    parent_context = None
    if alert.parent_process_name:
        parent_context = "父进程为 %s" % alert.parent_process_name
    chain = _unique([alert.parent_process_name or "未知父进程", alert.process_name or "未知进程"])

    uncertainties = [
        "缺少资产重要性和正常业务行为基线",
        "当前数据来自 Splunk Attack Data 攻击模拟环境",
        "无法仅凭当前告警确认行为是否得到授权",
    ]
    if visibility != "visible_redacted":
        uncertainties.insert(0, "命令行正文或编码载荷在运行时告警中不可见")
    uncertainties.extend(["缺少网络连接上下文", "缺少后续进程和执行结果"])

    if specific_tags.intersection(tags):
        confidence = "high"
    elif visibility == "visible_redacted" or "wmi_parent_execution" in tags:
        confidence = "medium"
    else:
        confidence = "low"
    if not reasons:
        reasons.append("仅能从规则和基础告警字段提取有限上下文")

    return BehaviorContext(
        behavior_tags=_unique(tags),
        context_indicators=indicators,
        parent_process_context=parent_context,
        payload_visibility=visibility,
        execution_chain=chain,
        specific_tool_names=_unique(tools),
        specific_behavior_names=_unique(behaviors),
        context_confidence=confidence,
        context_reasons=_unique(reasons),
        uncertainties=_unique(uncertainties),
    )


def extract_behavior_context_v1_1(scored_alert: ScoredSecurityAlertV11) -> BehaviorContext:
    """Use the pre-redaction V1.1 semantic summary; no command or review data is read."""

    semantic = scored_alert.alert.semantic_summary
    alert = scored_alert.alert.alert
    visibility = {
        "visible": "visible_redacted",
        "partially_visible": "partially_visible",
        "decoded_for_analysis": "partially_visible",
        "redacted_or_unknown": "not_available",
    }[semantic.payload_visibility]
    behavior_names = {
        "encoded_command": "PowerShell 编码命令",
        "encoded_payload_unknown": "编码载荷语义未知",
        "download_execute": "PowerShell 下载或执行迹象",
        "memory_execution": "内存执行或解码迹象",
        "credential_dumping": "Mimikatz 凭据访问语义",
        "domain_recon": "SharpHound 域环境侦察语义",
        "reverse_shell": "交互式反向连接候选语义",
        "app_path_bypass": "应用路径绕过语义",
        "registry_script_execution": "注册表脚本执行语义",
        "ntfs_ads_execution": "NTFS 备用数据流语义",
        "wmi_parent_execution": "WMI 父进程启动上下文",
        "low_impact_test_marker": "明确低影响测试标记",
    }
    execution_chain = _unique([
        alert.parent_process_name or "未知父进程",
        alert.process_name or "未知进程",
    ])
    uncertainties = _unique(list(semantic.semantic_uncertainties) + [
        "缺少资产重要性和正常业务行为基线",
        "缺少网络及后续进程结果上下文",
        "当前数据来自 Splunk Attack Data 攻击模拟环境",
    ])
    indicators = _unique(
        list(semantic.technique_indicators) + list(semantic.execution_indicators)
    )
    context_tags = list(semantic.behavior_tags)
    # Keep the frozen KB 1.0 vocabulary unchanged while mapping the more
    # precise V1.1 summary label to its existing retrieval category.
    if "registry_script_execution" in context_tags:
        context_tags.append("registry_modification")
    context_tags = _unique(context_tags)
    return BehaviorContext(
        behavior_tags=context_tags,
        context_indicators=indicators,
        parent_process_context=(
            "父进程为 %s" % alert.parent_process_name if alert.parent_process_name else None
        ),
        payload_visibility=visibility,
        execution_chain=execution_chain,
        specific_tool_names=list(semantic.tool_indicators),
        specific_behavior_names=[behavior_names[tag] for tag in semantic.behavior_tags],
        context_confidence=semantic.semantic_confidence,
        context_reasons=list(semantic.semantic_reasons),
        uncertainties=uncertainties,
    )

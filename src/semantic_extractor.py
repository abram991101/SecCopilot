"""Safe, deterministic V1.1 semantic extraction while raw commands are in memory."""

import base64
import binascii
import hashlib
import re
from dataclasses import dataclass
from typing import Optional

from .schemas import CandidateSecurityEvent, SecuritySemanticSummary


MAX_BASE64_INPUT_LENGTH = 100_000
MAX_DECODED_TEXT_LENGTH = 200_000

ENCODED_ARGUMENT_RE = re.compile(
    r"(?i)(?<![\w-])-(?:encodedcommand|enc)(?=$|[\s:=])"
    r"(?:\s+|[:=]\s*)[\"']?(?P<payload>[^\s\"']+)(?=[\"']?(?:\s|$))"
)
BASE64_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}")


@dataclass(frozen=True)
class DecodedPayloadResult:
    status: str
    attempted: bool
    encoding: Optional[str] = None
    text: Optional[str] = None
    decoded_length: Optional[int] = None
    decoded_sha256: Optional[str] = None


def _unique(values):
    return list(dict.fromkeys(value for value in values if value))


def _usable_decoded_text(text):
    if not text or "\x00" in text:
        return False
    printable = sum(character.isprintable() or character in "\r\n\t" for character in text)
    ascii_like = sum(character.isascii() and (character.isprintable() or character.isspace()) for character in text)
    return printable / len(text) >= 0.90 and ascii_like / len(text) >= 0.20


def extract_and_decode_powershell_payload(
    command_line,
    max_base64_input=MAX_BASE64_INPUT_LENGTH,
    max_decoded_text=MAX_DECODED_TEXT_LENGTH,
):
    """Decode a bounded PowerShell -EncodedCommand argument without executing it."""

    text = command_line or ""
    match = ENCODED_ARGUMENT_RE.search(text)
    if not match:
        return DecodedPayloadResult(status="not_present", attempted=False)
    payload = match.group("payload")
    if len(payload) > max_base64_input:
        return DecodedPayloadResult(status="payload_too_large", attempted=True)
    if not BASE64_RE.fullmatch(payload):
        return DecodedPayloadResult(status="invalid_base64", attempted=True)
    try:
        padded = payload + "=" * ((4 - len(payload) % 4) % 4)
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return DecodedPayloadResult(status="invalid_base64", attempted=True)
    if len(raw) > max_decoded_text * 4:
        return DecodedPayloadResult(status="decoded_too_large", attempted=True)

    decoded = None
    encoding = None
    # PowerShell -EncodedCommand conventionally uses UTF-16LE. Reject implausible
    # text before trying UTF-8 so arbitrary UTF-8 bytes are not accepted as gibberish.
    if len(raw) % 2 == 0:
        try:
            candidate = raw.decode("utf-16le")
            if _usable_decoded_text(candidate):
                decoded = candidate
                encoding = "utf-16le"
        except UnicodeDecodeError:
            pass
    if decoded is None:
        try:
            candidate = raw.decode("utf-8")
            if _usable_decoded_text(candidate):
                decoded = candidate
                encoding = "utf-8"
        except UnicodeDecodeError:
            pass
    if decoded is None:
        return DecodedPayloadResult(status="unsupported_encoding", attempted=True)
    if len(decoded) > max_decoded_text:
        return DecodedPayloadResult(status="decoded_too_large", attempted=True)
    return DecodedPayloadResult(
        status="success_%s" % encoding.replace("-", ""),
        attempted=True,
        encoding=encoding,
        text=decoded,
        decoded_length=len(decoded),
        decoded_sha256=hashlib.sha256(raw).hexdigest(),
    )


def _has(text, pattern):
    return re.search(pattern, text, flags=re.IGNORECASE) is not None


def extract_security_semantics(event: CandidateSecurityEvent) -> SecuritySemanticSummary:
    """Extract bounded semantics; the raw and decoded text remain local variables only."""

    command = event.command_line or ""
    decoded = extract_and_decode_powershell_payload(command)
    analysis_text = command + ("\n" + decoded.text if decoded.text else "")
    indicators = set(event.matched_indicators or [])
    tools = []
    tags = []
    techniques = []
    execution = []
    reasons = []
    uncertainties = [
        "完整命令行和完整解码载荷不会进入 V1.1 告警",
        "结构化标签表示可观察语义，不表示行为执行成功",
        "无法仅凭当前事件确认行为是否得到授权",
    ]

    execution_mapping = {
        "iex": "iex",
        "invoke_expression": "invoke_expression",
        "web_client": "web_client",
        "download_string": "download_string",
        "download_file": "download_file",
        "invoke_web_request": "invoke_web_request",
        "iwr": "iwr",
        "from_base64_string": "from_base64_string",
        "encoded_command": "encoded_command",
        "encoded_command_short": "encoded_command",
    }
    execution.extend(execution_mapping[item] for item in event.matched_indicators if item in execution_mapping)

    encoded = bool({"encoded_command", "encoded_command_short", "from_base64_string"}.intersection(indicators))
    if encoded:
        tags.append("encoded_command")
        reasons.append("现有确定性特征确认编码命令或 Base64 解码调用")
    if event.has_download_behavior:
        tags.append("download_execute")
        reasons.append("现有 SC-PS-004 特征确认下载或执行相关指标")
    if {"iex", "invoke_expression", "from_base64_string"}.intersection(indicators):
        tags.append("memory_execution")

    registry_operation = _has(
        analysis_text,
        r"(?<![\w-])(?:regwrite|set-itemproperty|new-itemproperty)\b|(?<!\w)HK(?:CU|LM):|\bregistry\b",
    )

    invoke_mimikatz = _has(
        analysis_text,
        r"(?<![\w-])invoke-mimikatz\b(?=\s+(?:-|/)|\s*$)",
    )
    dump_creds = _has(analysis_text, r"\bdumpcreds\b")
    standalone_mimikatz = _has(analysis_text, r"(?<![\w-])mimikatz\b(?![\w.-])")
    credential_evidence = dump_creds or standalone_mimikatz or (invoke_mimikatz and not registry_operation)
    if credential_evidence:
        tools.append("mimikatz")
        tags.append("credential_dumping")
        if invoke_mimikatz:
            techniques.append("invoke_mimikatz")
        if dump_creds:
            techniques.append("dump_creds")
        if standalone_mimikatz and not (invoke_mimikatz or dump_creds):
            techniques.append("mimikatz_name")
        reasons.append("原始或安全解码文本明确包含 Mimikatz 调用或 DumpCreds 证据")

    if _has(analysis_text, r"(?<![\w-])sharphound\b") or _has(analysis_text, r"(?<![\w-])invoke-bloodhound\b"):
        tools.append("sharphound")
        tags.append("domain_recon")
        if _has(analysis_text, r"(?<![\w-])sharphound\b"):
            techniques.append("sharphound")
        if _has(analysis_text, r"(?<![\w-])invoke-bloodhound\b"):
            techniques.append("invoke_bloodhound")
        reasons.append("原始或安全解码文本明确包含 SharpHound 或 Invoke-BloodHound")

    tcp_client = _has(analysis_text, r"\btcpclient\b")
    network_stream = _has(analysis_text, r"(?<![\w.])(?:getstream|networkstream)\b|\.read\s*\(|\.write\s*\(")
    interactive = _has(analysis_text, r"\bwhile\s*\(|\bdo\s*\{|\b(?:iex|invoke-expression)\b|invoke\s*\(")
    if tcp_client:
        techniques.append("tcp_client")
    if network_stream:
        techniques.append("network_stream")
    if tcp_client and network_stream and interactive:
        tags.append("reverse_shell")
        techniques.append("interactive_command_loop")
        reasons.append("TCPClient、网络流读写和交互/执行循环三类证据同时存在")

    if _has(analysis_text, r"(?<![\w-])(?:invoke-)?apppathbypass\b"):
        tags.append("app_path_bypass")
        techniques.append("invoke_app_path_bypass")
        reasons.append("文本明确包含 Invoke-AppPathBypass 或 AppPathBypass")

    atomic_marker = (
        _has(analysis_text, r"\bart-marker\.txt\b")
        and _has(analysis_text, r"\batomic red team\b")
        and _has(analysis_text, r"\bset-content\b")
    )

    script_context = _has(
        analysis_text,
        r"\bpowershell(?:\.exe)?\b|(?<![\w.])iex\b|\binvoke-expression\b|\bnew-object\b|&\s*\{",
    )
    if registry_operation and script_context and not atomic_marker:
        tags.append("registry_script_execution")
        techniques.append("registry_write")
        reasons.append("明确注册表操作与 PowerShell/脚本执行上下文同时存在")

    stream_parameter = _has(analysis_text, r"(?<![\w-])-stream(?=$|[\s:=])")
    stream_operation = _has(analysis_text, r"\b(?:set-content|add-content|get-content)\b")
    ads_path = _has(analysis_text, r"[A-Za-z]:\\[^\s'\"]+:[^\\\s'\"]+")
    write_or_execute = _has(analysis_text, r"\b(?:set-content|add-content|get-content|invoke-expression|iex|powershell)\b")
    if ((stream_parameter and stream_operation) or ads_path) and write_or_execute:
        tags.append("ntfs_ads_execution")
        techniques.append("alternate_data_stream")
        reasons.append("备用数据流语法与写入、读取或执行证据同时存在")

    if (event.parent_process_name or "").lower() == "wmiprvse.exe":
        tags.append("wmi_parent_execution")
        techniques.append("wmi_parent")
        reasons.append("父进程名称明确为 wmiprvse.exe")

    if atomic_marker:
        tags.append("low_impact_test_marker")
        techniques.append("atomic_test_marker")
        reasons.append("文本同时包含 art-marker.txt、Atomic Red Team 和 Set-Content")

    specific = {
        "credential_dumping", "domain_recon", "reverse_shell", "app_path_bypass",
        "registry_script_execution", "ntfs_ads_execution", "wmi_parent_execution",
        "low_impact_test_marker",
    }
    if encoded and not specific.intersection(tags):
        tags.append("encoded_payload_unknown")
        reasons.append("编码命令存在，但未确认具体工具、行为或父进程上下文")

    if decoded.status.startswith("success_"):
        payload_visibility = "decoded_for_analysis"
        reasons.append("编码参数已在内存中安全解码并仅保留长度与 SHA-256")
    elif decoded.attempted:
        payload_visibility = "redacted_or_unknown"
        uncertainties.append("编码参数解码状态为 %s" % decoded.status)
    elif encoded:
        payload_visibility = "partially_visible"
        uncertainties.append("编码特征不是可安全提取的 -EncodedCommand/-enc 参数")
    else:
        payload_visibility = "visible"

    if specific.intersection(tags):
        confidence = "high" if specific.intersection(tags) - {"wmi_parent_execution"} else "medium"
    elif "encoded_payload_unknown" in tags:
        confidence = "low"
    else:
        confidence = "medium"

    if not reasons:
        reasons.append("当前命令未确认 V1.1 白名单中的具体安全行为语义")

    return SecuritySemanticSummary(
        tool_indicators=_unique(tools),
        behavior_tags=_unique(tags),
        technique_indicators=_unique(techniques),
        execution_indicators=_unique(execution),
        payload_visibility=payload_visibility,
        decoded_payload_available=decoded.status.startswith("success_"),
        decoded_payload_length=decoded.decoded_length,
        decoded_payload_sha256=decoded.decoded_sha256,
        decode_status=decoded.status,
        semantic_confidence=confidence,
        semantic_reasons=_unique(reasons),
        semantic_uncertainties=_unique(uncertainties),
    )

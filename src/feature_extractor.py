"""Deterministic feature extraction for V1 Sysmon Process Create events."""

import re
from pathlib import PureWindowsPath

from .schemas import CandidateSecurityEvent


POWERSHELL_PROCESS_NAMES = {"powershell.exe", "pwsh.exe", "powershell_ise.exe"}
REMOTE_MANAGEMENT_HOST_NAMES = {"wsmprovhost.exe"}

INDICATOR_PATTERNS = {
    "encoded_command": re.compile(r"(?i)(?<![\w-])-encodedcommand(?=$|[\s:=])"),
    "encoded_command_short": re.compile(r"(?i)(?<![\w-])-enc(?=$|[\s:=])"),
    "from_base64_string": re.compile(r"(?i)(?<![\w.])frombase64string(?=$|[^\w])"),
    "invoke_expression": re.compile(r"(?i)(?<![\w-])invoke-expression(?![\w-])"),
    "iex": re.compile(r"(?i)(?<![\w.\\/:=-])iex(?=$|[\s;|&(])"),
    "download_string": re.compile(r"(?i)(?<![\w])downloadstring(?![\w])"),
    "download_file": re.compile(r"(?i)(?<![\w])downloadfile(?![\w])"),
    "invoke_web_request": re.compile(r"(?i)(?<![\w-])invoke-webrequest(?![\w-])"),
    "iwr": re.compile(r"(?i)(?<![\w.\\/:=-])iwr(?=$|[\s;|&(])"),
    "web_client": re.compile(r"(?i)(?<![\w])webclient(?![\w])"),
    "hidden_window": re.compile(r"(?i)(?<![\w-])(?:-windowstyle|-w)(?:\s+|[:=])hidden\b"),
    "execution_policy_bypass": re.compile(r"(?i)(?<![\w-])(?:-executionpolicy|-ep)(?:\s+|[:=])bypass\b"),
    "no_profile": re.compile(r"(?i)(?<![\w-])(?:-noprofile|-nop)(?=$|[\s:=])"),
}

ENCODED_INDICATORS = {"encoded_command", "encoded_command_short", "from_base64_string"}
DOWNLOAD_INDICATORS = {
    "invoke_expression", "iex", "download_string", "download_file",
    "invoke_web_request", "iwr", "web_client",
}


def extract_process_name(image):
    if not image:
        return None
    return PureWindowsPath(str(image).replace("/", "\\")).name.lower() or None


def is_powershell_process(image):
    return extract_process_name(image) in POWERSHELL_PROCESS_NAMES


def is_remote_management_host(image):
    return extract_process_name(image) in REMOTE_MANAGEMENT_HOST_NAMES


def match_indicators(command_line):
    text = command_line or ""
    return [name for name, pattern in INDICATOR_PATTERNS.items() if pattern.search(text)]


def extract_features(event):
    """Return a new validated model; the source event is never modified."""
    indicators = match_indicators(event.command_line)
    values = event.dict()
    values.update({
        "process_name": extract_process_name(event.process_image),
        "parent_process_name": extract_process_name(event.parent_process_image),
        "command_line_length": len(event.command_line or ""),
        "is_powershell": is_powershell_process(event.process_image),
        "is_remote_management_host": is_remote_management_host(event.process_image),
        "has_encoded_command": bool(ENCODED_INDICATORS.intersection(indicators)),
        "has_download_behavior": bool(DOWNLOAD_INDICATORS.intersection(indicators)),
        "has_hidden_window": "hidden_window" in indicators,
        "has_execution_policy_bypass": "execution_policy_bypass" in indicators,
        "has_no_profile": "no_profile" in indicators,
        "matched_indicators": indicators,
        "event_category": "process_create",
    })
    return CandidateSecurityEvent(**values)

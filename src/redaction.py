"""Deterministic command-line redaction for human review artifacts."""

import hashlib
import re
from dataclasses import asdict, dataclass


DEFAULT_MAX_LENGTH = 160

_ENCODED_ARGUMENT = re.compile(
    r"(?i)(?P<prefix>-(?:encodedcommand|enc)\s+)(?P<payload>['\"]?[A-Za-z0-9+/=_-]{20,}['\"]?)"
)
_BASE64_CALL = re.compile(
    r"(?i)(?P<prefix>frombase64string\s*\(\s*['\"])(?P<payload>[A-Za-z0-9+/=_-]{20,})(?P<suffix>['\"]\s*\))"
)
_LONG_ENCODED_TOKEN = re.compile(r"(?<![A-Za-z0-9+/=_-])(?P<payload>[A-Za-z0-9+/=_-]{80,})(?![A-Za-z0-9+/=_-])")
_URL = re.compile(r"(?i)\b(?:https?|ftp)://[^\s'\"`<>]+")
_IPV4 = re.compile(r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![\d.])")
_ACCOUNT = re.compile(r"(?<![\\:\w])(?:[A-Za-z0-9_.-]+)\\(?:[A-Za-z0-9_$.-]+)(?![\\\w])")
_USER_ARGUMENT = re.compile(r"(?i)(?P<prefix>(?:-username|-credential|/user:)\s*)(?P<value>[^\s;,'\"]+)")
_HOST_ARGUMENT = re.compile(r"(?i)(?P<prefix>(?:-computername|-hostname|-server)\s+)(?P<value>[^\s;,'\"]+)")
_WINDOWS_PATH = re.compile(r"(?i)(?:[A-Z]:\\|\\\\)[^\s'\"`<>|;,()]+")


@dataclass(frozen=True)
class CommandLineReviewSummary:
    command_line_length: int
    command_line_hash: str
    command_line_redacted_excerpt: str

    def to_dict(self):
        return asdict(self)


def _encoded_marker(match):
    payload = match.group("payload").strip("'\"")
    return "%s<ENCODED_PAYLOAD:length=%d>" % (match.group("prefix"), len(payload))


def _base64_call_marker(match):
    return "%s<ENCODED_PAYLOAD:length=%d>%s" % (
        match.group("prefix"),
        len(match.group("payload")),
        match.group("suffix"),
    )


def _long_token_marker(match):
    return "<ENCODED_PAYLOAD:length=%d>" % len(match.group("payload"))


def redact_command_line(command_line, max_length=DEFAULT_MAX_LENGTH):
    """Return a bounded review excerpt while preserving detection keywords."""
    if not isinstance(max_length, int) or max_length < 16:
        raise ValueError("max_length must be an integer of at least 16")
    if command_line is None:
        return "<REDACTED>"
    try:
        text = str(command_line).replace("\r", " ").replace("\n", " ")
        text = _BASE64_CALL.sub(_base64_call_marker, text)
        text = _ENCODED_ARGUMENT.sub(_encoded_marker, text)
        text = _LONG_ENCODED_TOKEN.sub(_long_token_marker, text)
        text = _URL.sub("<REDACTED_URL>", text)
        text = _IPV4.sub("<REDACTED_IP>", text)
        text = _USER_ARGUMENT.sub(lambda item: item.group("prefix") + "<REDACTED_USER>", text)
        text = _HOST_ARGUMENT.sub(lambda item: item.group("prefix") + "<REDACTED_HOST>", text)
        text = _ACCOUNT.sub("<REDACTED_ACCOUNT>", text)
        text = _WINDOWS_PATH.sub("<REDACTED_PATH>", text)
        text = re.sub(r"\s+", " ", text).strip()
        if not text:
            return "<REDACTED>"
        if len(text) > max_length:
            text = text[: max_length - 3].rstrip() + "..."
        return text
    except (TypeError, ValueError, re.error):
        return "<REDACTED>"


def summarize_command_line(command_line, max_length=DEFAULT_MAX_LENGTH):
    """Create traceable metadata without retaining the full command line."""
    text = "" if command_line is None else str(command_line)
    return CommandLineReviewSummary(
        command_line_length=len(text),
        command_line_hash=hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest(),
        command_line_redacted_excerpt=redact_command_line(command_line, max_length=max_length),
    )

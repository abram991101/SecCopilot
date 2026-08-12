"""Small, side-effect-free helpers for the read-only dashboard."""

from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional
from uuid import UUID


RISK_LEVEL_ORDER = ("critical", "high", "medium", "low")
SEVERITY_ORDER = ("low", "medium", "high", "critical")
SENSITIVE_DISPLAY_KEYS = {
    "command_line",
    "raw_command_line",
    "decoded_payload",
    "raw_xml",
    "original_xml",
}


def ordered_counts(values: Iterable[str], order=RISK_LEVEL_ORDER) -> Dict[str, int]:
    values = list(values)
    return {item: values.count(item) for item in order}


def safe_report_path(report_directory: Path, alert_id: str) -> Path:
    """Return one report path and reject traversal or non-UUID identifiers."""

    try:
        normalized = str(UUID(str(alert_id)))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("告警 ID 格式无效，无法读取报告。") from exc
    root = Path(report_directory).resolve()
    candidate = (root / (normalized + ".md")).resolve()
    if candidate.parent != root:
        raise ValueError("报告路径超出允许目录。")
    return candidate


def read_safe_report(report_directory: Path, alert_id: str) -> str:
    path = safe_report_path(report_directory, alert_id)
    if not path.is_file():
        raise FileNotFoundError("未找到告警 %s 的 Markdown 报告。" % alert_id)
    return path.read_text(encoding="utf-8")


def safe_mapping_for_display(value: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Remove fields that could contain raw command, payload, or XML content."""

    if not value:
        return {}
    return {
        key: item
        for key, item in value.items()
        if key.lower() not in SENSITIVE_DISPLAY_KEYS
        and not key.lower().endswith("_raw")
    }


def list_text(values: Optional[Iterable[Any]], empty="无") -> str:
    items = [str(item) for item in (values or []) if item not in (None, "")]
    return "、".join(items) if items else empty


def severity_difference(system_level: str, human_level: str) -> Optional[int]:
    if system_level not in SEVERITY_ORDER or human_level not in SEVERITY_ORDER:
        return None
    return SEVERITY_ORDER.index(system_level) - SEVERITY_ORDER.index(human_level)


def version_rows(version_info: Dict[str, str]) -> List[Dict[str, str]]:
    labels = {
        "event_schema_version": "Event Schema",
        "alert_schema_version": "Alert Schema",
        "rule_set_version": "Rule Set",
        "scoring_version": "Scoring",
        "pipeline_version": "Pipeline",
        "semantic_summary_version": "Semantic Summary",
        "knowledge_base_version": "Knowledge Base",
        "assessment_schema_version": "Assessment Schema",
        "report_template_version": "Report Template",
    }
    return [
        {"组件": labels[key], "版本": version_info[key]}
        for key in labels
        if key in version_info
    ]

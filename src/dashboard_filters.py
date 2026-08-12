"""Deterministic filters and sorting for dashboard alert rows."""

from datetime import datetime
from typing import Dict, Iterable, List, Optional, Sequence


SORT_SCORE_DESC = "风险分从高到低"
SORT_TIME_DESC = "时间从新到旧"
SORT_TIME_ASC = "时间从旧到新"


def _contains(selected: Sequence[str], values: Iterable[str]) -> bool:
    return not selected or bool(set(selected).intersection(values or []))


def _time_value(row: Dict[str, object]):
    value = str(row.get("alert_time") or "")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return float("-inf")


def filter_alert_rows(
    rows: Iterable[Dict[str, object]],
    risk_levels: Optional[Sequence[str]] = None,
    rule_ids: Optional[Sequence[str]] = None,
    behavior_tags: Optional[Sequence[str]] = None,
    confidences: Optional[Sequence[str]] = None,
    process_names: Optional[Sequence[str]] = None,
    parent_process_names: Optional[Sequence[str]] = None,
    computers: Optional[Sequence[str]] = None,
    alert_search: str = "",
    multi_rule_only: bool = False,
    sort_mode: str = SORT_SCORE_DESC,
) -> List[Dict[str, object]]:
    risk_levels = list(risk_levels or [])
    rule_ids = list(rule_ids or [])
    behavior_tags = list(behavior_tags or [])
    confidences = list(confidences or [])
    process_names = list(process_names or [])
    parent_process_names = list(parent_process_names or [])
    computers = list(computers or [])
    query = alert_search.strip().lower()

    result = []
    for row in rows:
        if risk_levels and row.get("system_risk_level") not in risk_levels:
            continue
        if not _contains(rule_ids, row.get("matched_rule_ids") or []):
            continue
        if not _contains(behavior_tags, row.get("behavior_tags") or []):
            continue
        if confidences and row.get("semantic_confidence") not in confidences:
            continue
        if process_names and row.get("process_name") not in process_names:
            continue
        if parent_process_names and row.get("parent_process_name") not in parent_process_names:
            continue
        if computers and row.get("computer") not in computers:
            continue
        if query and query not in str(row.get("alert_id") or "").lower():
            continue
        if multi_rule_only and len(row.get("matched_rule_ids") or []) < 2:
            continue
        result.append(dict(row))

    if sort_mode == SORT_TIME_DESC:
        result.sort(key=_time_value, reverse=True)
    elif sort_mode == SORT_TIME_ASC:
        result.sort(key=_time_value)
    else:
        result.sort(
            key=lambda item: (int(item.get("system_risk_score") or 0), _time_value(item)),
            reverse=True,
        )
    return result

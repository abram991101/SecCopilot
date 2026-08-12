"""Read-only file loading and joins for the SecCopilot Streamlit dashboard."""

import csv
import io
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Type

import yaml

from .schemas import (
    RuleBasedAssessment,
    RuleBasedAssessmentV11,
    ScoredSecurityAlert,
    ScoredSecurityAlertV11,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
REPORT_DIRECTORY = Path("data/reports/v1_1/alerts")


class DashboardDataError(ValueError):
    pass


@dataclass
class DashboardData:
    project_root: Path
    v1_scored_alerts: List[Dict[str, Any]] = field(default_factory=list)
    v1_assessments: List[Dict[str, Any]] = field(default_factory=list)
    v1_1_scored_alerts: List[Dict[str, Any]] = field(default_factory=list)
    v1_1_assessments: List[Dict[str, Any]] = field(default_factory=list)
    semantic_metrics: Dict[str, Any] = field(default_factory=dict)
    semantic_comparison: List[Dict[str, str]] = field(default_factory=list)
    knowledge_statistics: List[Dict[str, str]] = field(default_factory=list)
    review_rows: List[Dict[str, str]] = field(default_factory=list)
    regression_baseline: Dict[str, Any] = field(default_factory=dict)
    summary_report: Optional[str] = None
    report_ids: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


def _validated_dict(payload: Dict[str, Any], model: Optional[Type]) -> Dict[str, Any]:
    if model is None:
        return payload
    if hasattr(model, "model_validate"):
        instance = model.model_validate(payload)
        return instance.model_dump(mode="json")
    instance = model.parse_obj(payload)
    return json.loads(instance.json())


def read_jsonl(path: Path, model: Optional[Type] = None) -> List[Dict[str, Any]]:
    records = []
    try:
        handle = Path(path).open("r", encoding="utf-8-sig")
    except OSError as exc:
        raise DashboardDataError("无法读取 JSONL 文件 %s：%s" % (path, exc)) from exc
    with handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                payload = json.loads(line)
                records.append(_validated_dict(payload, model))
            except Exception as exc:
                raise DashboardDataError(
                    "JSONL 文件 %s 第 %d 行无效：%s" % (path, line_number, exc)
                ) from exc
    return records


def read_json(path: Path) -> Dict[str, Any]:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise DashboardDataError("无法读取 JSON 文件 %s：%s" % (path, exc)) from exc


def read_csv_rows(path: Path) -> List[Dict[str, str]]:
    try:
        content = Path(path).read_bytes()
    except OSError as exc:
        raise DashboardDataError("无法读取 CSV 文件 %s：%s" % (path, exc)) from exc
    failures = []
    for encoding in ("utf-8-sig", "gb18030"):
        try:
            text = content.decode(encoding)
            return [dict(row) for row in csv.DictReader(io.StringIO(text))]
        except (UnicodeError, csv.Error) as exc:
            failures.append("%s: %s" % (encoding, exc))
    raise DashboardDataError("CSV 文件 %s 编码或格式无效：%s" % (path, "; ".join(failures)))


def read_yaml(path: Path) -> Dict[str, Any]:
    try:
        value = yaml.safe_load(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        raise DashboardDataError("无法读取 YAML 文件 %s：%s" % (path, exc)) from exc
    return value or {}


def ensure_unique_alert_ids(records: Sequence[Dict[str, Any]], extractor, label: str) -> None:
    seen = set()
    duplicates = set()
    for record in records:
        alert_id = extractor(record)
        if alert_id in seen:
            duplicates.add(alert_id)
        seen.add(alert_id)
    if duplicates:
        raise DashboardDataError("%s 存在重复 alert_id：%s" % (label, "、".join(sorted(duplicates))))


def compare_alert_ids(v1_records, v1_1_records) -> Dict[str, List[str]]:
    v1_ids = {str(item["alert"]["alert_id"]) for item in v1_records}
    v11_ids = {str(item["alert"]["alert"]["alert_id"]) for item in v1_1_records}
    return {
        "missing_in_v1_1": sorted(v1_ids - v11_ids),
        "additional_in_v1_1": sorted(v11_ids - v1_ids),
    }


def _load_required(bundle, relative_path, attribute, loader, script_hint):
    path = bundle.project_root / relative_path
    if not path.is_file():
        bundle.errors.append("缺少关键文件 %s。请先运行：%s" % (relative_path, script_hint))
        return
    try:
        setattr(bundle, attribute, loader(path))
    except DashboardDataError as exc:
        bundle.errors.append(str(exc))


def _load_optional(bundle, relative_path, attribute, loader):
    path = bundle.project_root / relative_path
    if not path.is_file():
        bundle.warnings.append("可选文件 %s 不存在，相关页面将显示为不可用。" % relative_path)
        return
    try:
        setattr(bundle, attribute, loader(path))
    except DashboardDataError as exc:
        bundle.warnings.append(str(exc))


def load_dashboard_data(project_root: Path = PROJECT_ROOT) -> DashboardData:
    """Load existing artifacts only. This function never writes or runs pipelines."""

    bundle = DashboardData(project_root=Path(project_root).resolve())
    _load_required(
        bundle, "data/processed/v1_1_scored_alerts.jsonl", "v1_1_scored_alerts",
        lambda path: read_jsonl(path, ScoredSecurityAlertV11),
        ".\\.venv\\Scripts\\python.exe scripts\\run_pipeline_v1_1.py",
    )
    _load_required(
        bundle, "data/processed/v1_1_assessments.jsonl", "v1_1_assessments",
        lambda path: read_jsonl(path, RuleBasedAssessmentV11),
        ".\\.venv\\Scripts\\python.exe scripts\\generate_assessments_v1_1.py",
    )
    _load_optional(
        bundle, "data/processed/v1_scored_alerts.jsonl", "v1_scored_alerts",
        lambda path: read_jsonl(path, ScoredSecurityAlert),
    )
    _load_optional(
        bundle, "data/processed/v1_assessments.jsonl", "v1_assessments",
        lambda path: read_jsonl(path, RuleBasedAssessment),
    )
    _load_optional(bundle, "data/profiles/v1_1_semantic_metrics.json", "semantic_metrics", read_json)
    _load_optional(bundle, "data/profiles/v1_1_semantic_comparison.csv", "semantic_comparison", read_csv_rows)
    _load_optional(bundle, "data/profiles/v1_1_knowledge_retrieval_statistics.csv", "knowledge_statistics", read_csv_rows)
    _load_optional(bundle, "data/review/v1_alert_review.csv", "review_rows", read_csv_rows)
    _load_optional(bundle, "config/v1_regression_baseline.yml", "regression_baseline", read_yaml)

    summary_path = bundle.project_root / "data/reports/v1_1/summary.md"
    if summary_path.is_file():
        try:
            bundle.summary_report = summary_path.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeError) as exc:
            bundle.warnings.append("无法读取汇总报告：%s" % exc)
    else:
        bundle.warnings.append("可选文件 data/reports/v1_1/summary.md 不存在。")

    report_directory = bundle.project_root / REPORT_DIRECTORY
    if report_directory.is_dir():
        bundle.report_ids = sorted(path.stem for path in report_directory.glob("*.md"))
    else:
        bundle.warnings.append("单条研判报告目录不存在：%s" % REPORT_DIRECTORY)

    try:
        ensure_unique_alert_ids(
            bundle.v1_1_scored_alerts,
            lambda item: str(item["alert"]["alert"]["alert_id"]),
            "V1.1评分告警",
        )
        ensure_unique_alert_ids(
            bundle.v1_1_assessments,
            lambda item: str(item["alert_id"]),
            "V1.1研判",
        )
        if bundle.v1_scored_alerts and bundle.v1_1_scored_alerts:
            comparison = compare_alert_ids(bundle.v1_scored_alerts, bundle.v1_1_scored_alerts)
            if comparison["missing_in_v1_1"] or comparison["additional_in_v1_1"]:
                bundle.errors.append("V1与V1.1告警ID不一致：%s" % comparison)
    except DashboardDataError as exc:
        bundle.errors.append(str(exc))
    return bundle


def build_alert_rows(bundle: DashboardData) -> List[Dict[str, Any]]:
    assessments = {str(item["alert_id"]): item for item in bundle.v1_1_assessments}
    reviews = {str(item.get("alert_id")): item for item in bundle.review_rows}
    rows = []
    for scored in bundle.v1_1_scored_alerts:
        wrapper = scored["alert"]
        alert = wrapper["alert"]
        semantic = wrapper["semantic_summary"]
        risk = scored["risk_assessment"]
        alert_id = str(alert["alert_id"])
        rules = alert.get("matched_rules") or []
        rows.append({
            "alert_id": alert_id,
            "alert_time": alert.get("alert_time"),
            "computer": alert.get("computer"),
            "account_name": alert.get("account_name"),
            "process_name": alert.get("process_name"),
            "parent_process_name": alert.get("parent_process_name"),
            "matched_rule_ids": [item.get("rule_id") for item in rules],
            "matched_rule_names": [item.get("rule_name") for item in rules],
            "system_risk_score": risk.get("total_score"),
            "system_risk_level": risk.get("risk_level"),
            "behavior_tags": list(semantic.get("behavior_tags") or []),
            "tool_indicators": list(semantic.get("tool_indicators") or []),
            "semantic_confidence": semantic.get("semantic_confidence"),
            "status": alert.get("status"),
            "source_record_index": alert.get("source_record_index"),
            "assessment_available": alert_id in assessments,
            "review_available": alert_id in reviews,
        })
    return rows


def find_scored_alert(bundle: DashboardData, alert_id: str) -> Optional[Dict[str, Any]]:
    for item in bundle.v1_1_scored_alerts:
        if str(item["alert"]["alert"]["alert_id"]) == str(alert_id):
            return item
    return None


def find_assessment(bundle: DashboardData, alert_id: str) -> Optional[Dict[str, Any]]:
    return next((item for item in bundle.v1_1_assessments if str(item["alert_id"]) == str(alert_id)), None)


def find_review(bundle: DashboardData, alert_id: str) -> Optional[Dict[str, str]]:
    return next((item for item in bundle.review_rows if str(item.get("alert_id")) == str(alert_id)), None)

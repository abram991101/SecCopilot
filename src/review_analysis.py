"""Read-only validation and analysis for the manually completed V1 review CSV."""

import csv
import hashlib
import json
import statistics
from collections import Counter, defaultdict
from pathlib import Path


ALLOWED_LABELS = {"likely_true_positive", "likely_benign", "unclear"}
ALLOWED_SEVERITIES = {"low", "medium", "high", "critical"}
KNOWN_RULE_IDS = {"SC-PS-001", "SC-PS-004"}
SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
UNREVIEWED_STATUSES = {"", "unreviewed", "pending"}
REQUIRED_COLUMNS = {
    "alert_id",
    "matched_rule_ids",
    "matched_indicators",
    "parent_process_name",
    "command_line_hash",
    "source_record_index",
    "system_risk_score",
    "system_risk_level",
    "review_status",
    "human_label",
    "human_severity",
    "review_reason",
    "reviewer_notes",
}


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest().upper()


def read_review_csv(path):
    """Decode strictly as UTF-8 first, then support the observed Windows GBK export."""
    path = Path(path)
    data = path.read_bytes()
    decoding_errors = []
    for encoding in ("utf-8-sig", "gb18030"):
        try:
            text = data.decode(encoding)
            rows = list(csv.DictReader(text.splitlines()))
            return rows, encoding, decoding_errors
        except UnicodeDecodeError as exc:
            decoding_errors.append({"encoding": encoding, "error": str(exc)})
    raise ValueError("review CSV is neither valid UTF-8 nor GB18030")


def read_jsonl(path):
    with Path(path).open("r", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def split_values(value):
    return [item.strip() for item in (value or "").split(";") if item.strip()]


def percentage(count, total):
    return round(count * 100.0 / total, 2) if total else 0.0


def _issue(code, message, row=None):
    result = {"code": code, "message": message}
    if row:
        result["alert_id"] = row.get("alert_id")
        result["source_record_index"] = row.get("source_record_index")
    return result


def _obvious_contradiction(row):
    label = row.get("human_label", "").strip()
    severity = row.get("human_severity", "").strip()
    if label == "likely_benign" and severity in {"high", "critical"}:
        return "likely_benign paired with high/critical severity"
    if label == "likely_true_positive" and severity == "low":
        return "likely_true_positive paired with low severity"
    if label == "unclear" and severity == "critical":
        return "unclear paired with critical severity"
    return None


def validate_review_rows(rows, baseline_alerts, scored_alerts, encoding, decoding_errors):
    errors = []
    warnings = []
    columns = set(rows[0]) if rows else set()
    missing_columns = sorted(REQUIRED_COLUMNS.difference(columns))
    if missing_columns:
        errors.append(_issue("missing_columns", "missing columns: %s" % ", ".join(missing_columns)))
    if len(rows) != 29:
        errors.append(_issue("row_count", "expected 29 rows, found %d" % len(rows)))

    alert_ids = [row.get("alert_id", "").strip() for row in rows]
    duplicates = sorted(alert_id for alert_id, count in Counter(alert_ids).items() if alert_id and count > 1)
    if duplicates:
        errors.append(_issue("duplicate_alert_id", "duplicate alert IDs: %s" % ", ".join(duplicates)))

    baseline_by_id = {str(item["alert_id"]): item for item in baseline_alerts}
    scored_by_id = {str(item["alert"]["alert_id"]): item for item in scored_alerts}
    review_ids = set(alert_ids)
    missing_from_review = sorted(set(baseline_by_id).difference(review_ids))
    unknown_review_ids = sorted(review_ids.difference(baseline_by_id))
    if missing_from_review:
        errors.append(_issue("missing_baseline_alerts", "%d baseline alerts are missing" % len(missing_from_review)))
    if unknown_review_ids:
        errors.append(_issue("unknown_alert_ids", "%d review alert IDs are not in the baseline" % len(unknown_review_ids)))

    unreviewed = []
    contradictions = []
    for row in rows:
        label = row.get("human_label", "").strip()
        severity = row.get("human_severity", "").strip()
        status = row.get("review_status", "").strip().lower()
        if label not in ALLOWED_LABELS:
            errors.append(_issue("invalid_human_label", "invalid human_label: %r" % label, row))
        if severity not in ALLOWED_SEVERITIES:
            errors.append(_issue("invalid_human_severity", "invalid human_severity: %r" % severity, row))
        if not row.get("review_reason", "").strip():
            errors.append(_issue("empty_review_reason", "review_reason is empty", row))
        if status in UNREVIEWED_STATUSES:
            unreviewed.append(row.get("alert_id"))
        if not row.get("system_risk_score", "").strip() or not row.get("system_risk_level", "").strip():
            errors.append(_issue("missing_system_risk", "system risk score or level is missing", row))
        rule_ids = split_values(row.get("matched_rule_ids"))
        if not rule_ids:
            errors.append(_issue("missing_rule_id", "matched_rule_ids is empty", row))
        unknown_rules = sorted(set(rule_ids).difference(KNOWN_RULE_IDS))
        if unknown_rules:
            errors.append(_issue("unknown_rule_id", "unknown rule IDs: %s" % ", ".join(unknown_rules), row))

        baseline = baseline_by_id.get(row.get("alert_id"))
        if baseline:
            expected_rules = sorted(item["rule_id"] for item in baseline["matched_rules"])
            if sorted(rule_ids) != expected_rules:
                errors.append(_issue("rule_mapping_mismatch", "review rule IDs do not match baseline alert", row))
        scored = scored_by_id.get(row.get("alert_id"))
        if scored:
            assessment = scored["risk_assessment"]
            try:
                score_matches = int(row.get("system_risk_score", "")) == int(assessment["total_score"])
            except ValueError:
                score_matches = False
            if not score_matches or row.get("system_risk_level") != assessment["risk_level"]:
                errors.append(_issue("risk_mapping_mismatch", "review system risk does not match scored alert", row))
        contradiction = _obvious_contradiction(row)
        if contradiction:
            contradictions.append(_issue("label_severity_contradiction", contradiction, row))

    if encoding != "utf-8-sig":
        warnings.append(_issue(
            "non_utf8_source",
            "source CSV decoded as %s; keep the source unchanged, but prefer UTF-8 for future portable copies" % encoding,
        ))
    if decoding_errors:
        warnings.append(_issue("encoding_detection", "strict UTF-8 decoding failed before fallback"))

    return {
        "is_valid": not errors,
        "errors": errors,
        "warnings": warnings,
        "row_count": len(rows),
        "unique_alert_id_count": len(set(alert_ids)),
        "matches_all_baseline_alerts": not missing_from_review and not unknown_review_ids and len(rows) == len(baseline_alerts),
        "reviewed_alert_count": len(rows) - len(unreviewed),
        "review_status_distribution": _counter_dict(row.get("review_status", "").strip() for row in rows),
        "unreviewed_alert_ids": unreviewed,
        "obvious_contradictions": contradictions,
        "detected_encoding": encoding,
    }


def categorize_behavior(row):
    text = " ".join([
        row.get("review_reason", ""),
        row.get("reviewer_notes", ""),
        row.get("command_line_redacted_excerpt", ""),
        row.get("parent_process_name", ""),
    ]).lower()
    if "mimikatz" in text or "dumpcreds" in text or "凭据转储" in text:
        return "credential_dump_mimikatz"
    if "sharphound" in text or "域侦察" in text:
        return "domain_recon_sharphound"
    if "apppathbypass" in text or "提权" in text:
        return "app_path_bypass"
    if "tcpclient" in text or "反向shell" in text or "交互式shell" in text:
        return "reverse_shell_channel"
    if "atomic red team marker" in text or "marker写入" in text:
        return "atomic_marker_encoded_iex"
    if "wmiprvse" in text or "远程wmi" in text:
        return "wmi_encoded_execution"
    if "备用数据流" in text or "ntfs" in text:
        return "ntfs_alternate_data_stream"
    if "serverxmlhttp" in text:
        return "server_xml_http_download_execute"
    if "wscript.shell" in text or "注册表" in text:
        return "registry_script_execution"
    if row.get("human_label") == "unclear" and "编码" in text:
        return "encoded_payload_unknown"
    if "下载" in text and ("iex" in text or "执行" in text):
        return "webclient_download_execute"
    return "other_review_pattern"


def difference_reason(row, difference):
    if difference == 0:
        return "系统风险等级与人工严重度一致。"
    category = categorize_behavior(row)
    if difference > 0:
        if category == "atomic_marker_encoded_iex":
            return "系统按编码与IEX双规则叠加升至critical，人工根据已知Atomic Red Team marker低影响载荷下调。"
        if category == "encoded_payload_unknown":
            return "系统将编码命令定为high，人工因载荷不可见且缺少补充影响证据保留为medium/unclear。"
        return "系统依据规则或指标组合给出更高处置优先级，人工结合可见载荷影响下调。"
    if category == "credential_dump_mimikatz":
        return "系统只识别下载/内存执行，人工根据Mimikatz凭据转储语义上调。"
    if category == "domain_recon_sharphound":
        return "系统只识别下载/内存执行，人工根据SharpHound域侦察语义上调。"
    if category == "reverse_shell_channel":
        return "系统未对TCPClient交互式Shell上下文加权，人工按命令通道行为上调。"
    if category == "wmi_encoded_execution":
        return "系统未将WMI父进程作为评分上下文，人工依据远程执行组合上调。"
    if category in {"server_xml_http_download_execute", "registry_script_execution", "app_path_bypass"}:
        return "系统仅按当前规则计分，人工结合绕过、远程获取或配置变更等复合证据上调。"
    return "系统只使用规则与指标计分，人工根据载荷语义或额外上下文上调。"


def _counter_dict(values, ordered_values=None):
    counter = Counter(values)
    if ordered_values:
        return {key: counter.get(key, 0) for key in ordered_values}
    return dict(sorted(counter.items()))


def _label_details(rows):
    total = len(rows)
    details = {}
    for label in ("likely_true_positive", "likely_benign", "unclear"):
        selected = [row for row in rows if row.get("human_label") == label]
        details[label] = {
            "count": len(selected),
            "percentage_of_29": percentage(len(selected), total),
            "system_risk_levels": _counter_dict((row["system_risk_level"] for row in selected), SEVERITY_ORDER),
            "rule_involvement": _counter_dict(rule for row in selected for rule in split_values(row["matched_rule_ids"])),
            "human_severities": _counter_dict((row["human_severity"] for row in selected), SEVERITY_ORDER),
        }
    return details


def build_rule_statistics(rows):
    result = {}
    for rule_id in sorted(KNOWN_RULE_IDS):
        selected = [row for row in rows if rule_id in split_values(row["matched_rule_ids"])]
        categories = Counter(categorize_behavior(row) for row in selected)
        indicators = Counter(value for row in selected for value in split_values(row["matched_indicators"]))
        parents = Counter((row.get("parent_process_name") or "<missing>") for row in selected)
        labels = Counter(row["human_label"] for row in selected)
        severities = Counter(row["human_severity"] for row in selected)
        risk_levels = Counter(row["system_risk_level"] for row in selected)
        scores = [int(row["system_risk_score"]) for row in selected]
        if rule_id == "SC-PS-001":
            uncertainty = "编码载荷不可见时难以区分授权自动化与攻击；WMI父进程和已知载荷会明显改变人工严重度。"
        else:
            uncertainty = "当前规则不区分Mimikatz、SharpHound、反向Shell、marker载荷或授权运维，摘要截断也会限制最终影响判断。"
        result[rule_id] = {
            "alert_count": len(selected),
            "label_distribution": {label: labels.get(label, 0) for label in ("likely_true_positive", "likely_benign", "unclear")},
            "human_severity_distribution": {level: severities.get(level, 0) for level in SEVERITY_ORDER},
            "system_risk_level_distribution": {level: risk_levels.get(level, 0) for level in SEVERITY_ORDER},
            "average_system_score": round(statistics.mean(scores), 2) if scores else None,
            "common_indicators": [{"value": key, "count": value} for key, value in indicators.most_common()],
            "common_parent_processes": [{"value": key, "count": value} for key, value in parents.most_common()],
            "common_review_findings": [{"value": key, "count": value} for key, value in categories.most_common()],
            "main_uncertainty": uncertainty,
        }
    return result


def build_risk_alignment(rows):
    comparisons = []
    alignment = Counter()
    level_by_level = defaultdict(Counter)
    score_by_severity = defaultdict(Counter)
    level_by_label = defaultdict(Counter)
    for row in rows:
        system_level = row["system_risk_level"]
        human_level = row["human_severity"]
        difference = SEVERITY_ORDER[system_level] - SEVERITY_ORDER[human_level]
        result = "aligned" if difference == 0 else "system_higher" if difference > 0 else "system_lower"
        alignment[result] += 1
        level_by_level[system_level][human_level] += 1
        score_by_severity[str(int(row["system_risk_score"]))][human_level] += 1
        level_by_label[system_level][row["human_label"]] += 1
        comparisons.append({
            "alert_id": row["alert_id"],
            "source_record_index": int(row["source_record_index"]),
            "matched_rule_ids": split_values(row["matched_rule_ids"]),
            "system_risk_score": int(row["system_risk_score"]),
            "system_risk_level": system_level,
            "human_label": row["human_label"],
            "human_severity": human_level,
            "severity_difference": difference,
            "alignment_result": result,
            "difference_reason": difference_reason(row, difference),
        })
    return {
        "aligned_count": alignment["aligned"],
        "system_higher_count": alignment["system_higher"],
        "system_lower_count": alignment["system_lower"],
        "difference_over_one_level_count": sum(abs(item["severity_difference"]) > 1 for item in comparisons),
        "system_risk_level_by_human_severity": {
            key: {level: values.get(level, 0) for level in SEVERITY_ORDER}
            for key, values in sorted(level_by_level.items(), key=lambda item: SEVERITY_ORDER[item[0]])
        },
        "system_score_by_human_severity": {
            key: {level: values.get(level, 0) for level in SEVERITY_ORDER}
            for key, values in sorted(score_by_severity.items(), key=lambda item: int(item[0]))
        },
        "system_risk_level_by_human_label": {
            key: {label: values.get(label, 0) for label in ("likely_true_positive", "likely_benign", "unclear")}
            for key, values in sorted(level_by_label.items(), key=lambda item: SEVERITY_ORDER[item[0]])
        },
        "comparisons": comparisons,
    }


def build_multi_rule_analysis(rows):
    selected = [row for row in rows if len(split_values(row["matched_rule_ids"])) > 1]
    details = []
    for row in selected:
        details.append({
            "alert_id": row["alert_id"],
            "source_record_index": int(row["source_record_index"]),
            "system_risk_score": int(row["system_risk_score"]),
            "system_risk_level": row["system_risk_level"],
            "human_label": row["human_label"],
            "human_severity": row["human_severity"],
            "review_finding": categorize_behavior(row),
        })
    supports_bonus = not selected or all(
        SEVERITY_ORDER[row["human_severity"]] >= SEVERITY_ORDER["high"] for row in selected
    )
    return {
        "alert_count": len(selected),
        "details": details,
        "supports_unconditional_15_point_bonus": supports_bonus,
        "assessment": (
            "All multi-rule alerts were manually rated medium because the visible payload was a low-impact Atomic Red Team marker; "
            "the data does not support an unconditional +15 bonus, although it supports preserving both rule matches."
        ),
    }


def build_similarity_groups(rows):
    by_hash = defaultdict(list)
    by_behavior = defaultdict(list)
    for row in rows:
        by_hash[row["command_line_hash"]].append(row)
        by_behavior[categorize_behavior(row)].append(row)

    def group_payload(group_id, group_type, selected):
        return {
            "group_id": group_id,
            "group_type": group_type,
            "alert_count": len(selected),
            "alert_ids": [row["alert_id"] for row in selected],
            "source_record_indexes": [int(row["source_record_index"]) for row in selected],
            "computers": sorted(set(row["computer"] for row in selected)),
            "first_alert_time": min(row["alert_time"] for row in selected),
            "last_alert_time": max(row["alert_time"] for row in selected),
            "rule_combinations": sorted(set(row["matched_rule_ids"] for row in selected)),
            "indicator_combinations": sorted(set(row["matched_indicators"] for row in selected)),
            "same_atomic_test_assessment": "同一Atomic Red Team数据集中的相同或高度相似行为；源字段未提供Atomic测试ID，不能确认具体测试编号。",
            "retention_recommendation": "保留为独立告警：记录索引、时间或主机不同，便于审计和回归验证。",
            "clustering_recommendation": "后续可增加只读告警聚类视图，但不应删除或改写原告警。",
        }

    exact = []
    for digest, selected in sorted(by_hash.items(), key=lambda item: (-len(item[1]), item[0])):
        if len(selected) > 1:
            exact.append(group_payload("command_hash_%s" % digest[:12], "exact_command_hash", selected))
    similar = []
    for category, selected in sorted(by_behavior.items(), key=lambda item: (-len(item[1]), item[0])):
        if len(selected) > 1:
            payload = group_payload("behavior_%s" % category, "semantic_behavior", selected)
            payload["common_feature"] = category
            similar.append(payload)
    return {
        "exact_command_hash_group_count": len(exact),
        "exact_command_hash_groups": exact,
        "semantic_group_count": len(similar),
        "semantic_behavior_groups": similar,
    }


def build_scoring_recommendation(rows, risk_alignment, multi_rule):
    return {
        "retain_scoring_version_1_0_as_frozen_baseline": True,
        "recommend_immediate_change": False,
        "recommend_designing_scoring_version_1_1": True,
        "evidence": {
            "aligned": risk_alignment["aligned_count"],
            "system_higher": risk_alignment["system_higher_count"],
            "system_lower": risk_alignment["system_lower_count"],
            "over_one_level": risk_alignment["difference_over_one_level_count"],
            "multi_rule_human_severities": _counter_dict(
                row["human_severity"] for row in rows if len(split_values(row["matched_rule_ids"])) > 1
            ),
        },
        "assessment": {
            "sc_ps_001_base_55": "部分合理：2条WMI父进程编码执行与人工high一致，但2条载荷未知的纯编码命令被人工评为medium/unclear，说明基础分需要上下文修正。",
            "sc_ps_004_base_45": "在本测试样本中明显偏低：22条仅命中该规则的告警均被人工评为high或critical；但攻击测试样本不能直接用于推断生产权重。",
            "multi_rule_bonus_15": "当前3条双规则告警均因已知低影响marker载荷被人工评为medium，不能支持无条件加15。",
            "indicator_bonus": "当前按数量加分没有造成主要过度提升；问题是指标语义差异未体现，Mimikatz或反向Shell等上下文没有额外权重。",
            "critical_threshold_70": "当前只有3条marker双规则告警达到critical且人工均为medium，说明阈值与无条件多规则加分组合不理想。",
        },
        "candidate_scoring_version_1_1_not_implemented": {
            "base_scores": {"SC-PS-001": 50, "SC-PS-004": 50},
            "multi_rule_bonus": 8,
            "additional_indicator_points": 1,
            "additional_indicator_cap": 5,
            "critical_threshold": 75,
            "context_adjustments_to_evaluate": {
                "unknown_encoded_payload_without_context": -10,
                "wmi_parent_or_remote_execution_context": 10,
                "explicit_credential_dump_or_reverse_shell_context": 20,
                "bypass_registry_or_download_execute_chain": 10,
                "known_authorized_low_impact_marker": -20,
            },
            "prerequisite": "先把父进程和载荷语义实现为明确、可测试的确定性上下文字段，并用更多非攻击样本复核；不要仅凭29条攻击测试告警直接升级。",
        },
        "before_knowledge_stage": "建议保持1.0作为当前回归基线，先设计结构化上下文字段；可并行设计1.1，但不建议在知识库/上下文能力形成前立即实施。",
    }


def analyze_review(rows, baseline_alerts, scored_alerts, encoding, decoding_errors):
    validation = validate_review_rows(rows, baseline_alerts, scored_alerts, encoding, decoding_errors)
    label_distribution = _label_details(rows)
    severity_distribution = {
        level: {
            "count": sum(row["human_severity"] == level for row in rows),
            "percentage_of_29": percentage(sum(row["human_severity"] == level for row in rows), len(rows)),
        }
        for level in SEVERITY_ORDER
    }
    rule_statistics = build_rule_statistics(rows)
    risk_alignment = build_risk_alignment(rows)
    multi_rule = build_multi_rule_analysis(rows)
    similarity = build_similarity_groups(rows)
    scoring = build_scoring_recommendation(rows, risk_alignment, multi_rule)
    return {
        "scope_statement": "基于Splunk Attack Data测试样本的人工复核标签分布；不是生产环境误报率、规则真实准确率或真实攻击检出率。",
        "total_alerts": len(rows),
        "reviewed_alerts": validation["reviewed_alert_count"],
        "validation": validation,
        "label_distribution": label_distribution,
        "human_severity_distribution": severity_distribution,
        "rule_statistics": rule_statistics,
        "risk_alignment": risk_alignment,
        "multi_rule_analysis": multi_rule,
        "similarity_analysis": similarity,
        "scoring_recommendation": scoring,
    }


def write_outputs(summary, rows, summary_path, rule_csv_path, comparison_csv_path):
    summary_path = Path(summary_path)
    rule_csv_path = Path(rule_csv_path)
    comparison_csv_path = Path(comparison_csv_path)
    for path in (summary_path, rule_csv_path, comparison_csv_path):
        path.parent.mkdir(parents=True, exist_ok=True)

    with rule_csv_path.open("w", encoding="utf-8-sig", newline="") as handle:
        fields = [
            "rule_id", "alert_count", "likely_true_positive_count", "likely_benign_count", "unclear_count",
            "low_count", "medium_count", "high_count", "critical_count", "average_system_score", "main_review_findings",
        ]
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for rule_id, stats in sorted(summary["rule_statistics"].items()):
            labels = stats["label_distribution"]
            severity = stats["human_severity_distribution"]
            writer.writerow({
                "rule_id": rule_id,
                "alert_count": stats["alert_count"],
                "likely_true_positive_count": labels["likely_true_positive"],
                "likely_benign_count": labels["likely_benign"],
                "unclear_count": labels["unclear"],
                "low_count": severity["low"],
                "medium_count": severity["medium"],
                "high_count": severity["high"],
                "critical_count": severity["critical"],
                "average_system_score": stats["average_system_score"],
                "main_review_findings": "; ".join(
                    "%s:%d" % (item["value"], item["count"]) for item in stats["common_review_findings"]
                ),
            })

    with comparison_csv_path.open("w", encoding="utf-8-sig", newline="") as handle:
        fields = [
            "alert_id", "matched_rule_ids", "system_risk_score", "system_risk_level", "human_label",
            "human_severity", "severity_difference", "alignment_result", "difference_reason",
        ]
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for item in summary["risk_alignment"]["comparisons"]:
            writer.writerow({
                "alert_id": item["alert_id"],
                "matched_rule_ids": ";".join(item["matched_rule_ids"]),
                "system_risk_score": item["system_risk_score"],
                "system_risk_level": item["system_risk_level"],
                "human_label": item["human_label"],
                "human_severity": item["human_severity"],
                "severity_difference": item["severity_difference"],
                "alignment_result": item["alignment_result"],
                "difference_reason": item["difference_reason"],
            })

    summary_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

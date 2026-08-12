"""Chinese read-only Streamlit views for SecCopilot V1.1 artifacts."""

from collections import Counter
from pathlib import Path
from typing import Dict, List

import pandas as pd
import streamlit as st

from .dashboard_data import (
    REPORT_DIRECTORY,
    DashboardData,
    build_alert_rows,
    find_assessment,
    find_review,
    find_scored_alert,
)
from .dashboard_filters import (
    SORT_SCORE_DESC,
    SORT_TIME_ASC,
    SORT_TIME_DESC,
    filter_alert_rows,
)
from .dashboard_utils import (
    RISK_LEVEL_ORDER,
    list_text,
    ordered_counts,
    read_safe_report,
    safe_mapping_for_display,
    severity_difference,
    version_rows,
)
from .v1_1_versions import v1_1_version_info


DISCLAIMER = "SecCopilot仅用于公开攻击测试数据的研究和演示，所有研判结果均需人工复核。"


def _count_chart(title: str, counts: Dict[str, int], order=None):
    st.subheader(title)
    keys = list(order or counts.keys())
    frame = pd.DataFrame({"数量": [int(counts.get(key, 0)) for key in keys]}, index=keys)
    st.bar_chart(frame, color="#4C78A8")


def _metric_value(value):
    return value if value is not None else "不可用"


def _tag_lines(values, empty="无"):
    values = values or []
    if not values:
        st.caption(empty)
        return
    st.markdown(" ".join("`%s`" % value for value in values))


def render_overview(bundle: DashboardData):
    st.title("SecCopilot 安全告警智能研判系统")
    st.caption("基于Splunk Attack Data的可解释安全告警检测、风险评分、知识检索与规则化研判项目")
    rows = build_alert_rows(bundle)
    detection = bundle.regression_baseline.get("detection", {})
    risk_counts = ordered_counts([row.get("system_risk_level") for row in rows])

    first = st.columns(4)
    first[0].metric("原始逻辑事件", _metric_value(detection.get("logical_events")))
    first[1].metric("Event ID 1", _metric_value(detection.get("event_id_1_events")))
    first[2].metric("PowerShell进程", _metric_value(detection.get("powershell_processes")))
    first[3].metric("唯一告警", len(rows))
    second = st.columns(3)
    second[0].metric("Critical", risk_counts["critical"])
    second[1].metric("High", risk_counts["high"])
    second[2].metric("Medium", risk_counts["medium"])

    st.subheader("处理流程")
    st.markdown(
        "**原始日志** → **事件标准化** → **规则检测** → **风险评分** → "
        "**安全语义提取** → **知识检索** → **规则化研判** → **人工复核**"
    )

    rule_counts = Counter(rule for row in rows for rule in row["matched_rule_ids"])
    tag_counts = Counter(tag for row in rows for tag in row["behavior_tags"])
    confidence_counts = Counter(row["semantic_confidence"] for row in rows)
    left, right = st.columns(2)
    with left:
        _count_chart("风险等级分布", risk_counts, RISK_LEVEL_ORDER)
        _count_chart("行为语义标签分布", dict(tag_counts))
    with right:
        _count_chart("检测规则命中数量", dict(rule_counts))
        _count_chart("研判置信度分布", dict(confidence_counts), ("high", "medium", "low"))

    st.warning("当前演示数据来自Splunk Attack Data攻击测试样本，不代表生产环境安全态势。")


def _filter_controls(rows):
    risk = st.multiselect("风险等级", RISK_LEVEL_ORDER)
    rules = st.multiselect("规则ID", sorted({value for row in rows for value in row["matched_rule_ids"]}))
    tags = st.multiselect("行为标签", sorted({value for row in rows for value in row["behavior_tags"]}))
    confidence = st.multiselect("语义置信度", ["high", "medium", "low"])
    c1, c2, c3 = st.columns(3)
    process = c1.multiselect("进程名称", sorted({row["process_name"] for row in rows if row["process_name"]}))
    parent = c2.multiselect("父进程名称", sorted({row["parent_process_name"] for row in rows if row["parent_process_name"]}))
    computers = c3.multiselect("主机", sorted({row["computer"] for row in rows if row["computer"]}))
    query = st.text_input("告警ID搜索")
    multi_rule = st.checkbox("仅显示多规则告警")
    sort_mode = st.selectbox("排序", [SORT_SCORE_DESC, SORT_TIME_DESC, SORT_TIME_ASC])
    return dict(
        risk_levels=risk,
        rule_ids=rules,
        behavior_tags=tags,
        confidences=confidence,
        process_names=process,
        parent_process_names=parent,
        computers=computers,
        alert_search=query,
        multi_rule_only=multi_rule,
        sort_mode=sort_mode,
    )


def render_alert_center(bundle: DashboardData):
    st.title("告警中心")
    rows = build_alert_rows(bundle)
    if not rows:
        st.error("当前没有可展示的V1.1告警。")
        return
    with st.expander("筛选条件", expanded=True):
        options = _filter_controls(rows)
    filtered = filter_alert_rows(rows, **options)
    scores = [int(row["system_risk_score"]) for row in filtered]
    cards = st.columns(4)
    cards[0].metric("当前筛选结果", len(filtered))
    cards[1].metric("平均风险分", "%.1f" % (sum(scores) / len(scores)) if scores else "—")
    cards[2].metric("最高风险分", max(scores) if scores else "—")
    cards[3].metric("多规则告警", sum(len(row["matched_rule_ids"]) > 1 for row in filtered))

    table_rows = []
    for row in filtered:
        table_rows.append({
            "alert_time": row["alert_time"],
            "alert_id": row["alert_id"],
            "computer": row["computer"],
            "account_name": row["account_name"],
            "process_name": row["process_name"],
            "parent_process_name": row["parent_process_name"],
            "matched_rule_ids": list_text(row["matched_rule_ids"]),
            "system_risk_score": row["system_risk_score"],
            "system_risk_level": row["system_risk_level"],
            "behavior_tags": list_text(row["behavior_tags"]),
            "semantic_confidence": row["semantic_confidence"],
            "status": row["status"],
        })
    st.dataframe(pd.DataFrame(table_rows), use_container_width=True, hide_index=True)
    if filtered:
        selected = st.selectbox(
            "选择告警查看详情",
            [row["alert_id"] for row in filtered],
            format_func=lambda value: "%s · %s · %s分" % (
                value,
                next(row["system_risk_level"] for row in filtered if row["alert_id"] == value),
                next(row["system_risk_score"] for row in filtered if row["alert_id"] == value),
            ),
        )
        if st.button("进入所选告警详情", type="primary"):
            st.session_state["selected_alert_id"] = selected
            st.session_state["next_page"] = "告警详情"
            st.rerun()


def _render_rule(rule):
    with st.expander("%s · %s" % (rule.get("rule_id"), rule.get("rule_name"))):
        st.write("**基础严重性：**", rule.get("base_severity"))
        st.write("**规则说明：**", rule.get("rule_description"))
        st.write("**命中指标：**", list_text(rule.get("matched_indicators")))
        evidence = safe_mapping_for_display(rule.get("evidence"))
        if "command_line_summary" in evidence:
            evidence["command_line_summary"] = "仅保存哈希与长度；界面不展示命令原文"
        st.write("**证据摘要：**", evidence)
        st.write("**可能误报：**", rule.get("false_positive_notes"))


def render_alert_detail(bundle: DashboardData):
    st.title("告警详情")
    rows = build_alert_rows(bundle)
    if not rows:
        st.error("当前没有可展示的告警。")
        return
    ids = [row["alert_id"] for row in rows]
    selected_default = st.session_state.get("selected_alert_id")
    index = ids.index(selected_default) if selected_default in ids else 0
    alert_id = st.selectbox("选择告警", ids, index=index, key="detail_alert_id")
    st.session_state["selected_alert_id"] = alert_id
    scored = find_scored_alert(bundle, alert_id)
    if not scored:
        st.error("无法找到所选告警的评分数据。")
        return
    wrapper = scored["alert"]
    alert = wrapper["alert"]
    semantic = wrapper["semantic_summary"]
    risk = scored["risk_assessment"]
    assessment = find_assessment(bundle, alert_id)

    st.subheader("1. 告警概览")
    overview = {
        "告警ID": alert_id,
        "告警时间": alert.get("alert_time"),
        "主机": alert.get("computer"),
        "账户": alert.get("account_name"),
        "进程": alert.get("process_name"),
        "父进程": alert.get("parent_process_name"),
        "风险分": risk.get("total_score"),
        "风险等级": risk.get("risk_level"),
        "状态": alert.get("status"),
        "MITRE技术": alert.get("mitre_technique"),
    }
    st.dataframe(pd.DataFrame(overview.items(), columns=["字段", "值"]), hide_index=True, use_container_width=True)
    st.caption("版本：Alert %s / Rule %s / Scoring %s / Pipeline %s / Semantic %s" % (
        scored.get("alert_schema_version"), scored.get("rule_set_version"),
        scored.get("scoring_version"), scored.get("pipeline_version"),
        scored.get("semantic_summary_version"),
    ))

    st.subheader("2. 规则命中")
    for rule in alert.get("matched_rules") or []:
        _render_rule(rule)

    st.subheader("3. 风险评分解释")
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("基础规则分", risk.get("base_rule_score"))
    c2.metric("多规则加分", risk.get("multi_rule_bonus"))
    c3.metric("指标加分", risk.get("indicator_bonus"))
    c4.metric("总分", risk.get("total_score"))
    for reason in risk.get("score_reasons") or []:
        st.markdown("- %s" % reason)
    st.info("风险分用于人工调查优先级排序，不代表攻击成功概率。")

    st.subheader("4. 结构化安全语义")
    st.write("**工具指标**")
    _tag_lines(semantic.get("tool_indicators"))
    st.write("**行为标签**")
    _tag_lines(semantic.get("behavior_tags"))
    st.write("**技术指标**")
    _tag_lines(semantic.get("technique_indicators"))
    st.write("**执行指标**")
    _tag_lines(semantic.get("execution_indicators"))
    st.write("**载荷可见性：**", semantic.get("payload_visibility"))
    st.write("**语义置信度：**", semantic.get("semantic_confidence"))
    st.write("**提取理由：**")
    for reason in semantic.get("semantic_reasons") or []:
        st.markdown("- %s" % reason)
    st.write("**语义未知项：**")
    for item in semantic.get("semantic_uncertainties") or []:
        st.markdown("- %s" % item)

    st.subheader("5. 规则化研判")
    if assessment:
        st.write("**已确认事实**")
        facts = safe_mapping_for_display(assessment.get("facts"))
        facts.pop("command_line_summary", None)
        st.json(facts, expanded=False)
        st.write("**行为上下文（推断层）**")
        st.json(assessment.get("behavior_context") or {}, expanded=False)
        st.write("**风险解释**")
        st.write(assessment.get("risk_interpretation"))
        st.write("**研判摘要**")
        st.write(assessment.get("assessment_summary"))
        st.write("**不确定性**")
        for item in assessment.get("uncertainties") or []:
            st.markdown("- %s" % item)
        st.write("**调查步骤**")
        for index, item in enumerate(assessment.get("investigation_steps") or [], 1):
            st.markdown("%d. %s" % (index, item))
        st.write("**处置考虑**")
        for item in assessment.get("response_considerations") or []:
            st.markdown("- %s" % item)
        st.write("**知识引用**")
        for reference in assessment.get("knowledge_references") or []:
            with st.expander("%s · %s" % (reference.get("knowledge_id"), reference.get("title"))):
                st.write(reference.get("summary"))
                st.caption("检索分 %.3f；命中原因：%s" % (
                    float(reference.get("retrieval_score") or 0),
                    list_text(reference.get("match_reasons")),
                ))
    else:
        st.warning("该告警当前没有关联到规则化研判结果，基础告警信息仍可查看。")

    st.subheader("6. 人工复核结果")
    st.warning("离线评估信息，不参与运行时检测与研判。")
    review = find_review(bundle, alert_id)
    if review:
        fields = ["review_status", "human_label", "human_severity", "review_reason", "reviewer_notes"]
        st.dataframe(
            pd.DataFrame([{"字段": field, "人工填写值": review.get(field) or "未填写"} for field in fields]),
            hide_index=True,
            use_container_width=True,
        )
    else:
        st.info("当前未加载离线人工复核结果。")


def render_version_comparison(bundle: DashboardData):
    st.title("V1 与 V1.1 对比")
    st.info("V1.1未改变告警ID、检测规则、风险分或风险等级，只增加结构化安全语义。")
    metrics = bundle.semantic_metrics
    behavior = metrics.get("behavior_tag_metrics", {})
    comparison_rows = [
        ("告警数量", len(bundle.v1_scored_alerts), len(bundle.v1_1_scored_alerts)),
        ("风险结果", "冻结", "不变"),
        ("Mimikatz语义", 0, behavior.get("credential_dumping", {}).get("actual_count", 0)),
        ("SharpHound语义", 0, behavior.get("domain_recon", {}).get("actual_count", 0)),
        ("反向Shell语义", 0, behavior.get("reverse_shell", {}).get("actual_count", 0)),
        ("AppPathBypass", 0, behavior.get("app_path_bypass", {}).get("actual_count", 0)),
        ("注册表脚本执行", 0, behavior.get("registry_script_execution", {}).get("actual_count", 0)),
        ("NTFS ADS", 0, behavior.get("ntfs_ads_execution", {}).get("actual_count", 0)),
        ("低影响marker", 0, behavior.get("low_impact_test_marker", {}).get("actual_count", 0)),
    ]
    st.dataframe(pd.DataFrame(comparison_rows, columns=["能力", "V1", "V1.1"]), hide_index=True, use_container_width=True)

    chart_rows = [row for row in comparison_rows[2:] if isinstance(row[1], int)]
    chart = pd.DataFrame(chart_rows, columns=["语义", "V1", "V1.1"]).set_index("语义")
    st.subheader("测试样本语义覆盖提升")
    st.bar_chart(chart)

    st.subheader("知识检索变化")
    if bundle.knowledge_statistics:
        st.dataframe(pd.DataFrame(bundle.knowledge_statistics), hide_index=True, use_container_width=True)
    else:
        st.info("当前未加载知识检索对比文件。")
    confidence = metrics.get("confidence_comparison", {})
    if confidence:
        st.subheader("研判置信度对比")
        confidence_frame = pd.DataFrame(confidence).reindex(["high", "medium", "low"]).fillna(0)
        st.bar_chart(confidence_frame)

    decode = metrics.get("decode_metrics", {})
    st.subheader("V1.1 安全解码边界")
    st.markdown(
        "- 仅识别独立 `-EncodedCommand` / `-enc` 参数；输入与输出均有上限。\n"
        "- 不调用PowerShell、不执行载荷、不保存完整解码文本。\n"
        "- 当前尝试 {attempted} 条，成功 {success} 条，超限 {too_large} 条。".format(
            attempted=decode.get("attempted_count", "不可用"),
            success=decode.get("success_count", "不可用"),
            too_large=decode.get("too_large_count", "不可用"),
        )
    )
    st.warning("以上是攻击测试样本上的语义覆盖提升，不是生产准确率提升。V1基线仍冻结。")


def render_reports(bundle: DashboardData):
    st.title("研判报告")
    st.subheader("汇总报告")
    if bundle.summary_report:
        st.markdown(bundle.summary_report)
    else:
        st.warning("汇总报告文件缺失，其他页面仍可使用。")
    st.divider()
    st.subheader("单条告警报告")
    if not bundle.report_ids:
        st.warning("未找到单条Markdown报告。")
        return
    selected = st.selectbox("选择alert_id", bundle.report_ids, key="report_alert_id")
    try:
        report = read_safe_report(bundle.project_root / REPORT_DIRECTORY, selected)
    except (ValueError, FileNotFoundError, OSError, UnicodeError) as exc:
        st.error(str(exc))
        return
    st.markdown(report)
    st.download_button(
        "下载当前Markdown报告",
        data=report.encode("utf-8"),
        file_name=selected + ".md",
        mime="text/markdown",
    )


def render_offline_evaluation(bundle: DashboardData):
    st.title("离线评估")
    st.warning("以下结果来自测试样本上的离线评估，不代表生产环境准确率或误报率。")
    reviews = bundle.review_rows
    if reviews:
        label_counts = Counter(row.get("human_label") for row in reviews)
        severity_counts = Counter(row.get("human_severity") for row in reviews)
        left, right = st.columns(2)
        with left:
            _count_chart("人工标签分布", dict(label_counts), ("likely_true_positive", "unclear", "likely_benign"))
        with right:
            _count_chart("人工严重度分布", dict(severity_counts), ("critical", "high", "medium", "low"))

        differences = [
            severity_difference(row.get("system_risk_level"), row.get("human_severity"))
            for row in reviews
        ]
        cards = st.columns(4)
        cards[0].metric("系统与人工一致", sum(value == 0 for value in differences))
        cards[1].metric("系统高于人工", sum(value is not None and value > 0 for value in differences))
        cards[2].metric("系统低于人工", sum(value is not None and value < 0 for value in differences))
        cards[3].metric("差异超过一级", sum(value is not None and abs(value) > 1 for value in differences))
        cross = pd.crosstab(
            pd.Series([row.get("system_risk_level") for row in reviews], name="系统风险"),
            pd.Series([row.get("human_severity") for row in reviews], name="人工严重度"),
        ).reindex(index=RISK_LEVEL_ORDER, columns=("critical", "high", "medium", "low"), fill_value=0)
        st.subheader("系统风险 × 人工严重度")
        st.dataframe(cross, use_container_width=True)
    else:
        st.info("人工复核CSV不可用；运行时告警与研判页面不受影响。")

    st.subheader("V1.1语义黄金评估")
    behavior = bundle.semantic_metrics.get("behavior_tag_metrics", {})
    if behavior:
        rows = []
        for tag, metrics in behavior.items():
            rows.append({
                "语义标签": tag,
                "期望数量": metrics.get("expected_count"),
                "正确识别": metrics.get("correct_count"),
                "漏识别": metrics.get("missed_count"),
                "非预期识别": metrics.get("unexpected_count"),
            })
        st.dataframe(pd.DataFrame(rows), hide_index=True, use_container_width=True)
    else:
        st.info("语义黄金评估文件不可用。")
    st.info("黄金标签只用于离线评估，未参与运行时推断。")

    st.subheader("当前评估限制")
    st.markdown(
        "- 没有生产正常行为样本；\n"
        "- 没有真实资产重要性；\n"
        "- 没有真实处置结果；\n"
        "- 不能计算生产环境误报率或真实攻击成功率；\n"
        "- 当前样本来自攻击模拟环境。"
    )


def render_project_info(bundle: DashboardData):
    st.title("项目说明")
    st.subheader("项目目标")
    st.markdown(
        "SecCopilot用于展示安全告警自动化研判、安全运营提效、可解释AI安全应用，"
        "面向AI安全和安全智能化相关求职场景。"
    )
    st.subheader("技术架构")
    _tag_lines(["Python 3.11", "Streamlit", "Pydantic", "Pandas", "PyYAML", "unittest", "Markdown", "JSONL"])
    st.subheader("版本信息")
    st.dataframe(pd.DataFrame(version_rows(v1_1_version_info())), hide_index=True, use_container_width=True)
    st.subheader("当前安全边界")
    st.markdown(
        "- 不执行攻击载荷，不自动处置，不连接生产环境；\n"
        "- 不调用在线威胁情报或大模型；\n"
        "- 不保存或展示完整命令行、完整解码载荷；\n"
        "- 人工标签不参与运行时研判；\n"
        "- 界面只读，不提供业务数据写回。"
    )
    st.subheader("当前限制")
    st.markdown(
        "- 只支持Sysmon Event ID 1和当前T1059.001数据；\n"
        "- 只实现两条确定性检测规则；\n"
        "- 缺少生产正常样本和资产重要性；\n"
        "- 不能替代人工安全分析人员。"
    )
    if bundle.errors:
        st.subheader("数据加载错误")
        for error in bundle.errors:
            st.error(error)


def render_footer():
    st.divider()
    st.caption(DISCLAIMER)

"""Chinese read-only Streamlit views for SecCopilot V1.1 artifacts."""

from collections import Counter
from typing import Dict, Iterable, List, Sequence, Tuple

import altair as alt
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
from .dashboard_styles import (
    render_definition_grid,
    render_info_banner,
    render_metric_cards,
    render_page_header,
    render_pipeline,
    render_risk_badge,
    render_risk_cards,
    render_section_header,
    render_tags,
    render_version_cards,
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
BLUE_PALETTE = ("#2563EB", "#60A5FA", "#93C5FD", "#BFDBFE", "#1D4ED8")
RISK_COLORS = {
    "critical": "#DC2626",
    "high": "#EA580C",
    "medium": "#D97706",
    "low": "#16A34A",
}


def _count_chart(
    title: str,
    counts: Dict[str, int],
    order: Iterable[str] = None,
    colors: Sequence[str] = BLUE_PALETTE,
    height: int = 230,
) -> None:
    keys = list(order or counts.keys())
    frame = pd.DataFrame({"类别": keys, "数量": [int(counts.get(key, 0)) for key in keys]})
    palette = list(colors) or list(BLUE_PALETTE)
    color_range = [palette[index % len(palette)] for index in range(len(keys))]
    chart = (
        alt.Chart(frame)
        .mark_bar(cornerRadiusTopLeft=5, cornerRadiusTopRight=5, size=34)
        .encode(
            x=alt.X("类别:N", sort=keys, title=None, axis=alt.Axis(labelAngle=0, labelLimit=150)),
            y=alt.Y("数量:Q", title=None, axis=alt.Axis(tickMinStep=1)),
            color=alt.Color(
                "类别:N",
                scale=alt.Scale(domain=keys, range=color_range),
                legend=None,
            ),
            tooltip=[alt.Tooltip("类别:N"), alt.Tooltip("数量:Q")],
        )
        .properties(height=height)
        .configure_view(strokeOpacity=0)
        .configure_axis(
            domain=False,
            gridColor="#EEF2F6",
            gridOpacity=1,
            labelColor="#667085",
            labelFontSize=11,
            tickColor="#E5E7EB",
            titleColor="#667085",
        )
    )
    with st.container(border=True):
        st.markdown("**%s**" % title)
        st.altair_chart(chart, use_container_width=True)


def _comparison_chart(frame: pd.DataFrame, category: str, value: str, series: str, height: int = 250) -> None:
    chart = (
        alt.Chart(frame)
        .mark_bar(cornerRadiusTopLeft=4, cornerRadiusTopRight=4)
        .encode(
            x=alt.X("%s:N" % category, title=None, axis=alt.Axis(labelAngle=-25, labelLimit=140)),
            y=alt.Y("%s:Q" % value, title=None, axis=alt.Axis(tickMinStep=1)),
            xOffset="%s:N" % series,
            color=alt.Color(
                "%s:N" % series,
                scale=alt.Scale(domain=["V1", "V1.1"], range=["#CBD5E1", "#2563EB"]),
                legend=alt.Legend(title=None, orient="top"),
            ),
            tooltip=[category, series, value],
        )
        .properties(height=height)
        .configure_view(strokeOpacity=0)
        .configure_axis(
            domain=False,
            gridColor="#EEF2F6",
            labelColor="#667085",
            tickColor="#E5E7EB",
        )
    )
    st.altair_chart(chart, use_container_width=True)


def _tag_lines(values, empty="无", tone="") -> None:
    if not values:
        st.caption(empty)
        return
    render_tags(values, tone=tone)


def _list_items(values: Iterable[str], ordered: bool = False) -> None:
    values = list(values or [])
    if not values:
        st.caption("暂无")
        return
    for index, value in enumerate(values, 1):
        prefix = "%d." % index if ordered else "•"
        st.markdown("%s %s" % (prefix, value))


def render_overview(bundle: DashboardData) -> None:
    st.title("SecCopilot 安全告警智能研判系统")
    st.caption("Security Alert Triage & Analysis · 确定性、可解释、可复现的安全分析作品集")
    render_tags(["V1.1", "READ ONLY", "Python 3.11", "160 Tests"], tone="blue")
    st.markdown(
        "基于公开 **Splunk Attack Data** 的 Sysmon 日志，完成事件标准化、规则检测、风险排序、"
        "安全语义提取、本地知识检索与规则化研判。"
    )

    rows = build_alert_rows(bundle)
    detection = bundle.regression_baseline.get("detection", {})
    risk_counts = ordered_counts([row.get("system_risk_level") for row in rows])

    render_section_header("核心处理结果", "从 21,926 条真实日志事件收敛到 29 条需要人工复核的优先告警")
    render_metric_cards(
        [
            ("Raw Events", "{:,}".format(int(detection.get("logical_events") or 0)), "原始 Sysmon 逻辑事件"),
            ("Event ID 1", "{:,}".format(int(detection.get("event_id_1_events") or 0)), "进程创建候选事件"),
            ("PowerShell", "{:,}".format(int(detection.get("powershell_processes") or 0)), "确认的解释器进程"),
            ("Prioritized Alerts", "{:,}".format(len(rows)), "去重聚合后的候选告警"),
        ],
        emphasis_index=3,
    )

    render_section_header("风险摘要", "评分用于人工调查优先级排序，不表示攻击成功概率")
    render_risk_cards(risk_counts)

    render_section_header("Detection Pipeline", "每一阶段均使用冻结配置或确定性逻辑，展示层只读取已生成产物")
    render_pipeline(
        [
            ("Event Parsing", "事件标准化"),
            ("Detection", "规则检测"),
            ("Risk Scoring", "风险评分"),
            ("Semantic Analysis", "安全语义"),
            ("Knowledge", "本地检索"),
            ("Assessment", "规则研判"),
        ]
    )

    rule_counts = Counter(rule for row in rows for rule in row["matched_rule_ids"])
    tag_counts = Counter(tag for row in rows for tag in row["behavior_tags"])
    confidence_counts = Counter(row["semantic_confidence"] for row in rows)

    render_section_header("Analytics", "冻结检测基线与 V1.1 语义增强的只读汇总")
    left, right = st.columns(2, gap="large")
    with left:
        _count_chart(
            "风险等级分布",
            risk_counts,
            ("critical", "high", "medium"),
            tuple(RISK_COLORS[level] for level in ("critical", "high", "medium")),
        )
    with right:
        _count_chart("检测规则命中", dict(rule_counts), colors=("#2563EB", "#60A5FA"))
    left, right = st.columns(2, gap="large")
    with left:
        _count_chart("行为语义标签", dict(tag_counts), height=265)
    with right:
        _count_chart(
            "研判置信度",
            dict(confidence_counts),
            ("high", "medium", "low"),
            ("#2563EB", "#60A5FA", "#CBD5E1"),
            height=265,
        )

    render_info_banner(
        "数据边界：当前演示基于 Splunk Attack Data 攻击测试样本，不代表生产环境安全态势、真实检出率或误报率。",
        tone="amber",
    )


def _filter_controls(rows: List[Dict[str, object]]):
    first = st.columns(4)
    risk = first[0].multiselect("Risk", RISK_LEVEL_ORDER, placeholder="全部风险等级")
    rules = first[1].multiselect(
        "Rule", sorted({value for row in rows for value in row["matched_rule_ids"]}), placeholder="全部规则"
    )
    confidence = first[2].multiselect("Confidence", ["high", "medium", "low"], placeholder="全部置信度")
    query = first[3].text_input("Search", placeholder="输入 alert_id")
    tags = st.multiselect("行为标签", sorted({value for row in rows for value in row["behavior_tags"]}))
    c1, c2, c3 = st.columns(3)
    process = c1.multiselect("进程名称", sorted({row["process_name"] for row in rows if row["process_name"]}))
    parent = c2.multiselect("父进程名称", sorted({row["parent_process_name"] for row in rows if row["parent_process_name"]}))
    computers = c3.multiselect("主机", sorted({row["computer"] for row in rows if row["computer"]}))
    bottom = st.columns([1, 2])
    multi_rule = bottom[0].checkbox("仅显示多规则告警")
    sort_mode = bottom[1].selectbox("排序", [SORT_SCORE_DESC, SORT_TIME_DESC, SORT_TIME_ASC])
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


def render_alert_center(bundle: DashboardData) -> None:
    rows = build_alert_rows(bundle)
    render_page_header(
        "告警中心",
        "%d 条已排序候选告警 · 只读筛选与快速下钻" % len(rows),
        eyebrow="SOC WORKSPACE",
        badges=("V1.1", "29 PRIORITIZED ALERTS"),
    )
    if not rows:
        st.error("当前没有可展示的V1.1告警。")
        return
    with st.expander("筛选条件", expanded=True):
        options = _filter_controls(rows)
    filtered = filter_alert_rows(rows, **options)
    scores = [int(row["system_risk_score"]) for row in filtered]
    render_metric_cards(
        [
            ("Results", len(filtered), "当前筛选结果"),
            ("Average Score", "%.1f" % (sum(scores) / len(scores)) if scores else "—", "平均风险分"),
            ("Highest Score", max(scores) if scores else "—", "当前最高风险分"),
            ("Multi-rule", sum(len(row["matched_rule_ids"]) > 1 for row in filtered), "同时命中两条规则"),
        ]
    )

    render_section_header("Prioritized Alerts", "风险颜色仅用于严重度标识，告警仍需人工复核")
    table_rows = []
    for row in filtered:
        table_rows.append({
            "Risk": str(row["system_risk_level"]).upper(),
            "Score": row["system_risk_score"],
            "Alert ID": row["alert_id"],
            "Host": row["computer"],
            "Process": row["process_name"],
            "Parent": row["parent_process_name"],
            "Rule": list_text(row["matched_rule_ids"]),
            "Semantic Summary": list_text(row["behavior_tags"]),
            "Confidence": row["semantic_confidence"],
        })
    st.dataframe(
        pd.DataFrame(table_rows),
        use_container_width=True,
        hide_index=True,
        column_config={
            "Score": st.column_config.ProgressColumn("Score", min_value=0, max_value=100, format="%d"),
            "Alert ID": st.column_config.TextColumn("Alert ID", width="medium"),
            "Semantic Summary": st.column_config.TextColumn("Semantic Summary", width="large"),
        },
    )
    if filtered:
        action_left, action_right = st.columns([3, 1])
        selected = action_left.selectbox(
            "选择告警查看详情",
            [row["alert_id"] for row in filtered],
            format_func=lambda value: "%s · %s · %s分" % (
                value,
                next(row["system_risk_level"] for row in filtered if row["alert_id"] == value),
                next(row["system_risk_score"] for row in filtered if row["alert_id"] == value),
            ),
        )
        if action_right.button("进入告警详情", type="primary", use_container_width=True):
            st.session_state["selected_alert_id"] = selected
            st.session_state["next_page"] = "告警详情"
            st.rerun()


def _render_rule(rule: Dict[str, object]) -> None:
    with st.expander("%s · %s" % (rule.get("rule_id"), rule.get("rule_name")), expanded=True):
        evidence = safe_mapping_for_display(rule.get("evidence"))
        if "command_line_summary" in evidence:
            evidence["command_line_summary"] = "仅保存哈希与长度；界面不展示命令原文"
        render_definition_grid(
            [
                ("Rule ID", rule.get("rule_id")),
                ("Base Severity", rule.get("base_severity")),
                ("Matched Indicators", list_text(rule.get("matched_indicators"))),
                ("Source Record", evidence.get("original_record_index") or evidence.get("source_record_index")),
            ]
        )
        st.markdown("**规则说明**")
        st.write(rule.get("rule_description"))
        st.markdown("**证据摘要**")
        render_definition_grid([(str(key), value) for key, value in evidence.items()])
        st.caption("可能误报：%s" % (rule.get("false_positive_notes") or "暂无说明"))


def render_alert_detail(bundle: DashboardData) -> None:
    rows = build_alert_rows(bundle)
    render_page_header(
        "告警详情",
        "将检测事实、风险解释、安全语义与规则化研判分层展示",
        eyebrow="ALERT INVESTIGATION",
        badges=("READ ONLY", "NEEDS REVIEW"),
    )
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

    top_left, top_right = st.columns([3, 1])
    with top_left:
        st.caption("ALERT ID")
        st.code(alert_id, language=None)
    with top_right:
        st.caption("SYSTEM PRIORITY")
        render_risk_badge(risk.get("risk_level"), risk.get("total_score"))

    render_section_header("Detection Context", "直接来自候选安全告警的已确认字段")
    context_left, context_right = st.columns(2, gap="large")
    with context_left:
        with st.container(border=True):
            st.markdown("**Execution Context**")
            render_definition_grid(
                [
                    ("Host", alert.get("computer")),
                    ("Account", alert.get("account_name")),
                    ("Process", alert.get("process_name")),
                    ("Parent Process", alert.get("parent_process_name")),
                    ("MITRE Technique", alert.get("mitre_technique")),
                    ("Status", alert.get("status")),
                ]
            )
    with context_right:
        with st.container(border=True):
            st.markdown("**Risk Assessment**")
            render_definition_grid(
                [
                    ("Base Rule Score", risk.get("base_rule_score")),
                    ("Multi-rule Bonus", risk.get("multi_rule_bonus")),
                    ("Indicator Bonus", risk.get("indicator_bonus")),
                    ("Total Score", risk.get("total_score")),
                    ("Risk Level", str(risk.get("risk_level") or "").upper()),
                    ("Scoring Version", risk.get("scoring_version")),
                ]
            )

    render_section_header("规则命中", "确定性规则命中表示可疑迹象，不代表行为成功")
    for rule in alert.get("matched_rules") or []:
        _render_rule(rule)

    with st.container(border=True):
        st.markdown("**风险分构成**")
        _list_items(risk.get("score_reasons"))
        render_info_banner("风险分仅用于人工调查优先级排序，不代表攻击成功概率。", tone="blue")

    render_section_header("Security Semantics", "V1.1 在原始命令仍在内存时提取结构化语义，不保存完整命令或解码载荷")
    semantic_left, semantic_right = st.columns(2, gap="large")
    with semantic_left:
        with st.container(border=True):
            st.markdown("**工具与行为标签**")
            _tag_lines(semantic.get("tool_indicators"), tone="blue")
            _tag_lines(semantic.get("behavior_tags"), tone="blue")
            st.markdown("**技术指标**")
            _tag_lines(semantic.get("technique_indicators"))
            st.markdown("**执行指标**")
            _tag_lines(semantic.get("execution_indicators"))
    with semantic_right:
        with st.container(border=True):
            render_definition_grid(
                [
                    ("Payload Visibility", semantic.get("payload_visibility")),
                    ("Semantic Confidence", semantic.get("semantic_confidence")),
                    ("Decoded Available", semantic.get("decoded_payload_available")),
                    ("Decode Status", semantic.get("decode_status")),
                ]
            )
            st.markdown("**提取理由**")
            _list_items(semantic.get("semantic_reasons"))
            st.markdown("**未知项**")
            _list_items(semantic.get("semantic_uncertainties"))

    render_section_header("Rule-based Assessment", "事实、推断与未知信息明确分离")
    if assessment:
        assessment_left, assessment_right = st.columns([1.15, .85], gap="large")
        with assessment_left:
            with st.container(border=True):
                st.markdown("**研判摘要**")
                st.write(assessment.get("assessment_summary"))
                st.markdown("**风险解释**")
                st.write(assessment.get("risk_interpretation"))
                st.markdown("**调查步骤**")
                _list_items(assessment.get("investigation_steps"), ordered=True)
                st.markdown("**处置考虑**")
                _list_items(assessment.get("response_considerations"))
        with assessment_right:
            with st.container(border=True):
                st.markdown("**已确认事实**")
                facts = safe_mapping_for_display(assessment.get("facts"))
                facts.pop("command_line_summary", None)
                core_fact_keys = (
                    "alert_time", "computer", "account_name", "process_name",
                    "parent_process_name", "matched_rule_ids", "system_risk_score", "system_risk_level",
                )
                render_definition_grid([(key, list_text(facts.get(key)) if isinstance(facts.get(key), list) else facts.get(key)) for key in core_fact_keys])
                st.markdown("**主要不确定性**")
                _list_items((assessment.get("uncertainties") or [])[:5])

        st.markdown("**Knowledge References**")
        references = assessment.get("knowledge_references") or []
        for reference in references:
            with st.expander("%s · %s" % (reference.get("knowledge_id"), reference.get("title"))):
                st.write(reference.get("summary"))
                st.caption(
                    "检索分 %.3f · %s"
                    % (float(reference.get("retrieval_score") or 0), list_text(reference.get("match_reasons")))
                )
    else:
        st.warning("该告警当前没有关联到规则化研判结果，基础告警信息仍可查看。")

    render_section_header("离线人工复核", "评估数据与运行时检测、语义提取和研判严格隔离")
    render_info_banner("以下内容仅供离线评估，不参与运行时检测与研判。", tone="amber")
    review = find_review(bundle, alert_id)
    if review:
        fields = ["review_status", "human_label", "human_severity", "review_reason", "reviewer_notes"]
        render_definition_grid([(field, review.get(field) or "未填写") for field in fields])
    else:
        st.info("当前未加载离线人工复核结果。")

    st.caption(
        "版本：Alert %s / Rule %s / Scoring %s / Pipeline %s / Semantic %s"
        % (
            scored.get("alert_schema_version"),
            scored.get("rule_set_version"),
            scored.get("scoring_version"),
            scored.get("pipeline_version"),
            scored.get("semantic_summary_version"),
        )
    )


def render_version_comparison(bundle: DashboardData) -> None:
    render_page_header(
        "V1 与 V1.1",
        "在冻结检测和评分基线的前提下增强解释能力",
        eyebrow="VERSION EVOLUTION",
        badges=("29 ALERTS UNCHANGED", "RULES UNCHANGED", "RISK UNCHANGED"),
    )
    render_version_cards()
    render_info_banner(
        "V1.1 保留相同 alert_id、规则命中、风险分与风险等级；新增结构化工具、行为与上下文语义。",
        tone="blue",
    )

    metrics = bundle.semantic_metrics
    behavior = metrics.get("behavior_tag_metrics", {})
    comparison_rows = [
        ("告警数量", str(len(bundle.v1_scored_alerts)), str(len(bundle.v1_1_scored_alerts))),
        ("检测规则", "冻结", "不变"),
        ("风险结果", "冻结", "不变"),
        ("结构化语义", "有限", "工具 / 行为 / 上下文"),
        ("Base64 分析", "无", "受限只读分析"),
        ("完整载荷保存", "否", "否"),
    ]
    render_section_header("Capability Comparison", "V1.1 增强上下文，但不改变 29 个候选告警")
    st.dataframe(
        pd.DataFrame(comparison_rows, columns=["Capability", "V1", "V1.1"]),
        hide_index=True,
        use_container_width=True,
    )

    semantic_rows = [
        ("Mimikatz", 0, behavior.get("credential_dumping", {}).get("actual_count", 0)),
        ("SharpHound", 0, behavior.get("domain_recon", {}).get("actual_count", 0)),
        ("Reverse Shell", 0, behavior.get("reverse_shell", {}).get("actual_count", 0)),
        ("AppPathBypass", 0, behavior.get("app_path_bypass", {}).get("actual_count", 0)),
        ("Registry Script", 0, behavior.get("registry_script_execution", {}).get("actual_count", 0)),
        ("NTFS ADS", 0, behavior.get("ntfs_ads_execution", {}).get("actual_count", 0)),
        ("Low-impact Marker", 0, behavior.get("low_impact_test_marker", {}).get("actual_count", 0)),
    ]
    render_section_header("Semantic Coverage", "基于同一组 Splunk Attack Data 测试告警的离线覆盖对比")
    chart_frame = pd.DataFrame(semantic_rows, columns=["语义", "V1", "V1.1"]).melt(
        id_vars="语义", var_name="版本", value_name="数量"
    )
    with st.container(border=True):
        _comparison_chart(chart_frame, "语义", "数量", "版本", height=270)

    comparison_left, comparison_right = st.columns(2, gap="large")
    with comparison_left:
        with st.container(border=True):
            st.markdown("**知识检索变化**")
            if bundle.knowledge_statistics:
                knowledge_frame = pd.DataFrame(bundle.knowledge_statistics)
                visible = [column for column in ("behavior_tag", "v1_top3", "v1_1_top3") if column in knowledge_frame]
                st.dataframe(knowledge_frame[visible], hide_index=True, use_container_width=True)
            else:
                st.info("当前未加载知识检索对比文件。")
    with comparison_right:
        with st.container(border=True):
            st.markdown("**研判置信度变化**")
            confidence = metrics.get("confidence_comparison", {})
            if confidence:
                confidence_frame = pd.DataFrame(confidence).reindex(["high", "medium", "low"]).fillna(0)
                confidence_frame.index.name = "置信度"
                melted = confidence_frame.reset_index().melt(id_vars="置信度", var_name="版本", value_name="数量")
                _comparison_chart(melted, "置信度", "数量", "版本", height=220)
            else:
                st.info("当前未加载置信度对比。")

    decode = metrics.get("decode_metrics", {})
    render_section_header("安全解码边界", "离线只读、输入输出受限，不执行或持久化完整载荷")
    render_metric_cards(
        [
            ("Attempted", decode.get("attempted_count", "—"), "识别到编码参数"),
            ("Decoded", decode.get("success_count", "—"), "安全解码成功"),
            ("Failed", decode.get("failure_count", "—"), "解码失败"),
            ("Too Large", decode.get("too_large_count", "—"), "超过安全上限"),
        ]
    )
    render_info_banner(
        "仅识别独立 -EncodedCommand / -enc 参数；不调用 PowerShell、不执行载荷、不保存完整解码文本。以上是测试样本语义覆盖提升，不是生产准确率提升。",
        tone="amber",
    )


def render_reports(bundle: DashboardData) -> None:
    render_page_header(
        "研判报告",
        "以只读 Markdown 文档呈现汇总研判与单条告警调查上下文",
        eyebrow="ASSESSMENT REPORTS",
        badges=("29 REPORTS", "MARKDOWN", "READ ONLY"),
    )
    report_tab, summary_tab = st.tabs(["单条告警报告", "汇总报告"])
    with report_tab:
        if not bundle.report_ids:
            st.warning("未找到单条Markdown报告。")
        else:
            selected = st.selectbox("选择 Alert ID", bundle.report_ids, key="report_alert_id")
            scored = find_scored_alert(bundle, selected)
            if scored:
                risk = scored["risk_assessment"]
                render_definition_grid(
                    [
                        ("Alert ID", selected),
                        ("Severity", str(risk.get("risk_level") or "").upper()),
                        ("System Score", risk.get("total_score")),
                        ("Document", "Generated rule-based assessment"),
                    ]
                )
            try:
                report = read_safe_report(bundle.project_root / REPORT_DIRECTORY, selected)
            except (ValueError, FileNotFoundError, OSError, UnicodeError) as exc:
                st.error(str(exc))
            else:
                with st.container(border=True):
                    st.markdown(report)
                st.download_button(
                    "下载当前 Markdown 报告",
                    data=report.encode("utf-8"),
                    file_name=selected + ".md",
                    mime="text/markdown",
                )
    with summary_tab:
        if bundle.summary_report:
            with st.container(border=True):
                st.markdown(bundle.summary_report)
        else:
            st.warning("汇总报告文件缺失，其他页面仍可使用。")


def render_offline_evaluation(bundle: DashboardData) -> None:
    render_page_header(
        "离线评估",
        "Evaluation artifacts are read-only and are not used by runtime inference.",
        eyebrow="OFFLINE EVALUATION",
        badges=("HUMAN REVIEW ISOLATED", "GOLD SET OFFLINE ONLY"),
    )
    render_info_banner(
        "评估产物只用于观察规则化研判与人工复核的一致性，不参与运行时检测、评分、语义提取或知识检索。",
        tone="blue",
    )
    render_info_banner("以下结果来自攻击测试样本，不代表生产环境准确率、误报率或真实攻击检出率。", tone="amber")

    reviews = bundle.review_rows
    if reviews:
        label_counts = Counter(row.get("human_label") for row in reviews)
        severity_counts = Counter(row.get("human_severity") for row in reviews)
        render_section_header("人工复核分布", "29 条测试告警已完成离线复核")
        left, right = st.columns(2, gap="large")
        with left:
            _count_chart(
                "人工标签",
                dict(label_counts),
                ("likely_true_positive", "unclear", "likely_benign"),
                ("#2563EB", "#94A3B8", "#16A34A"),
            )
        with right:
            _count_chart(
                "人工严重度",
                dict(severity_counts),
                ("critical", "high", "medium", "low"),
                tuple(RISK_COLORS[level] for level in ("critical", "high", "medium", "low")),
            )

        differences = [
            severity_difference(row.get("system_risk_level"), row.get("human_severity"))
            for row in reviews
        ]
        render_metric_cards(
            [
                ("Aligned", sum(value == 0 for value in differences), "系统与人工一致"),
                ("System Higher", sum(value is not None and value > 0 for value in differences), "系统高于人工"),
                ("System Lower", sum(value is not None and value < 0 for value in differences), "系统低于人工"),
                ("> 1 Level", sum(value is not None and abs(value) > 1 for value in differences), "差异超过一级"),
            ]
        )
        cross = pd.crosstab(
            pd.Series([row.get("system_risk_level") for row in reviews], name="系统风险"),
            pd.Series([row.get("human_severity") for row in reviews], name="人工严重度"),
        ).reindex(index=RISK_LEVEL_ORDER, columns=("critical", "high", "medium", "low"), fill_value=0)
        render_section_header("系统风险 × 人工严重度", "用于观察排序偏差，不用于计算生产误报率")
        st.dataframe(cross, use_container_width=True)
    else:
        st.info("人工复核CSV不可用；运行时告警与研判页面不受影响。")

    render_section_header("V1.1 语义黄金评估", "黄金标签仅用于离线评估，运行时模块禁止读取")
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

    render_section_header("Evaluation Boundaries")
    render_definition_grid(
        [
            ("Production baseline", "无生产正常行为样本"),
            ("Asset criticality", "未接入真实资产重要性"),
            ("Response outcome", "无真实处置结果"),
            ("Dataset scope", "Splunk Attack Data 攻击模拟环境"),
        ]
    )


def render_project_info(bundle: DashboardData) -> None:
    render_page_header(
        "项目说明",
        "SecCopilot 的范围、设计原则、数据来源与工程边界",
        eyebrow="PROJECT BRIEF",
        badges=("DETERMINISTIC", "EXPLAINABLE", "REPRODUCIBLE", "READ ONLY"),
    )
    left, right = st.columns(2, gap="large")
    with left:
        with st.container(border=True):
            st.markdown("### Scope")
            st.write(
                "面向 AI 安全与安全智能化求职场景，展示从真实 Sysmon 日志到候选告警、"
                "风险排序和规则化研判的最小闭环。"
            )
            render_definition_grid(
                [
                    ("Event", "Sysmon Event ID 1"),
                    ("Technique", "T1059.001 PowerShell"),
                    ("Rules", "SC-PS-001 / SC-PS-004"),
                    ("Alerts", "29 prioritized alerts"),
                ]
            )
        with st.container(border=True):
            st.markdown("### Data Provenance")
            st.write("数据来自公开 Splunk Attack Data 攻击测试集，上游完整日志不提交到项目仓库。")
            render_definition_grid(
                [
                    ("Source", "Splunk Attack Data"),
                    ("Upstream License", "Apache License 2.0"),
                    ("Project License", "MIT"),
                    ("Mode", "Read-only demonstration"),
                ]
            )
    with right:
        with st.container(border=True):
            st.markdown("### Design Principles")
            render_tags(["Deterministic", "Explainable", "Reproducible", "Read-only", "Regression-tested"], tone="blue")
            _list_items(
                [
                    "检测和评分使用确定性规则，结果可逐项解释。",
                    "V1 冻结基线，V1.1 只增强结构化安全语义。",
                    "人工复核与运行时推断严格隔离。",
                    "展示层不读取原始日志，也不写回业务数据。",
                ]
            )
        with st.container(border=True):
            st.markdown("### Limitations")
            _list_items(
                [
                    "只支持 Sysmon Event ID 1 与当前 T1059.001 数据。",
                    "仅实现两条确定性 PowerShell 检测规则。",
                    "缺少生产正常样本、资产重要性与跨事件上下文。",
                    "不调用大模型、在线情报或自动处置。",
                ]
            )

    render_section_header("Version Matrix", "集中记录候选事件、告警、规则、评分、语义与报告版本")
    st.dataframe(pd.DataFrame(version_rows(v1_1_version_info())), hide_index=True, use_container_width=True)
    render_section_header("Testing & Safety")
    render_metric_cards(
        [
            ("Full Tests", 160, "完整数据环境"),
            ("Clean Clone", 155, "公开测试通过"),
            ("Integration", 5, "缺少上游数据时跳过"),
            ("Write Actions", 0, "Dashboard 业务写操作"),
        ]
    )
    if bundle.errors:
        render_section_header("数据加载错误")
        for error in bundle.errors:
            st.error(error)


def render_footer() -> None:
    st.divider()
    st.caption(DISCLAIMER)

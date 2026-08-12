"""SecCopilot V1.1 read-only Streamlit demonstration application."""

from pathlib import Path

import streamlit as st

from src.dashboard_data import PROJECT_ROOT, load_dashboard_data
from src.dashboard_views import (
    render_alert_center,
    render_alert_detail,
    render_footer,
    render_offline_evaluation,
    render_overview,
    render_project_info,
    render_reports,
    render_version_comparison,
)


PAGES = {
    "项目概览": render_overview,
    "告警中心": render_alert_center,
    "告警详情": render_alert_detail,
    "V1与V1.1对比": render_version_comparison,
    "研判报告": render_reports,
    "离线评估": render_offline_evaluation,
    "项目说明": render_project_info,
}


@st.cache_data(show_spinner="正在只读加载现有V1/V1.1结果…")
def cached_dashboard_data(project_root: str):
    return load_dashboard_data(Path(project_root))


def main():
    st.set_page_config(
        page_title="SecCopilot V1.1 Read-only Demo",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    st.markdown(
        """<style>
        .block-container {padding-top: 1.8rem; padding-bottom: 2rem;}
        [data-testid="stMetric"] {border: 1px solid #d9dee7; border-radius: 0.5rem; padding: 0.7rem;}
        </style>""",
        unsafe_allow_html=True,
    )
    if "next_page" in st.session_state:
        st.session_state["navigation"] = st.session_state.pop("next_page")

    st.sidebar.title("SecCopilot")
    st.sidebar.caption("V1.1 Read-only Demo")
    page = st.sidebar.radio("导航", list(PAGES), key="navigation")
    st.sidebar.info("只读展示：不会重新检测、评分、编辑或处置告警。")

    bundle = cached_dashboard_data(str(PROJECT_ROOT))
    if bundle.errors:
        st.error("部分关键展示数据不可用。应用不会自动生成或修改数据。")
        with st.expander("查看数据加载错误"):
            for error in bundle.errors:
                st.write("- %s" % error)
    if bundle.warnings:
        with st.sidebar.expander("可选数据提示"):
            for warning in bundle.warnings:
                st.write("- %s" % warning)

    try:
        PAGES[page](bundle)
    except Exception as exc:
        st.error("页面展示失败：%s" % exc)
        st.info("源数据未被修改。请检查相应V1.1输出文件是否完整。")
    render_footer()


if __name__ == "__main__":
    main()

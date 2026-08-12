"""Small reusable presentation helpers for the read-only Streamlit dashboard."""

from html import escape
from typing import Iterable, Mapping, Sequence, Tuple

import streamlit as st


GLOBAL_STYLES = r"""
<style>
:root {
  --sc-bg: #F7F9FC;
  --sc-surface: #FFFFFF;
  --sc-text: #111827;
  --sc-muted: #667085;
  --sc-subtle: #98A2B3;
  --sc-border: #E5E7EB;
  --sc-blue: #2563EB;
  --sc-blue-dark: #1D4ED8;
  --sc-blue-soft: #EFF6FF;
  --sc-critical: #DC2626;
  --sc-critical-soft: #FEF2F2;
  --sc-high: #EA580C;
  --sc-high-soft: #FFF7ED;
  --sc-medium: #D97706;
  --sc-medium-soft: #FFFBEB;
  --sc-success: #16A34A;
}

html, body, [class*="css"] {
  color: var(--sc-text);
}

[data-testid="stAppViewContainer"],
[data-testid="stMain"] {
  background: var(--sc-bg);
}

.block-container {
  max-width: 1380px;
  padding-top: 2rem;
  padding-bottom: 3rem;
  padding-left: 2.1rem;
  padding-right: 2.1rem;
}

h1, h2, h3 {
  color: var(--sc-text);
  letter-spacing: -0.025em;
}

h1 {
  font-size: clamp(2rem, 3vw, 2.35rem) !important;
  line-height: 1.18 !important;
  font-weight: 720 !important;
  margin-bottom: .45rem !important;
}

h2 {
  font-size: 1.45rem !important;
  font-weight: 680 !important;
}

h3 {
  font-size: 1rem !important;
  font-weight: 650 !important;
}

p, li, label, [data-testid="stCaptionContainer"] {
  line-height: 1.65;
}

[data-testid="stSidebar"] {
  background: #FFFFFF;
  border-right: 1px solid var(--sc-border);
}

[data-testid="stSidebar"] > div:first-child {
  padding-top: 1.25rem;
}

[data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] {
  gap: .35rem;
}

[data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] label {
  min-height: 2.65rem;
  padding: .62rem .78rem;
  border-radius: 10px;
  color: #475467;
  transition: background-color .14s ease, color .14s ease;
}

[data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] label:hover {
  background: #F8FAFC;
  color: var(--sc-text);
}

[data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] label:has(input:checked) {
  background: var(--sc-blue-soft);
  color: var(--sc-blue-dark);
  font-weight: 650;
}

[data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] label [data-testid="stMarkdownContainer"] {
  margin-left: -.45rem;
}

[data-testid="stSidebar"] [data-testid="stExpander"] {
  border-color: var(--sc-border);
  box-shadow: none;
}

.sc-sidebar-brand {
  padding: .3rem .25rem 1.1rem;
  border-bottom: 1px solid var(--sc-border);
  margin-bottom: 1rem;
}

.sc-sidebar-name {
  color: var(--sc-text);
  font-size: 1.18rem;
  font-weight: 750;
  letter-spacing: -.02em;
}

.sc-sidebar-meta {
  color: var(--sc-muted);
  font-size: .76rem;
  margin-top: .2rem;
}

.sc-sidebar-status {
  display: inline-flex;
  align-items: center;
  gap: .35rem;
  margin-top: .7rem;
  padding: .28rem .55rem;
  border: 1px solid #BFDBFE;
  border-radius: 999px;
  background: var(--sc-blue-soft);
  color: var(--sc-blue-dark);
  font-size: .68rem;
  font-weight: 750;
  letter-spacing: .06em;
}

.sc-sidebar-status::before {
  content: "";
  width: .42rem;
  height: .42rem;
  border-radius: 999px;
  background: var(--sc-success);
}

.sc-readonly-note {
  margin-top: 1rem;
  padding: .8rem .85rem;
  border: 1px solid var(--sc-border);
  border-radius: 10px;
  background: #F8FAFC;
  color: var(--sc-muted);
  font-size: .75rem;
  line-height: 1.55;
}

.sc-page-header {
  margin: .1rem 0 1.55rem;
}

.sc-eyebrow {
  color: var(--sc-blue-dark);
  font-size: .72rem;
  font-weight: 760;
  letter-spacing: .09em;
  text-transform: uppercase;
  margin-bottom: .45rem;
}

.sc-page-title {
  color: var(--sc-text);
  font-size: clamp(2rem, 3vw, 2.35rem);
  line-height: 1.18;
  font-weight: 730;
  letter-spacing: -.035em;
  margin: 0;
}

.sc-page-description {
  max-width: 790px;
  color: var(--sc-muted);
  font-size: .94rem;
  line-height: 1.7;
  margin-top: .55rem;
}

.sc-pill-row {
  display: flex;
  flex-wrap: wrap;
  gap: .45rem;
  margin-top: .85rem;
}

.sc-pill, .sc-tag {
  display: inline-flex;
  align-items: center;
  border: 1px solid var(--sc-border);
  border-radius: 999px;
  background: #FFFFFF;
  color: #475467;
  font-size: .73rem;
  font-weight: 620;
  line-height: 1;
}

.sc-pill { padding: .4rem .62rem; }
.sc-tag { padding: .36rem .58rem; margin: .16rem .24rem .16rem 0; }
.sc-pill.blue, .sc-tag.blue { background: var(--sc-blue-soft); border-color: #BFDBFE; color: var(--sc-blue-dark); }
.sc-pill.green, .sc-tag.green { background: #F0FDF4; border-color: #BBF7D0; color: #15803D; }

.sc-section {
  margin: 2rem 0 .85rem;
}

.sc-section-title {
  color: var(--sc-text);
  font-size: 1.25rem;
  font-weight: 690;
  letter-spacing: -.025em;
}

.sc-section-kicker {
  color: var(--sc-muted);
  font-size: .82rem;
  margin-top: .2rem;
}

.sc-metric-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: .9rem;
}

.sc-metric-card, .sc-risk-card, .sc-step-card, .sc-info-card,
.sc-definition-card, .sc-version-card, .sc-document-card {
  background: var(--sc-surface);
  border: 1px solid var(--sc-border);
  box-shadow: 0 1px 2px rgba(16, 24, 40, .035);
}

.sc-metric-card {
  min-height: 132px;
  padding: 1.15rem 1.2rem;
  border-radius: 12px;
}

.sc-metric-card.emphasis {
  border-color: #BFDBFE;
  background: linear-gradient(180deg, #FFFFFF 0%, #F8FBFF 100%);
}

.sc-metric-label {
  color: var(--sc-muted);
  font-size: .77rem;
  font-weight: 660;
  letter-spacing: .02em;
  text-transform: uppercase;
}

.sc-metric-value {
  color: var(--sc-text);
  font-size: clamp(1.75rem, 3vw, 2.15rem);
  font-weight: 730;
  letter-spacing: -.04em;
  margin-top: .55rem;
  line-height: 1;
}

.sc-metric-card.emphasis .sc-metric-value { color: var(--sc-blue-dark); }

.sc-metric-help {
  color: var(--sc-subtle);
  font-size: .75rem;
  margin-top: .55rem;
}

.sc-risk-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: .9rem;
}

.sc-risk-card {
  border-radius: 12px;
  padding: 1rem 1.15rem;
  border-top-width: 3px;
}

.sc-risk-card.critical { border-top-color: var(--sc-critical); }
.sc-risk-card.high { border-top-color: var(--sc-high); }
.sc-risk-card.medium { border-top-color: var(--sc-medium); }

.sc-risk-label {
  display: flex;
  align-items: center;
  gap: .5rem;
  color: var(--sc-muted);
  font-size: .78rem;
  font-weight: 660;
}

.sc-risk-dot { width: .5rem; height: .5rem; border-radius: 50%; }
.critical .sc-risk-dot { background: var(--sc-critical); }
.high .sc-risk-dot { background: var(--sc-high); }
.medium .sc-risk-dot { background: var(--sc-medium); }
.sc-risk-value { color: var(--sc-text); font-size: 1.65rem; font-weight: 720; margin-top: .35rem; }

.sc-pipeline {
  display: grid;
  grid-template-columns: repeat(6, minmax(0, 1fr));
  gap: .7rem;
}

.sc-step-card {
  position: relative;
  min-height: 106px;
  padding: .9rem .85rem;
  border-radius: 11px;
}

.sc-step-number { color: var(--sc-blue); font-size: .68rem; font-weight: 760; letter-spacing: .08em; }
.sc-step-name { color: var(--sc-text); font-size: .84rem; font-weight: 680; margin-top: .5rem; }
.sc-step-help { color: var(--sc-subtle); font-size: .7rem; margin-top: .3rem; }

.sc-info-card {
  border-radius: 11px;
  padding: .85rem 1rem;
  color: #475467;
  font-size: .82rem;
  line-height: 1.65;
}

.sc-info-card.blue { background: var(--sc-blue-soft); border-color: #BFDBFE; color: #1E40AF; }
.sc-info-card.amber { background: var(--sc-medium-soft); border-color: #FDE68A; color: #92400E; }

.sc-definition-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: .7rem;
}

.sc-definition-card {
  border-radius: 10px;
  padding: .85rem 1rem;
}

.sc-definition-label { color: var(--sc-subtle); font-size: .7rem; font-weight: 650; text-transform: uppercase; letter-spacing: .045em; }
.sc-definition-value { color: var(--sc-text); font-size: .87rem; font-weight: 580; margin-top: .35rem; overflow-wrap: anywhere; }

.sc-version-grid {
  display: grid;
  grid-template-columns: 1fr auto 1fr;
  gap: 1rem;
  align-items: stretch;
}

.sc-version-card { border-radius: 13px; padding: 1.25rem; }
.sc-version-card.accent { border-color: #BFDBFE; background: #F8FBFF; }
.sc-version-name { font-size: 1.25rem; font-weight: 720; color: var(--sc-text); }
.sc-version-subtitle { color: var(--sc-muted); font-size: .8rem; margin-top: .25rem; }
.sc-version-list { margin: .9rem 0 0; padding-left: 1.1rem; color: #475467; font-size: .82rem; }
.sc-versus { align-self: center; color: var(--sc-subtle); font-size: .72rem; font-weight: 760; letter-spacing: .08em; }

.sc-risk-badge {
  display: inline-flex;
  align-items: center;
  padding: .36rem .6rem;
  border-radius: 999px;
  font-size: .72rem;
  font-weight: 760;
  text-transform: uppercase;
  letter-spacing: .04em;
}
.sc-risk-badge.critical { background: var(--sc-critical-soft); color: var(--sc-critical); border: 1px solid #FECACA; }
.sc-risk-badge.high { background: var(--sc-high-soft); color: var(--sc-high); border: 1px solid #FED7AA; }
.sc-risk-badge.medium { background: var(--sc-medium-soft); color: var(--sc-medium); border: 1px solid #FDE68A; }
.sc-risk-badge.low { background: #F0FDF4; color: #15803D; border: 1px solid #BBF7D0; }

.sc-document-card {
  max-width: 980px;
  margin: .5rem auto 1.25rem;
  border-radius: 13px;
  padding: 1.5rem 1.75rem;
}

[data-testid="stVerticalBlockBorderWrapper"] {
  background: #FFFFFF;
  border-color: var(--sc-border) !important;
  border-radius: 12px !important;
  box-shadow: 0 1px 2px rgba(16, 24, 40, .035);
}

[data-testid="stDataFrame"] {
  border: 1px solid var(--sc-border);
  border-radius: 11px;
  overflow: hidden;
}

[data-testid="stMetric"] {
  background: #FFFFFF;
  border: 1px solid var(--sc-border);
  border-radius: 11px;
  padding: .9rem 1rem;
  box-shadow: 0 1px 2px rgba(16, 24, 40, .03);
}

[data-testid="stMetricLabel"] { color: var(--sc-muted); }
[data-testid="stMetricValue"] { color: var(--sc-text); }

.stButton > button, .stDownloadButton > button {
  border-radius: 9px;
  min-height: 2.45rem;
  font-weight: 650;
  transition: border-color .14s ease, background-color .14s ease, transform .14s ease;
}

.stButton > button:hover, .stDownloadButton > button:hover {
  transform: translateY(-1px);
}

[data-testid="stExpander"] {
  background: #FFFFFF;
  border-color: var(--sc-border);
  border-radius: 11px;
  box-shadow: none;
}

[data-testid="stAlert"] { border-radius: 11px; }

@media (max-width: 1100px) {
  .sc-metric-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .sc-pipeline { grid-template-columns: repeat(3, minmax(0, 1fr)); }
}

@media (max-width: 760px) {
  .block-container { padding-left: 1rem; padding-right: 1rem; }
  .sc-metric-grid, .sc-risk-grid, .sc-definition-grid { grid-template-columns: 1fr; }
  .sc-pipeline { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .sc-version-grid { grid-template-columns: 1fr; }
  .sc-versus { text-align: center; }
}
</style>
"""


def inject_global_styles() -> None:
    st.markdown(GLOBAL_STYLES, unsafe_allow_html=True)


def _text(value) -> str:
    return escape(str(value if value not in (None, "") else "—"))


def render_sidebar_brand() -> None:
    st.sidebar.markdown(
        """
        <div class="sc-sidebar-brand">
          <div class="sc-sidebar-name">SecCopilot</div>
          <div class="sc-sidebar-meta">V1.1 · Security Analytics Demo</div>
          <span class="sc-sidebar-status">READ ONLY</span>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_page_header(title: str, description: str, eyebrow: str = "SECURITY ANALYTICS", badges: Iterable[str] = ()) -> None:
    pills = "".join('<span class="sc-pill%s">%s</span>' % (" blue" if index == 0 else "", _text(value)) for index, value in enumerate(badges))
    pill_row = '<div class="sc-pill-row">%s</div>' % pills if pills else ""
    st.markdown(
        '<div class="sc-page-header"><div class="sc-eyebrow">%s</div>'
        '<div class="sc-page-title">%s</div><div class="sc-page-description">%s</div>%s</div>'
        % (_text(eyebrow), _text(title), _text(description), pill_row),
        unsafe_allow_html=True,
    )


def render_section_header(title: str, kicker: str = "") -> None:
    kicker_html = '<div class="sc-section-kicker">%s</div>' % _text(kicker) if kicker else ""
    st.markdown(
        '<div class="sc-section"><div class="sc-section-title">%s</div>%s</div>' % (_text(title), kicker_html),
        unsafe_allow_html=True,
    )


def render_metric_cards(cards: Sequence[Tuple[str, object, str]], emphasis_index: int = -1) -> None:
    body = []
    for index, (label, value, help_text) in enumerate(cards):
        class_name = "sc-metric-card emphasis" if index == emphasis_index else "sc-metric-card"
        body.append(
            '<div class="%s"><div class="sc-metric-label">%s</div>'
            '<div class="sc-metric-value">%s</div><div class="sc-metric-help">%s</div></div>'
            % (class_name, _text(label), _text(value), _text(help_text))
        )
    st.markdown('<div class="sc-metric-grid">%s</div>' % "".join(body), unsafe_allow_html=True)


def render_risk_cards(counts: Mapping[str, int]) -> None:
    labels = (("critical", "Critical"), ("high", "High"), ("medium", "Medium"))
    body = "".join(
        '<div class="sc-risk-card %s"><div class="sc-risk-label"><span class="sc-risk-dot"></span>%s</div>'
        '<div class="sc-risk-value">%s</div></div>' % (level, label, _text(counts.get(level, 0)))
        for level, label in labels
    )
    st.markdown('<div class="sc-risk-grid">%s</div>' % body, unsafe_allow_html=True)


def render_pipeline(steps: Sequence[Tuple[str, str]]) -> None:
    body = "".join(
        '<div class="sc-step-card"><div class="sc-step-number">%02d</div>'
        '<div class="sc-step-name">%s</div><div class="sc-step-help">%s</div></div>'
        % (index, _text(name), _text(help_text))
        for index, (name, help_text) in enumerate(steps, 1)
    )
    st.markdown('<div class="sc-pipeline">%s</div>' % body, unsafe_allow_html=True)


def render_info_banner(text: str, tone: str = "blue") -> None:
    st.markdown('<div class="sc-info-card %s">%s</div>' % (_text(tone), _text(text)), unsafe_allow_html=True)


def render_definition_grid(items: Sequence[Tuple[str, object]]) -> None:
    body = "".join(
        '<div class="sc-definition-card"><div class="sc-definition-label">%s</div>'
        '<div class="sc-definition-value">%s</div></div>' % (_text(label), _text(value))
        for label, value in items
    )
    st.markdown('<div class="sc-definition-grid">%s</div>' % body, unsafe_allow_html=True)


def render_tags(values: Iterable[object], tone: str = "") -> None:
    values = list(values or [])
    if not values:
        st.caption("无")
        return
    class_name = "sc-tag %s" % tone if tone else "sc-tag"
    st.markdown("".join('<span class="%s">%s</span>' % (class_name, _text(value)) for value in values), unsafe_allow_html=True)


def render_risk_badge(level: str, score=None) -> None:
    normalized = str(level or "low").lower()
    label = "%s · %s" % (normalized.upper(), score) if score is not None else normalized.upper()
    st.markdown('<span class="sc-risk-badge %s">%s</span>' % (_text(normalized), _text(label)), unsafe_allow_html=True)


def render_version_cards() -> None:
    st.markdown(
        """
        <div class="sc-version-grid">
          <div class="sc-version-card">
            <div class="sc-version-name">V1</div>
            <div class="sc-version-subtitle">Frozen detection baseline</div>
            <ul class="sc-version-list">
              <li>确定性规则与风险评分</li>
              <li>29 个稳定告警 ID</li>
              <li>有限命令摘要</li>
            </ul>
          </div>
          <div class="sc-versus">VS</div>
          <div class="sc-version-card accent">
            <div class="sc-version-name">V1.1</div>
            <div class="sc-version-subtitle">Semantic enrichment</div>
            <ul class="sc-version-list">
              <li>结构化工具与行为识别</li>
              <li>受限 Base64 只读分析</li>
              <li>检测与风险结果完全不变</li>
            </ul>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

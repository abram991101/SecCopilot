"""Central V1.1 semantic-pipeline versions without changing frozen V1 values."""

from .assessment_versions import (
    ASSESSMENT_SCHEMA_VERSION,
    KNOWLEDGE_BASE_VERSION,
    REPORT_TEMPLATE_VERSION,
)
from .version import EVENT_SCHEMA_VERSION, RULE_SET_VERSION, SCORING_VERSION


ALERT_SCHEMA_VERSION_V11 = "1.1"
PIPELINE_VERSION_V11 = "1.1"
SEMANTIC_SUMMARY_VERSION = "1.0"


def v1_1_version_info():
    return {
        "event_schema_version": EVENT_SCHEMA_VERSION,
        "alert_schema_version": ALERT_SCHEMA_VERSION_V11,
        "rule_set_version": RULE_SET_VERSION,
        "scoring_version": SCORING_VERSION,
        "pipeline_version": PIPELINE_VERSION_V11,
        "semantic_summary_version": SEMANTIC_SUMMARY_VERSION,
        "knowledge_base_version": KNOWLEDGE_BASE_VERSION,
        "assessment_schema_version": ASSESSMENT_SCHEMA_VERSION,
        "report_template_version": REPORT_TEMPLATE_VERSION,
    }

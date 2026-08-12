"""Version extension for knowledge, assessment, and report components.

The protected V1 detection/scoring values remain sourced from ``src.version``.
Only the three new component versions are defined here.
"""

from .version import version_info


KNOWLEDGE_BASE_VERSION = "1.0"
ASSESSMENT_SCHEMA_VERSION = "1.0"
REPORT_TEMPLATE_VERSION = "1.0"


def assessment_version_info():
    values = version_info()
    values.update({
        "knowledge_base_version": KNOWLEDGE_BASE_VERSION,
        "assessment_schema_version": ASSESSMENT_SCHEMA_VERSION,
        "report_template_version": REPORT_TEMPLATE_VERSION,
    })
    return values

"""Single source of truth for SecCopilot V1 artifact versions."""

EVENT_SCHEMA_VERSION = "1.0"
ALERT_SCHEMA_VERSION = "1.0"
RULE_SET_VERSION = "1.0"
SCORING_VERSION = "1.0"
PIPELINE_VERSION = "1.0"


def version_info():
    """Return a new mapping so callers cannot mutate module constants."""
    return {
        "event_schema_version": EVENT_SCHEMA_VERSION,
        "alert_schema_version": ALERT_SCHEMA_VERSION,
        "rule_set_version": RULE_SET_VERSION,
        "scoring_version": SCORING_VERSION,
        "pipeline_version": PIPELINE_VERSION,
    }

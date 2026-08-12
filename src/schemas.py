"""Minimal V1 candidate security-event schema; this is not an alert model."""

import re
from datetime import datetime
from pathlib import PureWindowsPath
from typing import Any, Dict, List, Literal, Optional
from uuid import UUID

try:  # Pydantic 2 ships its Pydantic 1 compatibility API.
    from pydantic.v1 import BaseModel, Field, conint, root_validator, validator
except ImportError:  # Pydantic 1.x
    from pydantic import BaseModel, Field, conint, root_validator, validator

from .version import (
    ALERT_SCHEMA_VERSION,
    EVENT_SCHEMA_VERSION,
    PIPELINE_VERSION,
    RULE_SET_VERSION,
    SCORING_VERSION,
)
from .assessment_versions import (
    ASSESSMENT_SCHEMA_VERSION,
    KNOWLEDGE_BASE_VERSION,
    REPORT_TEMPLATE_VERSION,
)
from .v1_1_versions import (
    ALERT_SCHEMA_VERSION_V11,
    PIPELINE_VERSION_V11,
    SEMANTIC_SUMMARY_VERSION,
)


NonNegativeStrictInt = conint(strict=True, ge=0)
PositiveStrictInt = conint(strict=True, gt=0)


def _process_name(path):
    if not path:
        return None
    return PureWindowsPath(str(path).replace("/", "\\")).name.lower()


class CandidateSecurityEvent(BaseModel):
    """Normalized candidate model for the selected V1 scope: Sysmon Event ID 1."""

    # Stable/core fields
    internal_event_id: UUID
    timestamp: datetime
    computer: str = Field(..., min_length=1)
    event_id: Literal[1]
    event_type: Literal["process_create"]
    source_type: Literal["XmlWinEventLog"]
    dataset_id: str = Field(..., min_length=1)
    mitre_technique: str
    original_file_name: str = Field(..., min_length=1)
    original_record_index: PositiveStrictInt
    system_event_process_id: Optional[NonNegativeStrictInt] = None

    # Event ID 1 optional fields
    account_name: Optional[str] = None
    account_sid: Optional[str] = None
    process_guid: Optional[UUID] = None
    process_id: Optional[NonNegativeStrictInt] = None
    process_image: Optional[str] = None
    command_line: Optional[str] = None
    current_directory: Optional[str] = None
    integrity_level: Optional[str] = None
    file_hashes: Optional[Dict[str, str]] = None
    parent_process_guid: Optional[UUID] = None
    parent_process_id: Optional[NonNegativeStrictInt] = None
    parent_process_image: Optional[str] = None
    parent_command_line: Optional[str] = None

    # Simple derived fields
    process_name: Optional[str] = None
    parent_process_name: Optional[str] = None
    command_line_length: Optional[NonNegativeStrictInt] = None
    is_powershell: Optional[bool] = None
    is_remote_management_host: Optional[bool] = None
    has_encoded_command: Optional[bool] = None
    has_hidden_window: Optional[bool] = None
    has_execution_policy_bypass: Optional[bool] = None
    has_download_behavior: Optional[bool] = None
    has_no_profile: Optional[bool] = None
    matched_indicators: List[str] = Field(default_factory=list)
    event_category: Literal["process_create"] = "process_create"

    class Config:
        extra = "forbid"
        anystr_strip_whitespace = True

    @validator("timestamp")
    def timestamp_must_include_timezone(cls, value):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must include an explicit timezone")
        return value

    @validator("mitre_technique")
    def validate_mitre_technique(cls, value):
        if not re.fullmatch(r"T\d{4}(?:\.\d{3})?", value):
            raise ValueError("mitre_technique must look like T1059.001")
        return value

    @validator("account_sid")
    def validate_account_sid(cls, value):
        if value is not None and not re.fullmatch(r"S-\d(?:-\d+)+", value, flags=re.IGNORECASE):
            raise ValueError("account_sid must be a Windows SID")
        return value

    @validator("process_guid", "parent_process_guid", pre=True)
    def accept_braced_guid(cls, value):
        return value.strip().strip("{}") if isinstance(value, str) else value

    @root_validator(skip_on_failure=True)
    def validate_derived_fields(cls, values):
        command_line = values.get("command_line")
        length = values.get("command_line_length")
        if length is not None and length != len(command_line or ""):
            raise ValueError("command_line_length must equal the command_line character count")
        process_name = values.get("process_name")
        expected_process_name = _process_name(values.get("process_image"))
        if process_name is not None and expected_process_name is not None and process_name.lower() != expected_process_name:
            raise ValueError("process_name must be the lowercase basename of process_image")
        parent_name = values.get("parent_process_name")
        expected_parent_name = _process_name(values.get("parent_process_image"))
        if parent_name is not None and expected_parent_name is not None and parent_name.lower() != expected_parent_name:
            raise ValueError("parent_process_name must be the lowercase basename of parent_process_image")
        return values


class DetectionMatch(BaseModel):
    """Deterministic result from one selected rule; not a final verdict."""

    rule_id: Literal["SC-PS-001", "SC-PS-004"]
    rule_name: str = Field(..., min_length=1)
    rule_description: str = Field(..., min_length=1)
    base_severity: Literal["low", "medium", "high"]
    matched_indicators: List[str]
    evidence: Dict[str, Any]
    false_positive_notes: str = Field(..., min_length=1)

    class Config:
        extra = "forbid"
        anystr_strip_whitespace = True


class CandidateSecurityAlert(BaseModel):
    """One reviewable aggregate alert for one source event."""

    alert_id: UUID
    alert_time: datetime
    title: str = Field(..., min_length=1)
    source_event_id: UUID
    computer: str = Field(..., min_length=1)
    account_name: Optional[str] = None
    process_name: Optional[str] = None
    process_image: Optional[str] = None
    command_line_summary: str = Field(..., min_length=1)
    parent_process_name: Optional[str] = None
    mitre_technique: str
    matched_rules: List[DetectionMatch]
    evidence: Dict[str, Any]
    source_file: str = Field(..., min_length=1)
    source_record_index: PositiveStrictInt
    status: Literal["needs_review"] = "needs_review"

    class Config:
        extra = "forbid"
        anystr_strip_whitespace = True

    @validator("alert_time")
    def alert_time_must_include_timezone(cls, value):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("alert_time must include an explicit timezone")
        return value

    @validator("mitre_technique")
    def alert_mitre_technique(cls, value):
        if not re.fullmatch(r"T\d{4}(?:\.\d{3})?", value):
            raise ValueError("mitre_technique must look like T1059.001")
        return value

    @validator("matched_rules")
    def matched_rules_must_be_unique_and_nonempty(cls, value):
        if not value:
            raise ValueError("matched_rules must contain at least one rule")
        rule_ids = [item.rule_id for item in value]
        if len(rule_ids) != len(set(rule_ids)):
            raise ValueError("matched_rules cannot contain duplicate rule IDs")
        return value


class RiskAssessment(BaseModel):
    """Deterministic priority score; it is not an attack-success probability."""

    alert_id: UUID
    base_rule_id: Literal["SC-PS-001", "SC-PS-004"]
    base_rule_score: conint(strict=True, ge=0, le=100)
    multi_rule_bonus: conint(strict=True, ge=0, le=100)
    indicator_bonus: conint(strict=True, ge=0, le=10)
    indicator_count: NonNegativeStrictInt
    total_score: conint(strict=True, ge=0, le=100)
    risk_level: Literal["low", "medium", "high", "critical"]
    score_reasons: List[str]
    scoring_version: str = SCORING_VERSION

    class Config:
        extra = "forbid"
        anystr_strip_whitespace = True

    @validator("score_reasons")
    def score_reasons_must_be_nonempty(cls, value):
        if not value or any(not item.strip() for item in value):
            raise ValueError("score_reasons must contain explicit explanations")
        return value

    @validator("scoring_version")
    def scoring_version_must_match(cls, value):
        if value != SCORING_VERSION:
            raise ValueError("scoring_version does not match the current scoring implementation")
        return value

    @root_validator(skip_on_failure=True)
    def validate_score_components(cls, values):
        expected = min(
            100,
            values.get("base_rule_score", 0)
            + values.get("multi_rule_bonus", 0)
            + values.get("indicator_bonus", 0),
        )
        if values.get("total_score") != expected:
            raise ValueError("total_score must equal the capped sum of score components")
        score = values.get("total_score")
        level = values.get("risk_level")
        expected_level = "low" if score <= 29 else "medium" if score <= 49 else "high" if score <= 69 else "critical"
        if level != expected_level:
            raise ValueError("risk_level does not match total_score")
        return values


class ScoredSecurityAlert(BaseModel):
    """Candidate alert composed with its risk assessment and reproducibility versions."""

    alert: CandidateSecurityAlert
    risk_assessment: RiskAssessment
    event_schema_version: str = EVENT_SCHEMA_VERSION
    alert_schema_version: str = ALERT_SCHEMA_VERSION
    rule_set_version: str = RULE_SET_VERSION
    scoring_version: str = SCORING_VERSION
    pipeline_version: str = PIPELINE_VERSION

    class Config:
        extra = "forbid"
        anystr_strip_whitespace = True

    @validator(
        "event_schema_version",
        "alert_schema_version",
        "rule_set_version",
        "scoring_version",
        "pipeline_version",
    )
    def versions_must_match_current_implementation(cls, value, field):
        expected = {
            "event_schema_version": EVENT_SCHEMA_VERSION,
            "alert_schema_version": ALERT_SCHEMA_VERSION,
            "rule_set_version": RULE_SET_VERSION,
            "scoring_version": SCORING_VERSION,
            "pipeline_version": PIPELINE_VERSION,
        }[field.name]
        if value != expected:
            raise ValueError("%s does not match the current implementation" % field.name)
        return value

    @root_validator(skip_on_failure=True)
    def alert_and_assessment_must_match(cls, values):
        alert = values.get("alert")
        assessment = values.get("risk_assessment")
        if alert and assessment and alert.alert_id != assessment.alert_id:
            raise ValueError("risk_assessment.alert_id must match alert.alert_id")
        if assessment and assessment.scoring_version != values.get("scoring_version"):
            raise ValueError("risk assessment and scored alert must use the same scoring_version")
        return values


class BehaviorContext(BaseModel):
    """Deterministic context derived only from runtime alert evidence."""

    behavior_tags: List[str] = Field(default_factory=list)
    context_indicators: List[str] = Field(default_factory=list)
    parent_process_context: Optional[str] = None
    payload_visibility: Literal["visible_redacted", "partially_visible", "not_available"]
    execution_chain: List[str] = Field(default_factory=list)
    specific_tool_names: List[str] = Field(default_factory=list)
    specific_behavior_names: List[str] = Field(default_factory=list)
    context_confidence: Literal["low", "medium", "high"]
    context_reasons: List[str]
    uncertainties: List[str]

    class Config:
        extra = "forbid"
        anystr_strip_whitespace = True

    @validator(
        "behavior_tags",
        "context_indicators",
        "execution_chain",
        "specific_tool_names",
        "specific_behavior_names",
        "context_reasons",
        "uncertainties",
    )
    def context_lists_are_unique(cls, value):
        if len(value) != len(set(value)):
            raise ValueError("context list values must be unique")
        return value

    @validator("context_reasons", "uncertainties")
    def required_context_explanations(cls, value):
        if not value:
            raise ValueError("context reasons and uncertainties cannot be empty")
        return value


class KnowledgeReference(BaseModel):
    knowledge_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    category: str = Field(..., min_length=1)
    retrieval_score: float = Field(..., ge=0.0, le=1.0)
    match_reasons: List[str]
    summary: str = Field(..., min_length=1)

    class Config:
        extra = "forbid"
        anystr_strip_whitespace = True

    @validator("match_reasons")
    def match_reasons_cannot_be_empty(cls, value):
        if not value:
            raise ValueError("match_reasons cannot be empty")
        return value


class AssessmentVersions(BaseModel):
    rule_set_version: str = RULE_SET_VERSION
    scoring_version: str = SCORING_VERSION
    knowledge_base_version: str = KNOWLEDGE_BASE_VERSION
    assessment_schema_version: str = ASSESSMENT_SCHEMA_VERSION
    report_template_version: str = REPORT_TEMPLATE_VERSION
    pipeline_version: str = PIPELINE_VERSION

    class Config:
        extra = "forbid"

    @root_validator(skip_on_failure=True)
    def versions_match_current_components(cls, values):
        expected = {
            "rule_set_version": RULE_SET_VERSION,
            "scoring_version": SCORING_VERSION,
            "knowledge_base_version": KNOWLEDGE_BASE_VERSION,
            "assessment_schema_version": ASSESSMENT_SCHEMA_VERSION,
            "report_template_version": REPORT_TEMPLATE_VERSION,
            "pipeline_version": PIPELINE_VERSION,
        }
        for name, expected_value in expected.items():
            if values.get(name) != expected_value:
                raise ValueError("%s does not match the current component version" % name)
        return values


class RuleBasedAssessment(BaseModel):
    """Template-generated review aid; it is not a final incident verdict."""

    assessment_id: UUID
    alert_id: UUID
    assessment_time: datetime
    facts: Dict[str, Any]
    behavior_context: BehaviorContext
    risk_interpretation: str = Field(..., min_length=1)
    knowledge_references: List[KnowledgeReference]
    assessment_summary: str = Field(..., min_length=1)
    uncertainties: List[str]
    investigation_steps: List[str]
    response_considerations: List[str]
    confidence: Literal["low", "medium", "high"]
    status: Literal["needs_review"] = "needs_review"
    versions: AssessmentVersions

    class Config:
        extra = "forbid"
        anystr_strip_whitespace = True

    @validator("assessment_time")
    def assessment_time_has_timezone(cls, value):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("assessment_time must include an explicit timezone")
        return value

    @validator("knowledge_references")
    def assessment_has_knowledge(cls, value):
        if not value or len(value) > 3:
            raise ValueError("knowledge_references must contain one to three entries")
        return value

    @validator("uncertainties")
    def assessment_has_uncertainties(cls, value):
        if not value:
            raise ValueError("uncertainties cannot be empty")
        return value

    @validator("investigation_steps")
    def investigation_step_count(cls, value):
        if not 3 <= len(value) <= 6:
            raise ValueError("investigation_steps must contain three to six items")
        return value

    @validator("response_considerations")
    def response_is_conditional(cls, value):
        if not value:
            raise ValueError("response_considerations cannot be empty")
        allowed_prefixes = ("如确认", "如后续", "在完成")
        if any(not item.startswith(allowed_prefixes) for item in value):
            raise ValueError("response considerations must use conditional wording")
        return value


SemanticBehaviorTag = Literal[
    "encoded_command",
    "encoded_payload_unknown",
    "download_execute",
    "memory_execution",
    "credential_dumping",
    "domain_recon",
    "reverse_shell",
    "app_path_bypass",
    "registry_script_execution",
    "ntfs_ads_execution",
    "wmi_parent_execution",
    "low_impact_test_marker",
]

SemanticToolIndicator = Literal["mimikatz", "sharphound"]

SemanticTechniqueIndicator = Literal[
    "invoke_mimikatz",
    "dump_creds",
    "mimikatz_name",
    "sharphound",
    "invoke_bloodhound",
    "tcp_client",
    "network_stream",
    "interactive_command_loop",
    "invoke_app_path_bypass",
    "registry_write",
    "alternate_data_stream",
    "wmi_parent",
    "atomic_test_marker",
]

SemanticExecutionIndicator = Literal[
    "iex",
    "invoke_expression",
    "web_client",
    "download_string",
    "download_file",
    "invoke_web_request",
    "iwr",
    "from_base64_string",
    "encoded_command",
]


class SecuritySemanticSummary(BaseModel):
    """Bounded semantic evidence extracted before the raw command is discarded."""

    semantic_summary_version: Literal[SEMANTIC_SUMMARY_VERSION] = SEMANTIC_SUMMARY_VERSION
    tool_indicators: List[SemanticToolIndicator] = Field(default_factory=list)
    behavior_tags: List[SemanticBehaviorTag] = Field(default_factory=list)
    technique_indicators: List[SemanticTechniqueIndicator] = Field(default_factory=list)
    execution_indicators: List[SemanticExecutionIndicator] = Field(default_factory=list)
    payload_visibility: Literal[
        "visible", "partially_visible", "decoded_for_analysis", "redacted_or_unknown"
    ]
    decoded_payload_available: bool = False
    decoded_payload_length: Optional[NonNegativeStrictInt] = None
    decoded_payload_sha256: Optional[str] = None
    decode_status: Literal[
        "not_present",
        "success_utf16le",
        "success_utf8",
        "invalid_base64",
        "payload_too_large",
        "decoded_too_large",
        "unsupported_encoding",
    ] = "not_present"
    semantic_confidence: Literal["low", "medium", "high"]
    semantic_reasons: List[str]
    semantic_uncertainties: List[str]

    class Config:
        extra = "forbid"
        anystr_strip_whitespace = True

    @validator(
        "tool_indicators", "behavior_tags", "technique_indicators",
        "execution_indicators", "semantic_reasons", "semantic_uncertainties",
    )
    def semantic_lists_are_unique(cls, value):
        if len(value) != len(set(value)):
            raise ValueError("semantic summary lists must contain unique values")
        return value

    @validator("semantic_reasons", "semantic_uncertainties")
    def semantic_explanations_are_nonempty(cls, value):
        if not value:
            raise ValueError("semantic reasons and uncertainties cannot be empty")
        return value

    @validator("decoded_payload_sha256")
    def decoded_hash_is_sha256(cls, value):
        if value is not None and not re.fullmatch(r"[0-9a-f]{64}", value):
            raise ValueError("decoded_payload_sha256 must be a lowercase SHA-256 digest")
        return value

    @root_validator(skip_on_failure=True)
    def decoded_metadata_is_consistent(cls, values):
        available = values.get("decoded_payload_available")
        length = values.get("decoded_payload_length")
        digest = values.get("decoded_payload_sha256")
        status = values.get("decode_status")
        if available and (length is None or digest is None or not str(status).startswith("success_")):
            raise ValueError("successful decoded payload requires length, SHA-256 and success status")
        if not available and (length is not None or digest is not None):
            raise ValueError("unavailable decoded payload cannot retain decoded metadata")
        return values


class CandidateSecurityAlertV11(BaseModel):
    """V1 alert composed with a safe semantic summary; raw commands are excluded."""

    alert: CandidateSecurityAlert
    semantic_summary: SecuritySemanticSummary
    event_schema_version: Literal[EVENT_SCHEMA_VERSION] = EVENT_SCHEMA_VERSION
    alert_schema_version: Literal[ALERT_SCHEMA_VERSION_V11] = ALERT_SCHEMA_VERSION_V11
    rule_set_version: Literal[RULE_SET_VERSION] = RULE_SET_VERSION
    pipeline_version: Literal[PIPELINE_VERSION_V11] = PIPELINE_VERSION_V11

    class Config:
        extra = "forbid"


class ScoredSecurityAlertV11(BaseModel):
    """V1.1 alert composed with the unchanged scoring_version 1.0 assessment."""

    alert: CandidateSecurityAlertV11
    risk_assessment: RiskAssessment
    event_schema_version: Literal[EVENT_SCHEMA_VERSION] = EVENT_SCHEMA_VERSION
    alert_schema_version: Literal[ALERT_SCHEMA_VERSION_V11] = ALERT_SCHEMA_VERSION_V11
    rule_set_version: Literal[RULE_SET_VERSION] = RULE_SET_VERSION
    scoring_version: Literal[SCORING_VERSION] = SCORING_VERSION
    pipeline_version: Literal[PIPELINE_VERSION_V11] = PIPELINE_VERSION_V11
    semantic_summary_version: Literal[SEMANTIC_SUMMARY_VERSION] = SEMANTIC_SUMMARY_VERSION

    class Config:
        extra = "forbid"

    @root_validator(skip_on_failure=True)
    def v11_alert_and_risk_match(cls, values):
        alert = values.get("alert")
        risk = values.get("risk_assessment")
        if alert and risk and alert.alert.alert_id != risk.alert_id:
            raise ValueError("risk_assessment.alert_id must match V1.1 alert ID")
        return values


class AssessmentVersionsV11(BaseModel):
    rule_set_version: Literal[RULE_SET_VERSION] = RULE_SET_VERSION
    scoring_version: Literal[SCORING_VERSION] = SCORING_VERSION
    knowledge_base_version: Literal[KNOWLEDGE_BASE_VERSION] = KNOWLEDGE_BASE_VERSION
    assessment_schema_version: Literal[ASSESSMENT_SCHEMA_VERSION] = ASSESSMENT_SCHEMA_VERSION
    report_template_version: Literal[REPORT_TEMPLATE_VERSION] = REPORT_TEMPLATE_VERSION
    pipeline_version: Literal[PIPELINE_VERSION_V11] = PIPELINE_VERSION_V11
    semantic_summary_version: Literal[SEMANTIC_SUMMARY_VERSION] = SEMANTIC_SUMMARY_VERSION

    class Config:
        extra = "forbid"


class RuleBasedAssessmentV11(BaseModel):
    assessment_id: UUID
    alert_id: UUID
    assessment_time: datetime
    facts: Dict[str, Any]
    behavior_context: BehaviorContext
    risk_interpretation: str = Field(..., min_length=1)
    knowledge_references: List[KnowledgeReference]
    assessment_summary: str = Field(..., min_length=1)
    uncertainties: List[str]
    investigation_steps: List[str]
    response_considerations: List[str]
    confidence: Literal["low", "medium", "high"]
    status: Literal["needs_review"] = "needs_review"
    versions: AssessmentVersionsV11

    class Config:
        extra = "forbid"
        anystr_strip_whitespace = True

    _time_validator = validator("assessment_time", allow_reuse=True)(
        RuleBasedAssessment.assessment_time_has_timezone.__func__
    )
    _knowledge_validator = validator("knowledge_references", allow_reuse=True)(
        RuleBasedAssessment.assessment_has_knowledge.__func__
    )
    _uncertainty_validator = validator("uncertainties", allow_reuse=True)(
        RuleBasedAssessment.assessment_has_uncertainties.__func__
    )
    _steps_validator = validator("investigation_steps", allow_reuse=True)(
        RuleBasedAssessment.investigation_step_count.__func__
    )
    _response_validator = validator("response_considerations", allow_reuse=True)(
        RuleBasedAssessment.response_is_conditional.__func__
    )

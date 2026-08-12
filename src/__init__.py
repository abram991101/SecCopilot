"""SecCopilot candidate data models."""

from .schemas import (
    CandidateSecurityAlert,
    CandidateSecurityEvent,
    DetectionMatch,
    BehaviorContext,
    KnowledgeReference,
    AssessmentVersions,
    RuleBasedAssessment,
    RiskAssessment,
    ScoredSecurityAlert,
    SecuritySemanticSummary,
    CandidateSecurityAlertV11,
    ScoredSecurityAlertV11,
    AssessmentVersionsV11,
    RuleBasedAssessmentV11,
)

__all__ = [
    "CandidateSecurityEvent",
    "DetectionMatch",
    "BehaviorContext",
    "KnowledgeReference",
    "AssessmentVersions",
    "RuleBasedAssessment",
    "CandidateSecurityAlert",
    "RiskAssessment",
    "ScoredSecurityAlert",
    "SecuritySemanticSummary",
    "CandidateSecurityAlertV11",
    "ScoredSecurityAlertV11",
    "AssessmentVersionsV11",
    "RuleBasedAssessmentV11",
]

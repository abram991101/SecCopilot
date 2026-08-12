"""Small deterministic YAML knowledge base; no network, embeddings, or LLMs."""

import math
import re
from collections import Counter
from pathlib import Path
from typing import Dict, Iterable, List, Sequence

import yaml

try:
    from pydantic.v1 import BaseModel, Field, validator
except ImportError:
    from pydantic import BaseModel, Field, validator

from .schemas import BehaviorContext, KnowledgeReference, ScoredSecurityAlert


TOKEN_RE = re.compile(r"[a-z0-9_.-]+", re.IGNORECASE)
ALLOWED_RULE_IDS = {"SC-PS-001", "SC-PS-004"}


class KnowledgeEntry(BaseModel):
    knowledge_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    category: str = Field(..., min_length=1)
    summary: str = Field(..., min_length=1)
    applicable_rule_ids: List[str]
    behavior_tags: List[str]
    keywords: List[str]
    observable_indicators: List[str]
    risk_meaning: str = Field(..., min_length=1)
    possible_benign_causes: List[str]
    investigation_steps: List[str]
    response_considerations: List[str]
    uncertainties: List[str]
    references: List[str]

    class Config:
        extra = "forbid"

    @validator(
        "applicable_rule_ids", "behavior_tags", "keywords", "observable_indicators",
        "possible_benign_causes", "investigation_steps", "response_considerations",
        "uncertainties", "references",
    )
    def lists_are_nonempty(cls, value):
        if not value or any(not str(item).strip() for item in value):
            raise ValueError("knowledge lists cannot be empty")
        return value

    @validator("applicable_rule_ids")
    def rules_are_v1_rules(cls, value):
        unknown = set(value) - ALLOWED_RULE_IDS
        if unknown:
            raise ValueError("unknown V1 rule IDs: %s" % sorted(unknown))
        return value


def _tokens(value: str) -> List[str]:
    return [token.lower() for token in TOKEN_RE.findall(value or "")]


class LocalKnowledgeBase:
    def __init__(self, entries: Sequence[KnowledgeEntry]):
        if not 8 <= len(entries) <= 12:
            raise ValueError("V1 knowledge base must contain 8 to 12 entries")
        ids = [entry.knowledge_id for entry in entries]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate knowledge_id detected")
        self.entries = sorted(entries, key=lambda item: item.knowledge_id)

    @classmethod
    def from_directory(cls, directory: Path) -> "LocalKnowledgeBase":
        entries: List[KnowledgeEntry] = []
        for path in sorted(Path(directory).glob("*.yml")):
            with path.open("r", encoding="utf-8") as handle:
                payload = yaml.safe_load(handle)
            entry = KnowledgeEntry.parse_obj(payload)
            raw = path.read_text(encoding="utf-8")
            extra_mitre = set(re.findall(r"\bT\d{4}(?:\.\d{3})?\b", raw)) - {"T1059.001"}
            if extra_mitre:
                raise ValueError("unverified MITRE technique in %s: %s" % (path.name, sorted(extra_mitre)))
            entries.append(entry)
        return cls(entries)

    def _tfidf_scores(self, query: str) -> Dict[str, float]:
        documents = {
            entry.knowledge_id: _tokens(" ".join([
                entry.title, entry.category, entry.summary,
                " ".join(entry.behavior_tags), " ".join(entry.keywords),
                " ".join(entry.observable_indicators),
            ]))
            for entry in self.entries
        }
        query_counts = Counter(_tokens(query))
        if not query_counts:
            return {entry.knowledge_id: 0.0 for entry in self.entries}
        document_frequency = Counter()
        for tokens in documents.values():
            document_frequency.update(set(tokens))
        total_documents = len(documents)

        def vector(counts: Counter) -> Dict[str, float]:
            total = sum(counts.values()) or 1
            return {
                token: (count / total) * (math.log((1 + total_documents) / (1 + document_frequency[token])) + 1)
                for token, count in counts.items()
            }

        query_vector = vector(query_counts)
        query_norm = math.sqrt(sum(value * value for value in query_vector.values()))
        scores: Dict[str, float] = {}
        for knowledge_id, tokens in documents.items():
            document_vector = vector(Counter(tokens))
            document_norm = math.sqrt(sum(value * value for value in document_vector.values()))
            dot = sum(query_vector.get(token, 0.0) * value for token, value in document_vector.items())
            scores[knowledge_id] = dot / (query_norm * document_norm) if query_norm and document_norm else 0.0
        return scores

    def retrieve(
        self,
        scored_alert: ScoredSecurityAlert,
        context: BehaviorContext,
        top_k: int = 3,
    ) -> List[KnowledgeReference]:
        top_k = max(1, min(3, top_k))
        outer_alert = scored_alert.alert
        alert = outer_alert.alert if hasattr(outer_alert, "alert") else outer_alert
        rule_ids = {match.rule_id for match in alert.matched_rules}
        tags = set(context.behavior_tags)
        indicators = {item.lower() for item in context.context_indicators}
        query = " ".join(
            list(rule_ids) + context.behavior_tags + context.context_indicators
            + context.specific_tool_names + context.specific_behavior_names
            + [alert.command_line_summary or "", alert.parent_process_name or ""]
        )
        query_lower = query.lower()
        tfidf = self._tfidf_scores(query)
        ranked = []
        specific_tags = {
            "credential_dumping", "domain_recon", "reverse_shell", "app_path_bypass",
            "registry_modification", "registry_script_execution", "ntfs_ads_execution", "wmi_parent_execution",
            "low_impact_test_marker", "encoded_payload_unknown",
        }
        for entry in self.entries:
            reasons: List[str] = []
            score = 0.0
            behavior_overlap = tags.intersection(entry.behavior_tags)
            if behavior_overlap:
                if behavior_overlap.intersection(specific_tags):
                    score += 0.70
                else:
                    score += min(0.55, 0.45 + 0.05 * (len(behavior_overlap) - 1))
                reasons.append("行为标签精确匹配: %s" % ", ".join(sorted(behavior_overlap)))
            rule_overlap = rule_ids.intersection(entry.applicable_rule_ids)
            if rule_overlap:
                score += 0.25
                reasons.append("规则 ID 匹配: %s" % ", ".join(sorted(rule_overlap)))
            term_overlap = {
                term for term in entry.keywords + entry.observable_indicators
                if term.lower() in indicators or term.lower() in query_lower
            }
            if term_overlap:
                score += min(0.15, 0.05 * len(term_overlap))
                reasons.append("指标或关键词匹配: %s" % ", ".join(sorted(term_overlap)))
            # Do not surface a behavior-specific article from rule ID alone. It may
            # still be retrieved when its tag or explicit text/indicator is present.
            if set(entry.behavior_tags).intersection(specific_tags) and not behavior_overlap and not term_overlap:
                continue
            if not behavior_overlap and not rule_overlap and not term_overlap:
                continue
            similarity = tfidf[entry.knowledge_id]
            if similarity > 0:
                score += min(0.05, 0.05 * similarity)
                reasons.append("确定性 TF-IDF 辅助相似度 %.3f" % similarity)
            if reasons:
                ranked.append((min(1.0, round(score, 6)), entry, reasons))
        ranked.sort(key=lambda item: (-item[0], item[1].knowledge_id))
        return [
            KnowledgeReference(
                knowledge_id=entry.knowledge_id,
                title=entry.title,
                category=entry.category,
                retrieval_score=score,
                match_reasons=reasons,
                summary=entry.summary,
            )
            for score, entry, reasons in ranked[:top_k]
        ]

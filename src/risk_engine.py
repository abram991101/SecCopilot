"""Deterministic, explainable risk-priority scoring for candidate alerts."""

from pathlib import Path

import yaml

from .schemas import RiskAssessment
from .version import SCORING_VERSION


def _field(item, name, default=None):
    return item.get(name, default) if isinstance(item, dict) else getattr(item, name, default)


class RiskEngine:
    def __init__(self, config_path):
        self.config_path = Path(config_path)
        with self.config_path.open("r", encoding="utf-8") as handle:
            config = yaml.safe_load(handle) or {}
        if str(config.get("scoring_version")) != SCORING_VERSION:
            raise ValueError("risk-scoring config version does not match src.version")
        self.maximum_score = int(config["maximum_score"])
        self.rule_base_scores = {str(key): int(value) for key, value in config["rule_base_scores"].items()}
        self.multi_rule_bonus_value = int(config["multi_rule_bonus"])
        indicator = config["indicator_bonus"]
        self.points_per_indicator = int(indicator["points_per_additional_indicator"])
        self.maximum_indicator_bonus = int(indicator["maximum_bonus"])
        self.risk_levels = config["risk_levels"]
        self._validate_config()

    def _validate_config(self):
        if self.maximum_score != 100:
            raise ValueError("V1 maximum_score must be 100")
        if not self.rule_base_scores:
            raise ValueError("rule_base_scores cannot be empty")
        expected_minimum = 0
        for name in ("low", "medium", "high", "critical"):
            band = self.risk_levels.get(name)
            if not band or int(band["minimum"]) != expected_minimum:
                raise ValueError("risk level ranges must be contiguous from zero")
            expected_minimum = int(band["maximum"]) + 1
        if expected_minimum != self.maximum_score + 1:
            raise ValueError("risk level ranges must end at maximum_score")

    def risk_level_for_score(self, score):
        if not isinstance(score, int) or not 0 <= score <= self.maximum_score:
            raise ValueError("score must be an integer between 0 and 100")
        for name in ("low", "medium", "high", "critical"):
            band = self.risk_levels[name]
            if int(band["minimum"]) <= score <= int(band["maximum"]):
                return name
        raise ValueError("score is outside configured risk levels")

    def assess(self, alert):
        matches = list(_field(alert, "matched_rules", []) or [])
        if not matches:
            raise ValueError("cannot score an alert without matched rules")

        rule_ids = sorted({_field(match, "rule_id") for match in matches})
        unknown = sorted(set(rule_ids).difference(self.rule_base_scores))
        if unknown:
            raise ValueError("unknown rule IDs: %s" % ", ".join(unknown))

        ranked = sorted(rule_ids, key=lambda item: (-self.rule_base_scores[item], item))
        base_rule_id = ranked[0]
        base_rule_score = self.rule_base_scores[base_rule_id]
        multi_rule_bonus = self.multi_rule_bonus_value if len(rule_ids) > 1 else 0
        indicators = sorted({indicator for match in matches for indicator in (_field(match, "matched_indicators", []) or [])})
        indicator_count = len(indicators)
        indicator_bonus = min(
            max(0, indicator_count - 1) * self.points_per_indicator,
            self.maximum_indicator_bonus,
        )
        total_score = min(self.maximum_score, base_rule_score + multi_rule_bonus + indicator_bonus)
        risk_level = self.risk_level_for_score(total_score)

        reasons = ["%s基础分%d" % (base_rule_id, base_rule_score)]
        if multi_rule_bonus:
            reasons.append("同时命中%d条规则加%d" % (len(rule_ids), multi_rule_bonus))
        else:
            reasons.append("仅命中一条规则，多规则加分0")
        additional = max(0, indicator_count - 1)
        reasons.append("额外命中%d个不同指标加%d" % (additional, indicator_bonus))
        reasons.append("总分%d，风险等级%s；仅表示人工处置优先级" % (total_score, risk_level))

        return RiskAssessment(
            alert_id=_field(alert, "alert_id"),
            base_rule_id=base_rule_id,
            base_rule_score=base_rule_score,
            multi_rule_bonus=multi_rule_bonus,
            indicator_bonus=indicator_bonus,
            indicator_count=indicator_count,
            total_score=total_score,
            risk_level=risk_level,
            score_reasons=reasons,
            scoring_version=SCORING_VERSION,
        )

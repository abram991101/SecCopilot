# 候选标准安全告警模型

## 五层对象

1. `CandidateSecurityEvent`：保存从日志验证得到的标准化事实；
2. `DetectionMatch`：保存一条规则对一个事件的确定性匹配原因；
3. `CandidateSecurityAlert`：把同一源事件的一个或多个 DetectionMatch 聚合为一个待复核告警。
4. `RiskAssessment`：保存独立、确定性的风险优先级计算及逐项原因；
5. `ScoredSecurityAlert`：组合原 `CandidateSecurityAlert`、`RiskAssessment` 和五项版本信息。

## DetectionMatch

字段包括 `rule_id`、`rule_name`、`rule_description`、`base_severity`、`matched_indicators`、`evidence` 和 `false_positive_notes`。`base_severity` 是规则的静态元数据，不是风险评分或最终风险等级。

## CandidateSecurityAlert

字段包括：

```text
alert_id, alert_time, title, source_event_id, computer,
account_name, process_name, process_image, command_line_summary,
parent_process_name, mitre_technique, matched_rules, evidence,
source_file, source_record_index, status
```

同一源事件最多输出一个告警，多规则命中保存在 `matched_rules`。`alert_id` 使用 UUID5，由固定字符串与 `source_event_id` 生成；相同输入重复运行保持一致。

命令行只保存 `sha256:<16位前缀>;length:<字符数>` 摘要。状态固定为 `needs_review`。

## RiskAssessment 与 ScoredSecurityAlert

`RiskAssessment` 包含 `alert_id`、基础规则与基础分、多规则加分、指标加分、指标数、总分、风险等级、解释原因和评分版本。总分为 0–100，等级仅表示人工处置优先级。

`ScoredSecurityAlert` 不修改原告警，而是组合：

```text
alert, risk_assessment,
event_schema_version, alert_schema_version, rule_set_version,
scoring_version, pipeline_version
```

## 明确不包含

原 `CandidateSecurityAlert` 仍没有风险字段。组合评分对象不包含攻击成功结论、AI 输出、研判意见、知识库内容或处置建议；系统风险等级也不是最终人工严重度。

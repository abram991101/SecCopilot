# V1.1 语义增强流水线

## 版本关系

V1 是冻结回归基线。V1.1 不覆盖任何 V1 文件，只将告警 Schema 从 1.0 提升到 1.1、流水线从 1.0 提升到 1.1，并新增 `semantic_summary_version 1.0`。事件 Schema、规则集、风险评分、知识库、研判 Schema 和报告模板均保持 1.0。

## 处理顺序

```text
流式读取 Sysmon XML
→ 只转换 Event ID 1
→ 计算原有派生字段
→ 执行原有 SC-PS-001 / SC-PS-004
→ 生成相同 CandidateSecurityAlert
→ 在命令行仍在内存时提取 SecuritySemanticSummary
→ 丢弃事件对象中的完整命令行
→ 使用原 RiskEngine 评分
→ 生成 V1.1 研判和 Markdown 报告
```

同一源事件沿用 V1 `alert_id`。V1.1 不增加或删除告警，不改变规则匹配、命令行脱敏摘要、风险分或风险等级。

## 运行

```powershell
.\.venv\Scripts\python.exe scripts\run_pipeline_v1_1.py
.\.venv\Scripts\python.exe scripts\generate_assessments_v1_1.py
.\.venv\Scripts\python.exe scripts\evaluate_semantic_v1_1.py
.\.venv\Scripts\python.exe scripts\check_regression.py
```

输出为 `data/processed/v1_1_alerts.jsonl`、`data/processed/v1_1_scored_alerts.jsonl`、`data/processed/v1_1_assessments.jsonl`、29 份单条报告和一个汇总报告。离线黄金集位于 `data/evaluation/v1_1_semantic_gold.json`，运行时流水线和研判生成器不得读取该文件。

## 回归结果

V1 与 V1.1 均为 29 个告警，告警 ID、规则集合、风险分和风险等级逐条一致。风险分布保持 medium 22、high 4、critical 3，范围 45–72。

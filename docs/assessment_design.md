# V1 规则化研判设计

## 分层模型

- `BehaviorContext`：从运行时证据确定性提取的行为标签、依据、可见性和未知项。
- `KnowledgeReference`：本地知识候选、检索分和命中原因。
- `RuleBasedAssessment`：已确认事实、风险解释、上下文、知识引用、模板摘要、调查步骤、条件性处置考虑和版本。

## 事实与推断

`facts` 只保存告警可直接确认的时间、主机、账户、进程、父进程、规则 ID、指标、系统风险、来源文件和记录索引。行为标签只能进入 `behavior_context`，不能回写事实。系统不会改变 `RiskAssessment` 的分数或等级。

`assessment_id` 使用告警 ID 和 `assessment_schema_version` 生成 UUID5；`assessment_time` 使用源告警时间。相同输入、知识库和版本重复运行会得到相同研判 JSON。

## 中文模板约束

摘要使用“显示出”“与……特征一致”“建议核验”“证据不足”等审慎措辞。禁止生成确定性失陷或行为结果结论。每条告警产生 3 至 6 个与上下文相关的只读人工排查步骤；处置考虑必须以“如确认”“如后续”或“在完成”开头，不执行任何操作。

## 人工标签隔离

生成脚本没有人工复核文件参数，也不导入人工分析模块。人工 CSV 只由 `scripts/evaluate_assessments.py` 在 29 条研判生成后读取。修改一个未传入生成器的人工 CSV 副本不会改变研判输出，该约束由单元测试固定。

## 版本

每条研判记录 `rule_set_version`、`scoring_version`、`knowledge_base_version`、`assessment_schema_version`、`report_template_version` 和 `pipeline_version`。原有五个版本仍由受保护的 `src/version.py` 管理；新增研判组件版本由兼容扩展 `src/assessment_versions.py` 管理，并引用而不复制原版本值。

## V1.1 兼容方式

V1.1 研判通过 `RuleBasedAssessmentV11` 消费组合式语义增强告警。已确认事实可列出结构化工具、行为、指标、载荷可见性和解码元数据，但不包含命令行或解码原文。知识检索优先匹配明确行为标签，再使用规则、指标和 TF-IDF；具体行为会产生对应的只读排查步骤。

V1.1 仍使用相同风险评估，不调整分数或等级。`assessment_id` 纳入流水线版本以与 V1 输出区分，但源 `alert_id` 保持一致。运行时不导入人工复核或黄金评估数据。

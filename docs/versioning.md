# 版本管理

所有运行时版本值集中定义在 `src/version.py`，其他代码只导入使用，不重复硬编码。当前版本均为 `1.0`：

| 版本 | 含义 | 需要升级的情况 |
|---|---|---|
| `event_schema_version` | `CandidateSecurityEvent` 字段与验证语义 | 增删字段、改变类型或验证规则 |
| `alert_schema_version` | `CandidateSecurityAlert` 字段与聚合语义 | 改变告警结构、聚合方式或必填字段 |
| `rule_set_version` | 正式规则集合和匹配逻辑 | 增删规则或改变任一匹配条件 |
| `scoring_version` | 风险公式、权重和等级边界 | 改变基础分、加分、上限或等级范围 |
| `pipeline_version` | 端到端处理顺序和输出契约 | 改变处理阶段、去重方式或主要输出行为 |

补充说明：纯文档、注释或不影响输出的内部重构不要求升级。修复会改变既有输出时必须升级对应版本，并明确审查回归基线；风险分布基线只能在提升 `scoring_version` 后由人工确认更新。

## 复现检测结果

1. 使用 Python 3.11 和 `requirements.txt`；
2. 使用相同的原始日志、`config/selected_detection_rules.yml` 与 `config/risk_scoring_v1.yml`；
3. 检查评分 JSONL 中五个版本字段；
4. 依次运行检测、评分和 `scripts/check_regression.py`；
5. 回归结果必须与 `config/v1_regression_baseline.yml` 一致。

版本只能说明代码和配置契约，不能替代输入日志的文件哈希和来源记录。

## V1.1 独立版本

冻结的 V1 值仍由 `src/version.py` 管理且不修改。`src/v1_1_versions.py` 引用已有值，只定义 V1.1 的差异：

| 版本 | V1 | V1.1 | 原因 |
|---|---:|---:|---|
| event schema | 1.0 | 1.0 | 标准安全事件未变 |
| alert schema | 1.0 | 1.1 | 新增组合式安全语义摘要 |
| rule set | 1.0 | 1.0 | 两条规则未变 |
| scoring | 1.0 | 1.0 | 语义不参与评分 |
| pipeline | 1.0 | 1.1 | 新增检测阶段语义提取 |
| semantic summary | 不适用 | 1.0 | 新组件 |
| knowledge / assessment / report | 1.0 | 1.0 | 内容和输出契约未变 |

复现 V1.1 还应保存原始日志哈希、V1.1 JSONL、语义黄金集的离线来源说明和测试结果。改变语义字段或提取条件时提升 `semantic_summary_version`；改变 V1.1 告警组合契约时提升告警版本；改变处理阶段时提升流水线版本。
# 研判阶段版本补充

原有事件、告警、规则、评分和流水线版本仍集中在受保护的 `src/version.py`。本轮不提升这五个版本。`src/assessment_versions.py` 作为兼容扩展，只新增并集中管理：

- `knowledge_base_version: 1.0`
- `assessment_schema_version: 1.0`
- `report_template_version: 1.0`

知识条目或检索语义实质改变时提升知识库版本；`RuleBasedAssessment` 字段或验证语义改变时提升研判 Schema 版本；报告章节、措辞约束或渲染语义改变时提升模板版本。复现时应同时保存评分告警、知识目录、六项研判记录版本和代码测试结果。

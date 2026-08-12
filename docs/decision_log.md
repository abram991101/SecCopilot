# 决策记录

## D-001：V1 选择方案 A

- 决策：只支持 Sysmon Event ID 1。
- 证据：406 条事件的重点进程字段全部非空；正式语义确认 118 条 PowerShell 解释器进程；至少两条规则有实际命中。
- 未选择 B：Event ID 1→3 仅关联 10/979，Event ID 1→22 为 13/49，且匹配样本均早于对应 Process Create；无法作为稳定首版上下文。

## D-002：主时间使用 System.TimeCreated

- 决策：`System.TimeCreated.@SystemTime` 映射为 `timestamp`。
- 备用：`EventData.UtcTime`。
- 原因：SystemTime 自带 UTC 标识；`CreationUtcTime` 只表示文件对象时间，不能替代事件时间。

## D-003：区分系统记录 PID 与行为 PID

- `System.Execution.@ProcessID` → `system_event_process_id`；
- `EventData.ProcessId` → `process_id`；
- Source/Target/Parent PID 保留各自方向语义，不合并；
- PID 不单独用于跨事件关联。

## D-004：用户字段双轨保留

- `EventData.User` → `account_name`，用于人类展示；
- `System.Security.@UserID` → `account_sid`，用于保留记录安全上下文；
- 账户名称缺失时保持 null，不从 SID 虚构名称。

## D-005：候选规则只选两条

- 选择 `SC-PS-001`：编码命令，实际 PowerShell 命中 7；
- 选择 `SC-PS-004`：下载/内存执行迹象，实际 PowerShell 命中 25；
- 不选隐藏窗口和执行策略绕过：实际命中 0；
- 不选 NoProfile：虽命中 57 条 PowerShell，但单独信号弱、合法使用常见；
- 不选父子进程规则：缺少正常基线，不能按常识认定组合恶意。

## D-006：候选 Schema 不包含告警判断

候选事件模型只保存来源事实和简单派生值，拒绝额外风险字段。该决策仍有效；后来实现的风险评分保存在独立 `RiskAssessment` 组合层，不回写候选事件或原告警。知识、研判和大模型输出仍为规划中。

## D-007：修正 PowerShell 进程语义

- `is_powershell=true` 只允许 `powershell.exe`、`pwsh.exe`、`powershell_ise.exe`；
- `splunk-powershell.exe` 不是 PowerShell 解释器；
- `wsmprovhost.exe` 是远程管理宿主，使用 `is_remote_management_host=true`，不再计入 PowerShell；
- PowerShell 计数由 119 修正为 118，远程管理宿主为 1；
- 两条正式规则仍为 7 和 25，因为该 `wsmprovhost.exe` 事件未命中正式规则。

## D-008：一个事件聚合为一个告警

同一事件的两条规则命中合并到一个 `CandidateSecurityAlert.matched_rules`。`alert_id` 使用源事件 ID 的 UUID5，保证重复运行稳定。正式结果为 32 次规则命中、其中 3 条重叠，聚合为 29 条唯一告警。

## D-009：版本值集中在 src/version.py

事件 Schema、告警 Schema、规则集、评分和流水线版本均为 `1.0`，只在 `src/version.py` 定义。评分输出显式携带版本；改变输出语义时提升对应版本，评分规则改变时必须提升 `scoring_version` 后人工审查风险基线。

## D-010：评分取最高规则基础分

多规则告警不直接累加 55 和 45，而是取最高基础分 55，再加多规则 15 和额外指标分。这样避免相关规则重复放大，并能逐项解释每一分。实际 29 条告警分布为 medium 22、high 4、critical 3，范围 45–72。

## D-011：系统评分与人工结论分离

`RiskAssessment` 只表示处置优先级；初始人工复核模板中的标签、人工严重度、原因和备注由系统留空，后续只由人工填写。命令行只进入最长 160 字符的脱敏摘要、原始长度和 SHA-256，不保存完整原文。当前人工填写结果受只读保护。

## D-012：保留评分1.0并设计但不实施1.1

29条人工初步复核中，系统与人工严重度一致2条、系统高5条、系统低22条。三条双规则marker告警均为系统critical、人工medium；明确Mimikatz或反向Shell的5条为系统medium、人工critical。决定保留1.0作为冻结回归基线，不原地修改；后续只在形成可测试的载荷与父进程上下文字段后设计1.1。

## D-013：人工复核标签不等于生产准确率

人工标签分布为27条 `likely_true_positive`、2条 `unclear`、0条 `likely_benign`。它评价攻击测试样本中的规则命中和可见行为，不能称为生产误报率、真实准确率、真实检出率或攻击成功结论。人工复核源CSV作为只读证据保存，不由系统改写。

## D-014：人工复核只用于离线评估

运行时上下文、知识检索、研判和报告只消费 `ScoredSecurityAlert`。生成脚本不接受人工 CSV 参数；离线评估只能在 29 条研判生成后读取人工结果。禁止按告警 ID、命令哈希或人工理由返回预写结论。

## D-015：载荷语义不可见时保持未知

受保护的 `v1_scored_alerts.jsonl` 只保留命令行 SHA-256 摘要和长度。即使人工复核表中存在 Mimikatz、SharpHound、TCPClient 或低影响 marker 文本，运行时也不能使用。因此真实输出只确认规则指标和 WMI 父进程等仍可见上下文；特定工具覆盖缺口由离线评估记录，不回流生成。

## D-016：小型本地知识和规则化报告

V1 使用 11 个项目内 YAML 条目、确定性精确匹配和 TF-IDF 辅助排序。研判采用事实、推断、未知三层结构，输出 29 个 Markdown 报告和汇总。检索候选不等于行为事实，处置建议均为条件性人工考虑。

## D-017：研判组件版本兼容扩展

受保护的 `src/version.py` 继续唯一管理原有五个 1.0 版本且未修改。为满足新增组件版本同时避免复制旧值，`src/assessment_versions.py` 仅定义 `knowledge_base_version`、`assessment_schema_version` 和 `report_template_version`，并从原版本模块引用既有值。

## D-018：V1 冻结并新增独立 V1.1

不修改 V1 输出、规则、评分或版本源。V1.1 复用事件 Schema 1.0、规则集1.0、评分1.0、知识库1.0、研判Schema1.0和报告模板1.0；仅将告警Schema提升为1.1、流水线提升为1.1，并新增语义摘要1.0。V1.1 使用独立代码入口和输出文件，原 `alert_id` 保持不变。

## D-019：只在原始命令行仍在内存时提取语义

具体工具与行为不能从 V1 的哈希摘要恢复。决定在 V1.1 检测阶段对当前事件执行确定性提取和受限 Base64 只读解码，随后丢弃完整命令行/载荷。序列化结果只保存结构化指标、状态、长度和 SHA-256；不执行内容，不按告警 ID 或人工结论补全。

## D-020：语义黄金标签严格离线

黄金集来源于最终人工复核，只用于比较 V1/V1.1 覆盖。运行时流水线、上下文、知识检索、研判和报告均不得读取 `data/evaluation/v1_1_semantic_gold.json` 或人工复核 CSV。当前目标数据上的完整覆盖是离线测试结果，不是生产准确率。

## D-021：展示层保持完全只读

Streamlit只读取已生成的V1/V1.1 JSONL、评估文件和Markdown报告，不读取原始日志、不导入检测流水线、不提供数据编辑或自动处置。人工复核只在明确标注的离线区域展示。单条报告读取必须通过UUID验证并限制在固定报告目录，防止路径穿越。

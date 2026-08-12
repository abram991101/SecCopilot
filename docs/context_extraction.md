# V1 行为上下文提取

## 输入边界

`src/context_extractor.py` 只读取 `ScoredSecurityAlert` 中的候选告警、规则命中、指标、证据、进程、父进程、命令行摘要、风险结果和版本。它不读取 `data/review/v1_alert_review.csv`，也不接受人工标签参数。

## 确定性标签

- `encoded_command`：命中 `SC-PS-001` 或已确认编码指标。
- `download_execute`：命中 `SC-PS-004` 或下载指标。
- `memory_execution`：已确认 `invoke_expression`、`iex` 或 `from_base64_string` 指标。
- `credential_dumping`：脱敏摘要明确包含 Mimikatz、Invoke-Mimikatz 或 DumpCreds。
- `domain_recon`：脱敏摘要明确包含 SharpHound。
- `reverse_shell`：摘要同时包含 TCPClient 与网络流读写或命令执行语义。
- `wmi_parent_execution`：父进程名称严格等于 `wmiprvse.exe`。
- 应用路径绕过、注册表、NTFS ADS 和低影响 marker：必须有明确文本语义。
- `encoded_payload_unknown`：编码命令已命中、载荷不可见且没有其他明确载荷行为语义。

短词匹配使用单词或调用边界；不能从普通网络词推断反向连接，也不能从数据集名称自动推断某个 Atomic 测试。

## 当前真实结果

29 条告警中：`download_execute` 25、`memory_execution` 25、`encoded_command` 7、`encoded_payload_unknown` 7、`wmi_parent_execution` 2。上下文置信度为 low 27、medium 2、high 0。

当前 `v1_scored_alerts.jsonl` 的 `command_line_summary` 只有 SHA-256 前缀和原始长度。因此，Mimikatz、SharpHound、TCPClient、注册表、ADS 和低影响 marker 即使出现在人工复核用脱敏摘要中，也不能在运行时合法恢复；真实运行结果不会猜测或按 `alert_id` 补全这些标签。

## V1.1 上下文来源

V1.1 优先消费检测阶段生成的 `SecuritySemanticSummary`，不再尝试从 V1 哈希摘要恢复载荷。工具、行为和标准化指标来自原始命令行或安全解码文本的确定性证据；上下文仅复制这些结构化事实并补充未知项。

为保持知识库 1.0 内容冻结，上下文层将 `registry_script_execution` 显式兼容映射到知识库已有的 `registry_modification` 检索分类；安全语义摘要仍保留更精确的原标签。

真实 V1.1 结果为 high 18、medium 9、low 2。高置信度来自明确工具名或组合行为证据，不来自攻击测试数据集身份。两个 low 对应编码载荷缺少可确认具体语义。该置信度只反映行为语义证据充分程度，不改变系统风险分。

## 不确定性

每条上下文至少记录载荷可见性、资产重要性、正常业务基线、网络与后续进程缺失、攻击模拟数据来源及授权状态未知。置信度表示上下文证据充分程度，不替代系统风险分，也不是恶意概率。

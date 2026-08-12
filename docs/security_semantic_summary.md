# V1.1 安全语义摘要

## 目标与边界

V1 告警刻意不保存完整命令行，因而在后续研判阶段无法恢复 Mimikatz、SharpHound、反向 Shell 等具体语义。V1.1 在 Event ID 1 原始命令行仍位于内存时执行确定性提取，随后只保留 `SecuritySemanticSummary`、原有脱敏摘要和哈希；不保存完整命令行或完整解码载荷，不执行载荷，也不读取人工复核 CSV。

## 数据结构

摘要保存工具、行为、技术与通用执行指标，以及载荷可见性、有限解码状态、解码长度和 SHA-256、置信度、理由与未知项。允许的载荷可见性为 `visible`、`partially_visible`、`decoded_for_analysis`、`redacted_or_unknown`；置信度为 low、medium、high。

工具名称只在文本明确出现时记录。行为标签是可审计的上下文证据，不是新检测规则，不改变告警数量、风险分或攻击结果判断。

## 确定性匹配条件

- `credential_dumping`：出现有效调用语义中的 `Invoke-Mimikatz`、`Mimikatz` 或 `DumpCreds`；只作为注册表字符串写入的脚本名不据此判定凭据转储。
- `domain_recon`：明确出现 `SharpHound` 或 `Invoke-BloodHound`。
- `reverse_shell`：同时存在 `TCPClient`、网络流读写和循环或命令执行迹象；只有 `TCPClient` 不触发。
- `app_path_bypass`：明确出现 `Invoke-AppPathBypass` 或 `AppPathBypass`。
- `registry_script_execution`：注册表写入/路径证据与脚本执行上下文同时存在。
- `ntfs_ads_execution`：`-Stream` 或备用数据流路径语法与读写/执行证据同时存在。
- `wmi_parent_execution`：父进程 basename 严格等于 `wmiprvse.exe`，仅描述上下文。
- `low_impact_test_marker`：当前数据中实际确认的三个条件同时出现：`art-marker.txt`、`Atomic Red Team` 和 `Set-Content`。普通 `test` 或 `atomic` 不触发。
- `encoded_payload_unknown`：命中编码命令，但安全解码失败或解码后没有上述明确语义；若已识别具体行为则不描述为完全未知。

## 安全 Base64 解码

只识别独立的 `-EncodedCommand` 或 `-enc` 参数，Base64 输入上限 100,000 字符，解码文本上限 200,000 字符。输入必须完全符合 Base64 字符集；优先尝试 UTF-16LE，必要时尝试 UTF-8。超限、无效或不可识别编码均返回显式状态并停止分析。

解码过程不调用 PowerShell、不写临时脚本、不执行内容。完整解码文本只作为局部内存值参与模式判断，序列化结果仅包含成功状态、长度、SHA-256 和结构化语义。

## 当前真实结果

29 条 V1.1 告警中识别：凭据转储 3、域侦察 3、反向 Shell 2、应用路径绕过 3、注册表脚本执行 3、NTFS ADS 1、WMI 父进程 2、低影响 marker 3、仅编码载荷未知 2。4 条编码参数载荷均成功按 UTF-16LE 解码；未保存或执行载荷。

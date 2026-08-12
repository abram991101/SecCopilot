# Splunk Attack Data 初步数据剖析

本报告只描述本轮实际获取的单个日志，不代表整个 Splunk Attack Data。

## 文件与解析概况

- 文件：`third_party/attack_data/datasets/attack_techniques/T1059.001/atomic_red_team/windows-sysmon.log`
- 文件大小：38928903 字节
- 实际识别格式：`xml`
- Git LFS 指针：否
- 记录总数：21926
- 解析成功：21926
- 解析失败：0
- 解析成功率：100.00%
- Attack Data 提交：`14016bd4e7c2abb5406cd67c810f88dc948b02a0`

## YAML 元数据

- MITRE 技术编号：T1059.001
- 数据集描述：Invoke-atomictest T1059.001 of all Atomic Red Team T1059.001 PowerShell tests.

| 日志名称 | 路径 | sourcetype | source | 候选大小（字节） | 大小依据 |
|---|---|---|---|---:|---|
| captcha_windows-sysmon | `/datasets/attack_techniques/T1059.001/atomic_red_team/captcha_windows-sysmon.log` | `XmlWinEventLog` | `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` | 2153 | Git LFS pointer |
| get_ciminstance_windows-powershell | `/datasets/attack_techniques/T1059.001/atomic_red_team/get_ciminstance_windows-powershell.log` | `XmlWinEventLog` | `XmlWinEventLog:Microsoft-Windows-PowerShell/Operational` | 5946 | Git LFS pointer |
| start_stop_service_windows-powershell | `/datasets/attack_techniques/T1059.001/atomic_red_team/start_stop_service_windows-powershell.log` | `XmlWinEventLog` | `XmlWinEventLog:Microsoft-Windows-PowerShell/Operational` | 27260 | Git LFS pointer |
| windows-security-2 | `/datasets/attack_techniques/T1059.001/atomic_red_team/windows-security-2.log` | `XmlWinEventLog` | `XmlWinEventLog:Security` | 1384 | Git LFS pointer |
| 4104-psremoting-windows-powershell | `/datasets/attack_techniques/T1059.001/atomic_red_team/4104-psremoting-windows-powershell.log` | `XmlWinEventLog` | `XmlWinEventLog:Microsoft-Windows-PowerShell/Operational` | 41228 | Git LFS pointer |
| win32_scheduledjob_windows-powershell | `/datasets/attack_techniques/T1059.001/atomic_red_team/win32_scheduledjob_windows-powershell.log` | `XmlWinEventLog` | `XmlWinEventLog:Microsoft-Windows-PowerShell/Operational` | 21142 | Git LFS pointer |
| enableat_windows-sysmon | `/datasets/attack_techniques/T1059.001/atomic_red_team/enableat_windows-sysmon.log` | `XmlWinEventLog` | `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` | 2285 | Git LFS pointer |
| windows-sysmon | `/datasets/attack_techniques/T1059.001/atomic_red_team/windows-sysmon.log` | `XmlWinEventLog` | `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` | 38928903 | working tree file |

## 事件类型分布

| 事件类型 | 数量 |
|---|---:|
| `10` | 16150 |
| `23` | 3846 |
| `3` | 979 |
| `1` | 406 |
| `11` | 243 |
| `13` | 124 |
| `17` | 118 |
| `22` | 49 |
| `7` | 11 |

## 重点候选信息

状态按成功解析记录计算：覆盖率 100% 为“已确认存在”，0% 为“不存在”，介于两者之间为“仅部分事件存在”；无成功记录时为“当前无法确认”。

| 候选信息 | 状态 | 出现记录数 | 覆盖率 |
|---|---|---:|---:|
| 时间 | 已确认存在 | 21926 | 100.00% |
| 主机 | 已确认存在 | 21926 | 100.00% |
| 用户 | 已确认存在 | 21926 | 100.00% |
| Event ID | 已确认存在 | 21926 | 100.00% |
| provider | 已确认存在 | 21926 | 100.00% |
| channel | 已确认存在 | 21926 | 100.00% |
| process image | 仅部分事件存在 | 5776 | 26.34% |
| parent process image | 仅部分事件存在 | 406 | 1.85% |
| command line | 仅部分事件存在 | 406 | 1.85% |
| process ID | 已确认存在 | 21926 | 100.00% |
| process GUID | 仅部分事件存在 | 5776 | 26.34% |
| source IP | 仅部分事件存在 | 979 | 4.46% |
| destination IP | 仅部分事件存在 | 979 | 4.46% |
| destination port | 仅部分事件存在 | 979 | 4.46% |
| file path | 仅部分事件存在 | 4100 | 18.70% |
| file hash | 仅部分事件存在 | 4263 | 19.44% |
| DNS query | 仅部分事件存在 | 49 | 0.22% |
| raw event | 不存在 | 0 | 0.00% |

## 字段清单

完整递归字段统计见 `data/profiles/field_inventory.csv`；结构化统计见 `data/profiles/dataset_profile.json`。

## 脱敏样例

仅保存 3 条、每条最多 30 个字段的脱敏样例，见 `data/samples/redacted_samples.jsonl`。原始日志未复制到项目数据目录。

## 解析失败

- 失败记录数：0
- 本次未发现解析失败记录。

## 边界

本报告不确定最终标准事件 Schema，不推断未出现字段，也不证明攻击是否成功。

# Event ID 1 专项分析

本报告基于实际 406 条 Process Create 事件。命令行样例仅保存不可逆摘要，不输出原文。

## 字段覆盖率

| 字段 | 原始路径 | 出现 | 非空 | 覆盖率 |
|---|---|---:|---:|---:|
| UtcTime | `EventData.UtcTime` | 406 | 406 | 100.00% |
| Computer | `System.Computer` | 406 | 406 | 100.00% |
| User | `EventData.User` | 406 | 406 | 100.00% |
| ProcessGuid | `EventData.ProcessGuid` | 406 | 406 | 100.00% |
| ProcessId | `EventData.ProcessId` | 406 | 406 | 100.00% |
| Image | `EventData.Image` | 406 | 406 | 100.00% |
| FileVersion | `EventData.FileVersion` | 406 | 406 | 100.00% |
| Description | `EventData.Description` | 406 | 406 | 100.00% |
| Product | `EventData.Product` | 406 | 406 | 100.00% |
| Company | `EventData.Company` | 406 | 406 | 100.00% |
| OriginalFileName | `EventData.OriginalFileName` | 406 | 406 | 100.00% |
| CommandLine | `EventData.CommandLine` | 406 | 406 | 100.00% |
| CurrentDirectory | `EventData.CurrentDirectory` | 406 | 406 | 100.00% |
| IntegrityLevel | `EventData.IntegrityLevel` | 406 | 406 | 100.00% |
| Hashes | `EventData.Hashes` | 406 | 406 | 100.00% |
| ParentProcessGuid | `EventData.ParentProcessGuid` | 406 | 406 | 100.00% |
| ParentProcessId | `EventData.ParentProcessId` | 406 | 406 | 100.00% |
| ParentImage | `EventData.ParentImage` | 406 | 406 | 100.00% |
| ParentCommandLine | `EventData.ParentCommandLine` | 406 | 406 | 100.00% |
| RuleName | `EventData.RuleName` | 406 | 406 | 100.00% |
| LogonGuid | `EventData.LogonGuid` | 406 | 406 | 100.00% |
| LogonId | `EventData.LogonId` | 406 | 406 | 100.00% |
| TerminalSessionId | `EventData.TerminalSessionId` | 406 | 406 | 100.00% |

## PowerShell 进程

- PowerShell 解释器进程（修正后）：118
- `powershell.exe`：118
- `pwsh.exe`：0
- 其他已定义 PowerShell 解释器：0
- 远程管理宿主 `wsmprovhost.exe`：1（不计入 PowerShell）
- 非 PowerShell 进程：288

识别仅依据 Image 的文件名（不区分大小写）；命令行出现 powershell 不会改变进程分类。上一阶段将 `wsmprovhost.exe` 计为其他宿主，本阶段按正式语义修正并在决策日志中留痕。

## 进程名称分布

| 进程名 | 数量 |
|---|---:|
| `powershell.exe` | 118 |
| `splunk-powershell.exe` | 68 |
| `splunk-regmon.exe` | 34 |
| `splunk-winprintmon.exe` | 34 |
| `splunk-admon.exe` | 33 |
| `splunk-netmon.exe` | 33 |
| `splunk-monitornohandle.exe` | 33 |
| `cmd.exe` | 18 |
| `cvtres.exe` | 7 |
| `csc.exe` | 7 |
| `whoami.exe` | 6 |
| `hostname.exe` | 4 |
| `notepad.exe` | 3 |
| `mshta.exe` | 3 |
| `reg.exe` | 3 |
| `explorer.exe` | 1 |
| `wsmprovhost.exe` | 1 |

## 父进程名称分布

| 父进程名 | 数量 |
|---|---:|
| `splunkd.exe` | 235 |
| `powershell.exe` | 86 |
| `wmiprvse.exe` | 57 |
| `cmd.exe` | 18 |
| `csc.exe` | 7 |
| `svchost.exe` | 2 |
| `explorer.exe` | 1 |

## 命令行完整性与长度

- 空命令行：0
- 非空命令行：406
- 最短：7
- 最长：1560
- 中位数：74.0
- 平均值：145.167

## 候选命令行特征

| 特征 | 命中事件 | PowerShell 进程 | 非 PowerShell 进程 | 占 PowerShell 事件 |
|---|---:|---:|---:|---:|
| encoded_command | 7 | 7 | 0 | 5.88% |
| hidden_window | 0 | 0 | 0 | 0.00% |
| execution_policy_bypass | 0 | 0 | 0 | 0.00% |
| download_or_memory | 34 | 25 | 9 | 21.01% |
| no_profile | 63 | 57 | 6 | 47.90% |

## 可行性结论

Event ID 1 是否足以支持至少两条有实际命中的可解释规则：**是**。所有命中只表示可疑迹象，不表示攻击成功。

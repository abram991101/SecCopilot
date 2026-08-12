# 检测规则可行性分析

本轮只统计候选规则，不实现检测引擎。命中表示可疑迹象，不表示攻击成功或主机失陷。规则实际命中要求 Image 属于已定义 PowerShell 宿主；全进程特征命中用于观察关键词误报面。

| 规则 | 实际规则命中 | 全进程特征命中 | PowerShell | 非 PowerShell 特征命中 | 可解释 | 适合 V1 | 最终选择 |
|---|---:|---:|---:|---:|---|---|---|
| SC-PS-001 PowerShell 编码命令 | 7 | 7 | 7 | 0 | 是 | 是 | 是 |
| SC-PS-002 PowerShell 隐藏窗口执行 | 0 | 0 | 0 | 0 | 是 | 否 | 否 |
| SC-PS-003 PowerShell 执行策略绕过 | 0 | 0 | 0 | 0 | 是 | 否 | 否 |
| SC-PS-004 PowerShell 下载或内存执行迹象 | 25 | 34 | 25 | 9 | 是 | 是 | 是 |
| SC-PS-005 PowerShell NoProfile 参数 | 57 | 63 | 57 | 6 | 是 | 是 | 否 |
| SC-PROC-006 可疑父子进程关系 | 未定义 | 未定义 | 未定义 | 未定义 | 否 | 否 | 否 |

## 实际父子进程分布

| 父进程 | 子进程 | 数量 |
|---|---|---:|
| `splunkd.exe` | `splunk-powershell.exe` | 68 |
| `wmiprvse.exe` | `powershell.exe` | 57 |
| `powershell.exe` | `powershell.exe` | 48 |
| `splunkd.exe` | `splunk-regmon.exe` | 34 |
| `splunkd.exe` | `splunk-winprintmon.exe` | 34 |
| `splunkd.exe` | `splunk-admon.exe` | 33 |
| `splunkd.exe` | `splunk-netmon.exe` | 33 |
| `splunkd.exe` | `splunk-monitornohandle.exe` | 33 |
| `powershell.exe` | `cmd.exe` | 15 |
| `cmd.exe` | `powershell.exe` | 12 |
| `csc.exe` | `cvtres.exe` | 7 |
| `powershell.exe` | `csc.exe` | 7 |
| `powershell.exe` | `whoami.exe` | 6 |
| `powershell.exe` | `hostname.exe` | 4 |
| `powershell.exe` | `notepad.exe` | 3 |
| `cmd.exe` | `mshta.exe` | 3 |
| `cmd.exe` | `cmd.exe` | 3 |
| `powershell.exe` | `reg.exe` | 3 |
| `explorer.exe` | `powershell.exe` | 1 |
| `svchost.exe` | `explorer.exe` | 1 |
| `svchost.exe` | `wsmprovhost.exe` | 1 |

缺少正常业务基线，不能仅凭这些组合的频次认定恶意，因此父子进程规则暂不采用。

## 误报边界

- **SC-PS-001**：编码参数也可能用于合法自动化、软件部署或测试。
- **SC-PS-002**：隐藏窗口可用于合法后台任务，需结合父进程、账户和来源判断。
- **SC-PS-003**：运维脚本和安装程序可能临时绕过执行策略。
- **SC-PS-004**：管理员下载脚本、软件更新和测试代码可能使用相同 API。
- **SC-PS-005**：-NoProfile/-nop 常用于提升启动速度，本身风险指示性较弱。
- **SC-PROC-006**：当前只有攻击模拟数据且没有正常基线，无法仅凭频次定义异常组合。

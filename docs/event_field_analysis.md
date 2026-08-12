# 按 Event ID 字段分析

所有覆盖率均以对应 Event ID 的事件数量为分母，不使用全量 21,926 作为分母。

## 含义验证

| Event ID | 数量 | Provider | 验证含义 | 状态 |
|---:|---:|---|---|---|
| 1 | 406 | Microsoft-Windows-Sysmon=406 | Process Create | 已由 Provider 与字段结构验证 |
| 3 | 979 | Microsoft-Windows-Sysmon=979 | Network Connect | 已由 Provider 与字段结构验证 |
| 7 | 11 | Microsoft-Windows-Sysmon=11 | Image Load | 已由 Provider 与字段结构验证 |
| 10 | 16150 | Microsoft-Windows-Sysmon=16150 | Process Access | 已由 Provider 与字段结构验证 |
| 11 | 243 | Microsoft-Windows-Sysmon=243 | File Create | 已由 Provider 与字段结构验证 |
| 13 | 124 | Microsoft-Windows-Sysmon=124 | Registry Value Set | 已由 Provider 与字段结构验证 |
| 17 | 118 | Microsoft-Windows-Sysmon=118 | Named Pipe Created | 已由 Provider 与字段结构验证 |
| 22 | 49 | Microsoft-Windows-Sysmon=49 | DNS Query | 已由 Provider 与字段结构验证 |
| 23 | 3846 | Microsoft-Windows-Sysmon=3846 | File Delete Archived | 已由 Provider 与字段结构验证 |

## Event ID 1：Process Create

事件数量：406。

| 字段 | 类型 | 出现 | 非空 | 覆盖率 | 近似唯一值 | 标准化 | 检测 | 敏感 |
|---|---|---:|---:|---:|---:|---|---|---|
| `EventData.CommandLine` | string | 406 | 406 | 100.00% | 134 | 是 | 是 | 是 |
| `EventData.Company` | string | 406 | 406 | 100.00% | 4 | 否 | 否 | 否 |
| `EventData.CurrentDirectory` | string | 406 | 406 | 100.00% | 5 | 是 | 否 | 否 |
| `EventData.Description` | string | 406 | 406 | 100.00% | 17 | 否 | 否 | 是 |
| `EventData.FileVersion` | string | 406 | 406 | 100.00% | 9 | 否 | 否 | 否 |
| `EventData.Hashes` | string | 406 | 406 | 100.00% | 17 | 是 | 是 | 是 |
| `EventData.Image` | string | 406 | 406 | 100.00% | 17 | 是 | 是 | 是 |
| `EventData.IntegrityLevel` | string | 406 | 406 | 100.00% | 2 | 是 | 是 | 否 |
| `EventData.LogonGuid` | guid | 406 | 406 | 100.00% | 7 | 否 | 否 | 是 |
| `EventData.LogonId` | string | 406 | 406 | 100.00% | 5 | 否 | 否 | 否 |
| `EventData.OriginalFileName` | string | 406 | 406 | 100.00% | 17 | 否 | 否 | 是 |
| `EventData.ParentCommandLine` | string | 406 | 406 | 100.00% | 26 | 是 | 是 | 是 |
| `EventData.ParentImage` | string | 406 | 406 | 100.00% | 7 | 是 | 是 | 是 |
| `EventData.ParentProcessGuid` | guid | 406 | 406 | 100.00% | 48 | 是 | 是 | 是 |
| `EventData.ParentProcessId` | integer | 406 | 406 | 100.00% | 47 | 是 | 是 | 是 |
| `EventData.ProcessGuid` | guid | 406 | 406 | 100.00% | 406 | 是 | 是 | 是 |
| `EventData.ProcessId` | integer | 406 | 406 | 100.00% | 367 | 是 | 是 | 是 |
| `EventData.Product` | string | 406 | 406 | 100.00% | 7 | 否 | 否 | 否 |
| `EventData.RuleName` | string | 406 | 406 | 100.00% | 1 | 否 | 否 | 否 |
| `EventData.TerminalSessionId` | integer | 406 | 406 | 100.00% | 2 | 否 | 否 | 否 |
| `EventData.User` | string | 406 | 406 | 100.00% | 2 | 是 | 是 | 是 |
| `EventData.UtcTime` | datetime | 406 | 406 | 100.00% | 406 | 是 | 是 | 否 |
| `System.Channel` | string | 406 | 406 | 100.00% | 1 | 是 | 否 | 否 |
| `System.Computer` | string | 406 | 406 | 100.00% | 3 | 是 | 是 | 是 |
| `System.Correlation` | empty | 406 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.EventID` | integer | 406 | 406 | 100.00% | 1 | 是 | 是 | 否 |
| `System.EventRecordID` | integer | 406 | 406 | 100.00% | 406 | 否 | 否 | 否 |
| `System.Execution` | empty | 406 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.Execution.@ProcessID` | integer | 406 | 406 | 100.00% | 3 | 是 | 否 | 是 |
| `System.Execution.@ThreadID` | integer | 406 | 406 | 100.00% | 3 | 否 | 否 | 否 |
| `System.Keywords` | string | 406 | 406 | 100.00% | 1 | 否 | 否 | 否 |
| `System.Level` | integer | 406 | 406 | 100.00% | 1 | 否 | 否 | 否 |
| `System.Opcode` | integer | 406 | 406 | 100.00% | 1 | 否 | 否 | 否 |
| `System.Provider` | empty | 406 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.Provider.@Guid` | guid | 406 | 406 | 100.00% | 1 | 否 | 否 | 是 |
| `System.Provider.@Name` | string | 406 | 406 | 100.00% | 1 | 是 | 否 | 否 |
| `System.Security` | empty | 406 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.Security.@UserID` | string | 406 | 406 | 100.00% | 1 | 是 | 否 | 是 |
| `System.Task` | integer | 406 | 406 | 100.00% | 1 | 否 | 否 | 否 |
| `System.TimeCreated` | empty | 406 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.TimeCreated.@SystemTime` | string | 406 | 406 | 100.00% | 406 | 是 | 否 | 否 |
| `System.Version` | integer | 406 | 406 | 100.00% | 1 | 否 | 否 | 否 |

## Event ID 3：Network Connect

事件数量：979。

| 字段 | 类型 | 出现 | 非空 | 覆盖率 | 近似唯一值 | 标准化 | 检测 | 敏感 |
|---|---|---:|---:|---:|---:|---|---|---|
| `EventData.DestinationHostname` | string | 979 | 979 | 100.00% | 25 | 是 | 否 | 是 |
| `EventData.DestinationIp` | ip_address | 979 | 979 | 100.00% | 43 | 是 | 是 | 是 |
| `EventData.DestinationIsIpv6` | boolean | 979 | 979 | 100.00% | 2 | 否 | 否 | 是 |
| `EventData.DestinationPort` | integer | 979 | 979 | 100.00% | 161 | 是 | 是 | 否 |
| `EventData.DestinationPortName` | string | 979 | 979 | 100.00% | 11 | 否 | 否 | 否 |
| `EventData.Image` | string | 979 | 979 | 100.00% | 14 | 是 | 是 | 是 |
| `EventData.Initiated` | boolean | 979 | 979 | 100.00% | 2 | 否 | 否 | 否 |
| `EventData.ProcessGuid` | guid | 979 | 979 | 100.00% | 44 | 是 | 是 | 是 |
| `EventData.ProcessId` | integer | 979 | 979 | 100.00% | 54 | 是 | 是 | 是 |
| `EventData.Protocol` | string | 979 | 979 | 100.00% | 2 | 否 | 否 | 否 |
| `EventData.RuleName` | string | 979 | 979 | 100.00% | 1 | 否 | 否 | 否 |
| `EventData.SourceHostname` | string | 979 | 979 | 100.00% | 4 | 否 | 否 | 是 |
| `EventData.SourceIp` | ip_address | 979 | 979 | 100.00% | 10 | 是 | 是 | 是 |
| `EventData.SourceIsIpv6` | boolean | 979 | 979 | 100.00% | 2 | 否 | 否 | 是 |
| `EventData.SourcePort` | integer | 979 | 979 | 100.00% | 562 | 否 | 否 | 否 |
| `EventData.SourcePortName` | string | 979 | 979 | 100.00% | 5 | 否 | 否 | 否 |
| `EventData.User` | string | 979 | 979 | 100.00% | 5 | 是 | 是 | 是 |
| `EventData.UtcTime` | datetime | 979 | 979 | 100.00% | 878 | 是 | 是 | 否 |
| `System.Channel` | string | 979 | 979 | 100.00% | 1 | 是 | 否 | 否 |
| `System.Computer` | string | 979 | 979 | 100.00% | 3 | 是 | 是 | 是 |
| `System.Correlation` | empty | 979 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.EventID` | integer | 979 | 979 | 100.00% | 1 | 是 | 是 | 否 |
| `System.EventRecordID` | integer | 979 | 979 | 100.00% | 979 | 否 | 否 | 否 |
| `System.Execution` | empty | 979 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.Execution.@ProcessID` | integer | 979 | 979 | 100.00% | 3 | 是 | 否 | 是 |
| `System.Execution.@ThreadID` | integer | 979 | 979 | 100.00% | 3 | 否 | 否 | 否 |
| `System.Keywords` | string | 979 | 979 | 100.00% | 1 | 否 | 否 | 否 |
| `System.Level` | integer | 979 | 979 | 100.00% | 1 | 否 | 否 | 否 |
| `System.Opcode` | integer | 979 | 979 | 100.00% | 1 | 否 | 否 | 否 |
| `System.Provider` | empty | 979 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.Provider.@Guid` | guid | 979 | 979 | 100.00% | 1 | 否 | 否 | 是 |
| `System.Provider.@Name` | string | 979 | 979 | 100.00% | 1 | 是 | 否 | 否 |
| `System.Security` | empty | 979 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.Security.@UserID` | string | 979 | 979 | 100.00% | 1 | 是 | 否 | 是 |
| `System.Task` | integer | 979 | 979 | 100.00% | 1 | 否 | 否 | 否 |
| `System.TimeCreated` | empty | 979 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.TimeCreated.@SystemTime` | string | 979 | 979 | 100.00% | 979 | 是 | 否 | 否 |
| `System.Version` | integer | 979 | 979 | 100.00% | 1 | 否 | 否 | 否 |

## Event ID 7：Image Load

事件数量：11。

| 字段 | 类型 | 出现 | 非空 | 覆盖率 | 近似唯一值 | 标准化 | 检测 | 敏感 |
|---|---|---:|---:|---:|---:|---|---|---|
| `EventData.Company` | string | 11 | 11 | 100.00% | 1 | 否 | 否 | 否 |
| `EventData.Description` | string | 11 | 11 | 100.00% | 5 | 否 | 否 | 是 |
| `EventData.FileVersion` | string | 11 | 11 | 100.00% | 4 | 否 | 否 | 否 |
| `EventData.Hashes` | string | 11 | 11 | 100.00% | 5 | 是 | 是 | 是 |
| `EventData.Image` | string | 11 | 11 | 100.00% | 1 | 是 | 是 | 是 |
| `EventData.ImageLoaded` | string | 11 | 11 | 100.00% | 5 | 否 | 否 | 是 |
| `EventData.OriginalFileName` | string | 11 | 11 | 100.00% | 5 | 否 | 否 | 是 |
| `EventData.ProcessGuid` | guid | 11 | 11 | 100.00% | 2 | 是 | 是 | 是 |
| `EventData.ProcessId` | integer | 11 | 11 | 100.00% | 2 | 是 | 是 | 是 |
| `EventData.Product` | string | 11 | 11 | 100.00% | 1 | 否 | 否 | 否 |
| `EventData.RuleName` | string | 11 | 11 | 100.00% | 1 | 否 | 否 | 否 |
| `EventData.Signature` | string | 11 | 11 | 100.00% | 1 | 否 | 否 | 否 |
| `EventData.SignatureStatus` | string | 11 | 11 | 100.00% | 1 | 否 | 否 | 否 |
| `EventData.Signed` | boolean | 11 | 11 | 100.00% | 1 | 否 | 否 | 否 |
| `EventData.UtcTime` | datetime | 11 | 11 | 100.00% | 9 | 是 | 是 | 否 |
| `System.Channel` | string | 11 | 11 | 100.00% | 1 | 是 | 否 | 否 |
| `System.Computer` | string | 11 | 11 | 100.00% | 2 | 是 | 是 | 是 |
| `System.Correlation` | empty | 11 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.EventID` | integer | 11 | 11 | 100.00% | 1 | 是 | 是 | 否 |
| `System.EventRecordID` | integer | 11 | 11 | 100.00% | 11 | 否 | 否 | 否 |
| `System.Execution` | empty | 11 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.Execution.@ProcessID` | integer | 11 | 11 | 100.00% | 2 | 是 | 否 | 是 |
| `System.Execution.@ThreadID` | integer | 11 | 11 | 100.00% | 2 | 否 | 否 | 否 |
| `System.Keywords` | string | 11 | 11 | 100.00% | 1 | 否 | 否 | 否 |
| `System.Level` | integer | 11 | 11 | 100.00% | 1 | 否 | 否 | 否 |
| `System.Opcode` | integer | 11 | 11 | 100.00% | 1 | 否 | 否 | 否 |
| `System.Provider` | empty | 11 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.Provider.@Guid` | guid | 11 | 11 | 100.00% | 1 | 否 | 否 | 是 |
| `System.Provider.@Name` | string | 11 | 11 | 100.00% | 1 | 是 | 否 | 否 |
| `System.Security` | empty | 11 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.Security.@UserID` | string | 11 | 11 | 100.00% | 1 | 是 | 否 | 是 |
| `System.Task` | integer | 11 | 11 | 100.00% | 1 | 否 | 否 | 否 |
| `System.TimeCreated` | empty | 11 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.TimeCreated.@SystemTime` | string | 11 | 11 | 100.00% | 11 | 是 | 否 | 否 |
| `System.Version` | integer | 11 | 11 | 100.00% | 1 | 否 | 否 | 否 |

## Event ID 10：Process Access

事件数量：16150。

| 字段 | 类型 | 出现 | 非空 | 覆盖率 | 近似唯一值 | 标准化 | 检测 | 敏感 |
|---|---|---:|---:|---:|---:|---|---|---|
| `EventData.CallTrace` | string | 16150 | 16150 | 100.00% | 236 | 否 | 否 | 否 |
| `EventData.GrantedAccess` | string | 16150 | 16150 | 100.00% | 14 | 否 | 是 | 否 |
| `EventData.RuleName` | string | 16150 | 16150 | 100.00% | 1 | 否 | 否 | 否 |
| `EventData.SourceImage` | string | 16150 | 16150 | 100.00% | 19 | 否 | 否 | 是 |
| `EventData.SourceProcessGUID` | guid | 16150 | 16150 | 100.00% | 283 | 是 | 是 | 是 |
| `EventData.SourceProcessId` | integer | 16150 | 16150 | 100.00% | 267 | 是 | 否 | 是 |
| `EventData.SourceThreadId` | integer | 16150 | 16150 | 100.00% | 348 | 否 | 否 | 否 |
| `EventData.TargetImage` | string | 16150 | 16150 | 100.00% | 52 | 否 | 否 | 是 |
| `EventData.TargetProcessGUID` | guid | 16150 | 16150 | 100.00% | 629 | 是 | 是 | 是 |
| `EventData.TargetProcessId` | integer | 16150 | 16150 | 100.00% | 570 | 是 | 否 | 是 |
| `EventData.UtcTime` | datetime | 16150 | 16150 | 100.00% | 1822 | 是 | 是 | 否 |
| `System.Channel` | string | 16150 | 16150 | 100.00% | 1 | 是 | 否 | 否 |
| `System.Computer` | string | 16150 | 16150 | 100.00% | 3 | 是 | 是 | 是 |
| `System.Correlation` | empty | 16150 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.EventID` | integer | 16150 | 16150 | 100.00% | 1 | 是 | 是 | 否 |
| `System.EventRecordID` | integer | 16150 | 16150 | 100.00% | >=5000 | 否 | 否 | 否 |
| `System.Execution` | empty | 16150 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.Execution.@ProcessID` | integer | 16150 | 16150 | 100.00% | 3 | 是 | 否 | 是 |
| `System.Execution.@ThreadID` | integer | 16150 | 16150 | 100.00% | 3 | 否 | 否 | 否 |
| `System.Keywords` | string | 16150 | 16150 | 100.00% | 1 | 否 | 否 | 否 |
| `System.Level` | integer | 16150 | 16150 | 100.00% | 1 | 否 | 否 | 否 |
| `System.Opcode` | integer | 16150 | 16150 | 100.00% | 1 | 否 | 否 | 否 |
| `System.Provider` | empty | 16150 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.Provider.@Guid` | guid | 16150 | 16150 | 100.00% | 1 | 否 | 否 | 是 |
| `System.Provider.@Name` | string | 16150 | 16150 | 100.00% | 1 | 是 | 否 | 否 |
| `System.Security` | empty | 16150 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.Security.@UserID` | string | 16150 | 16150 | 100.00% | 1 | 是 | 否 | 是 |
| `System.Task` | integer | 16150 | 16150 | 100.00% | 1 | 否 | 否 | 否 |
| `System.TimeCreated` | empty | 16150 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.TimeCreated.@SystemTime` | string | 16150 | 16150 | 100.00% | >=5000 | 是 | 否 | 否 |
| `System.Version` | integer | 16150 | 16150 | 100.00% | 1 | 否 | 否 | 否 |

## Event ID 11：File Create

事件数量：243。

| 字段 | 类型 | 出现 | 非空 | 覆盖率 | 近似唯一值 | 标准化 | 检测 | 敏感 |
|---|---|---:|---:|---:|---:|---|---|---|
| `EventData.CreationUtcTime` | datetime | 243 | 243 | 100.00% | 138 | 否 | 否 | 否 |
| `EventData.Image` | string | 243 | 243 | 100.00% | 4 | 是 | 是 | 是 |
| `EventData.ProcessGuid` | guid | 243 | 243 | 100.00% | 128 | 是 | 是 | 是 |
| `EventData.ProcessId` | integer | 243 | 243 | 100.00% | 127 | 是 | 是 | 是 |
| `EventData.RuleName` | string | 243 | 243 | 100.00% | 3 | 否 | 否 | 否 |
| `EventData.TargetFilename` | string | 243 | 243 | 100.00% | 140 | 是 | 是 | 是 |
| `EventData.UtcTime` | datetime | 243 | 243 | 100.00% | 207 | 是 | 是 | 否 |
| `System.Channel` | string | 243 | 243 | 100.00% | 1 | 是 | 否 | 否 |
| `System.Computer` | string | 243 | 243 | 100.00% | 3 | 是 | 是 | 是 |
| `System.Correlation` | empty | 243 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.EventID` | integer | 243 | 243 | 100.00% | 1 | 是 | 是 | 否 |
| `System.EventRecordID` | integer | 243 | 243 | 100.00% | 243 | 否 | 否 | 否 |
| `System.Execution` | empty | 243 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.Execution.@ProcessID` | integer | 243 | 243 | 100.00% | 3 | 是 | 否 | 是 |
| `System.Execution.@ThreadID` | integer | 243 | 243 | 100.00% | 3 | 否 | 否 | 否 |
| `System.Keywords` | string | 243 | 243 | 100.00% | 1 | 否 | 否 | 否 |
| `System.Level` | integer | 243 | 243 | 100.00% | 1 | 否 | 否 | 否 |
| `System.Opcode` | integer | 243 | 243 | 100.00% | 1 | 否 | 否 | 否 |
| `System.Provider` | empty | 243 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.Provider.@Guid` | guid | 243 | 243 | 100.00% | 1 | 否 | 否 | 是 |
| `System.Provider.@Name` | string | 243 | 243 | 100.00% | 1 | 是 | 否 | 否 |
| `System.Security` | empty | 243 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.Security.@UserID` | string | 243 | 243 | 100.00% | 1 | 是 | 否 | 是 |
| `System.Task` | integer | 243 | 243 | 100.00% | 1 | 否 | 否 | 否 |
| `System.TimeCreated` | empty | 243 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.TimeCreated.@SystemTime` | string | 243 | 243 | 100.00% | 243 | 是 | 否 | 否 |
| `System.Version` | integer | 243 | 243 | 100.00% | 1 | 否 | 否 | 否 |

## Event ID 13：Registry Value Set

事件数量：124。

| 字段 | 类型 | 出现 | 非空 | 覆盖率 | 近似唯一值 | 标准化 | 检测 | 敏感 |
|---|---|---:|---:|---:|---:|---|---|---|
| `EventData.Details` | string, ip_address | 124 | 124 | 100.00% | 63 | 否 | 否 | 否 |
| `EventData.EventType` | string | 124 | 124 | 100.00% | 1 | 否 | 否 | 否 |
| `EventData.Image` | string | 124 | 124 | 100.00% | 4 | 是 | 是 | 是 |
| `EventData.ProcessGuid` | guid | 124 | 124 | 100.00% | 8 | 是 | 是 | 是 |
| `EventData.ProcessId` | integer | 124 | 124 | 100.00% | 8 | 是 | 是 | 是 |
| `EventData.RuleName` | string | 124 | 124 | 100.00% | 1 | 否 | 否 | 否 |
| `EventData.TargetObject` | string | 124 | 124 | 100.00% | 35 | 否 | 否 | 否 |
| `EventData.UtcTime` | datetime | 124 | 124 | 100.00% | 20 | 是 | 是 | 否 |
| `System.Channel` | string | 124 | 124 | 100.00% | 1 | 是 | 否 | 否 |
| `System.Computer` | string | 124 | 124 | 100.00% | 2 | 是 | 是 | 是 |
| `System.Correlation` | empty | 124 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.EventID` | integer | 124 | 124 | 100.00% | 1 | 是 | 是 | 否 |
| `System.EventRecordID` | integer | 124 | 124 | 100.00% | 124 | 否 | 否 | 否 |
| `System.Execution` | empty | 124 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.Execution.@ProcessID` | integer | 124 | 124 | 100.00% | 2 | 是 | 否 | 是 |
| `System.Execution.@ThreadID` | integer | 124 | 124 | 100.00% | 2 | 否 | 否 | 否 |
| `System.Keywords` | string | 124 | 124 | 100.00% | 1 | 否 | 否 | 否 |
| `System.Level` | integer | 124 | 124 | 100.00% | 1 | 否 | 否 | 否 |
| `System.Opcode` | integer | 124 | 124 | 100.00% | 1 | 否 | 否 | 否 |
| `System.Provider` | empty | 124 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.Provider.@Guid` | guid | 124 | 124 | 100.00% | 1 | 否 | 否 | 是 |
| `System.Provider.@Name` | string | 124 | 124 | 100.00% | 1 | 是 | 否 | 否 |
| `System.Security` | empty | 124 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.Security.@UserID` | string | 124 | 124 | 100.00% | 1 | 是 | 否 | 是 |
| `System.Task` | integer | 124 | 124 | 100.00% | 1 | 否 | 否 | 否 |
| `System.TimeCreated` | empty | 124 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.TimeCreated.@SystemTime` | string | 124 | 124 | 100.00% | 124 | 是 | 否 | 否 |
| `System.Version` | integer | 124 | 124 | 100.00% | 1 | 否 | 否 | 否 |

## Event ID 17：Named Pipe Created

事件数量：118。

| 字段 | 类型 | 出现 | 非空 | 覆盖率 | 近似唯一值 | 标准化 | 检测 | 敏感 |
|---|---|---:|---:|---:|---:|---|---|---|
| `EventData.EventType` | string | 118 | 118 | 100.00% | 1 | 否 | 否 | 否 |
| `EventData.Image` | string | 118 | 118 | 100.00% | 2 | 是 | 是 | 是 |
| `EventData.PipeName` | string | 118 | 118 | 100.00% | 118 | 否 | 否 | 是 |
| `EventData.ProcessGuid` | guid | 118 | 118 | 100.00% | 118 | 是 | 是 | 是 |
| `EventData.ProcessId` | integer | 118 | 118 | 100.00% | 117 | 是 | 是 | 是 |
| `EventData.RuleName` | string | 118 | 118 | 100.00% | 1 | 否 | 否 | 否 |
| `EventData.UtcTime` | datetime | 118 | 118 | 100.00% | 118 | 是 | 是 | 否 |
| `System.Channel` | string | 118 | 118 | 100.00% | 1 | 是 | 否 | 否 |
| `System.Computer` | string | 118 | 118 | 100.00% | 2 | 是 | 是 | 是 |
| `System.Correlation` | empty | 118 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.EventID` | integer | 118 | 118 | 100.00% | 1 | 是 | 是 | 否 |
| `System.EventRecordID` | integer | 118 | 118 | 100.00% | 118 | 否 | 否 | 否 |
| `System.Execution` | empty | 118 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.Execution.@ProcessID` | integer | 118 | 118 | 100.00% | 2 | 是 | 否 | 是 |
| `System.Execution.@ThreadID` | integer | 118 | 118 | 100.00% | 2 | 否 | 否 | 否 |
| `System.Keywords` | string | 118 | 118 | 100.00% | 1 | 否 | 否 | 否 |
| `System.Level` | integer | 118 | 118 | 100.00% | 1 | 否 | 否 | 否 |
| `System.Opcode` | integer | 118 | 118 | 100.00% | 1 | 否 | 否 | 否 |
| `System.Provider` | empty | 118 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.Provider.@Guid` | guid | 118 | 118 | 100.00% | 1 | 否 | 否 | 是 |
| `System.Provider.@Name` | string | 118 | 118 | 100.00% | 1 | 是 | 否 | 否 |
| `System.Security` | empty | 118 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.Security.@UserID` | string | 118 | 118 | 100.00% | 1 | 是 | 否 | 是 |
| `System.Task` | integer | 118 | 118 | 100.00% | 1 | 否 | 否 | 否 |
| `System.TimeCreated` | empty | 118 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.TimeCreated.@SystemTime` | string | 118 | 118 | 100.00% | 118 | 是 | 否 | 否 |
| `System.Version` | integer | 118 | 118 | 100.00% | 1 | 否 | 否 | 否 |

## Event ID 22：DNS Query

事件数量：49。

| 字段 | 类型 | 出现 | 非空 | 覆盖率 | 近似唯一值 | 标准化 | 检测 | 敏感 |
|---|---|---:|---:|---:|---:|---|---|---|
| `EventData.Image` | string | 49 | 49 | 100.00% | 4 | 是 | 是 | 是 |
| `EventData.ProcessGuid` | guid | 49 | 49 | 100.00% | 10 | 是 | 是 | 是 |
| `EventData.ProcessId` | integer | 49 | 49 | 100.00% | 24 | 是 | 是 | 是 |
| `EventData.QueryName` | string | 49 | 49 | 100.00% | 10 | 是 | 是 | 是 |
| `EventData.QueryResults` | string | 49 | 49 | 100.00% | 13 | 否 | 否 | 是 |
| `EventData.QueryStatus` | integer | 49 | 49 | 100.00% | 1 | 是 | 否 | 是 |
| `EventData.RuleName` | string | 49 | 49 | 100.00% | 1 | 否 | 否 | 否 |
| `EventData.UtcTime` | datetime | 49 | 49 | 100.00% | 49 | 是 | 是 | 否 |
| `System.Channel` | string | 49 | 49 | 100.00% | 1 | 是 | 否 | 否 |
| `System.Computer` | string | 49 | 49 | 100.00% | 2 | 是 | 是 | 是 |
| `System.Correlation` | empty | 49 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.EventID` | integer | 49 | 49 | 100.00% | 1 | 是 | 是 | 否 |
| `System.EventRecordID` | integer | 49 | 49 | 100.00% | 49 | 否 | 否 | 否 |
| `System.Execution` | empty | 49 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.Execution.@ProcessID` | integer | 49 | 49 | 100.00% | 2 | 是 | 否 | 是 |
| `System.Execution.@ThreadID` | integer | 49 | 49 | 100.00% | 2 | 否 | 否 | 否 |
| `System.Keywords` | string | 49 | 49 | 100.00% | 1 | 否 | 否 | 否 |
| `System.Level` | integer | 49 | 49 | 100.00% | 1 | 否 | 否 | 否 |
| `System.Opcode` | integer | 49 | 49 | 100.00% | 1 | 否 | 否 | 否 |
| `System.Provider` | empty | 49 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.Provider.@Guid` | guid | 49 | 49 | 100.00% | 1 | 否 | 否 | 是 |
| `System.Provider.@Name` | string | 49 | 49 | 100.00% | 1 | 是 | 否 | 否 |
| `System.Security` | empty | 49 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.Security.@UserID` | string | 49 | 49 | 100.00% | 1 | 是 | 否 | 是 |
| `System.Task` | integer | 49 | 49 | 100.00% | 1 | 否 | 否 | 否 |
| `System.TimeCreated` | empty | 49 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.TimeCreated.@SystemTime` | string | 49 | 49 | 100.00% | 49 | 是 | 否 | 否 |
| `System.Version` | integer | 49 | 49 | 100.00% | 1 | 否 | 否 | 否 |

## Event ID 23：File Delete Archived

事件数量：3846。

| 字段 | 类型 | 出现 | 非空 | 覆盖率 | 近似唯一值 | 标准化 | 检测 | 敏感 |
|---|---|---:|---:|---:|---:|---|---|---|
| `EventData.Archived` | boolean | 3846 | 3846 | 100.00% | 1 | 否 | 否 | 否 |
| `EventData.Hashes` | string | 3846 | 3846 | 100.00% | 3334 | 是 | 是 | 是 |
| `EventData.Image` | string | 3846 | 3846 | 100.00% | 11 | 是 | 是 | 是 |
| `EventData.IsExecutable` | boolean | 3846 | 3846 | 100.00% | 2 | 否 | 否 | 否 |
| `EventData.ProcessGuid` | guid | 3846 | 3846 | 100.00% | 151 | 是 | 是 | 是 |
| `EventData.ProcessId` | integer | 3846 | 3846 | 100.00% | 149 | 是 | 是 | 是 |
| `EventData.RuleName` | string | 3846 | 3846 | 100.00% | 1 | 否 | 否 | 否 |
| `EventData.TargetFilename` | string | 3846 | 3846 | 100.00% | 322 | 是 | 是 | 是 |
| `EventData.User` | string | 3846 | 3846 | 100.00% | 3 | 是 | 是 | 是 |
| `EventData.UtcTime` | datetime | 3846 | 3846 | 100.00% | 3468 | 是 | 是 | 否 |
| `System.Channel` | string | 3846 | 3846 | 100.00% | 1 | 是 | 否 | 否 |
| `System.Computer` | string | 3846 | 3846 | 100.00% | 3 | 是 | 是 | 是 |
| `System.Correlation` | empty | 3846 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.EventID` | integer | 3846 | 3846 | 100.00% | 1 | 是 | 是 | 否 |
| `System.EventRecordID` | integer | 3846 | 3846 | 100.00% | 3846 | 否 | 否 | 否 |
| `System.Execution` | empty | 3846 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.Execution.@ProcessID` | integer | 3846 | 3846 | 100.00% | 3 | 是 | 否 | 是 |
| `System.Execution.@ThreadID` | integer | 3846 | 3846 | 100.00% | 3 | 否 | 否 | 否 |
| `System.Keywords` | string | 3846 | 3846 | 100.00% | 1 | 否 | 否 | 否 |
| `System.Level` | integer | 3846 | 3846 | 100.00% | 1 | 否 | 否 | 否 |
| `System.Opcode` | integer | 3846 | 3846 | 100.00% | 1 | 否 | 否 | 否 |
| `System.Provider` | empty | 3846 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.Provider.@Guid` | guid | 3846 | 3846 | 100.00% | 1 | 否 | 否 | 是 |
| `System.Provider.@Name` | string | 3846 | 3846 | 100.00% | 1 | 是 | 否 | 否 |
| `System.Security` | empty | 3846 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.Security.@UserID` | string | 3846 | 3846 | 100.00% | 1 | 是 | 否 | 是 |
| `System.Task` | integer | 3846 | 3846 | 100.00% | 1 | 否 | 否 | 否 |
| `System.TimeCreated` | empty | 3846 | 0 | 100.00% | 0 | 否 | 否 | 否 |
| `System.TimeCreated.@SystemTime` | string | 3846 | 3846 | 100.00% | 3846 | 是 | 否 | 否 |
| `System.Version` | integer | 3846 | 3846 | 100.00% | 1 | 否 | 否 | 否 |

## 结构差异结论

各 Event ID 的 System 字段结构高度一致，但 EventData 由事件语义决定。CommandLine 与 ParentImage 属于 Event ID 1；网络字段属于 Event ID 3；Source/Target 进程字段属于 Event ID 10；QueryName 属于 Event ID 22。不能用全量覆盖率否定事件专属字段价值。

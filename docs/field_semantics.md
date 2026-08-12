# 字段语义说明

| 原始字段 | 中文名称 | Event ID | 语义 | 展示 | 关联 | V1 Schema | 注意事项 |
|---|---|---|---|---|---|---|---|
| `System.Execution.@ProcessID` | 事件记录进程 PID | 1,3,7,10,11,13,17,22,23 | Windows Event System/Execution 中的记录执行进程，不是默认的行为进程 | 是 | 否 | 是 | 展示时必须标为 system_event_process_id |
| `EventData.ProcessId` | 行为进程 PID | 1,3,7,11,13,17,22,23 | Sysmon 事件载荷中的实际行为进程 PID | 是 | 是 | 是 | 与 ProcessGuid、Computer、时间共同使用 |
| `EventData.SourceProcessId` | 源进程 PID | 10 | Event ID 10 中发起进程访问的源进程 PID | 是 | 是 | 否 | 仅 Event ID 10；不能当作通用 process_id |
| `EventData.TargetProcessId` | 目标进程 PID | 10 | Event ID 10 中被访问进程的目标 PID | 是 | 是 | 否 | 仅 Event ID 10；不能当作通用 process_id |
| `EventData.ParentProcessId` | 父进程 PID | 1 | Event ID 1 中新建进程的父进程 PID | 是 | 是 | 是 | PID 有复用风险，优先 ParentProcessGuid |
| `System.Security.@UserID` | 事件记录主体 SID | 1,3,7,10,11,13,17,22,23 | System/Security 中的 SID，表示事件记录安全上下文 | 是 | 否 | 是 | 不能替代 EventData.User 的账户名称语义 |
| `EventData.User` | 行为账户名称 | 1,3,23 | Sysmon EventData 中与实际行为相关的账户名称 | 是 | 否 | 是 | 缺失时保留 account_name=null，并展示 account_sid |
| `EventData.SourceUser` | 源账户名称 | 未出现 | 候选源进程账户字段；当前日志未发现 | 否 | 否 | 否 | 当前日志无此字段 |
| `EventData.TargetUser` | 目标账户名称 | 未出现 | 候选目标进程账户字段；当前日志未发现 | 否 | 否 | 否 | 当前日志无此字段 |
| `System.TimeCreated.@SystemTime` | 系统事件时间 | 1,3,7,10,11,13,17,22,23 | Windows Event System 中带 UTC 偏移的事件生成时间 | 是 | 是 | 是 | 第一版主时间；统一为带时区 UTC datetime |
| `EventData.UtcTime` | Sysmon 行为时间 | 1,3,7,10,11,13,17,22,23 | Sysmon EventData 中记录的 UTC 行为时间 | 是 | 是 | 是 | 第一备用并用于交叉校验；原值无显式 Z，按 UTC 解释 |
| `EventData.CreationUtcTime` | 文件创建时间 | 11 | Event ID 11 中目标文件的创建时间 | 是 | 否 | 否 | 对象属性时间，不应覆盖事件 timestamp |
| `System.Computer` | 主机 | 1,3,7,10,11,13,17,22,23 | 产生事件的 Windows 计算机名称 | 是 | 是 | 是 | 可作为统一 computer；关联时与 GUID/PID 一起使用 |
| `EventData.ProcessGuid` | 行为进程 GUID | 1,3,7,11,13,17,22,23 | Sysmon 为行为进程分配的标识，可跨相关事件关联 | 是 | 是 | 是 | 需与 Computer 和时间窗口共同校验 |
| `EventData.ParentProcessGuid` | 父进程 GUID | 1 | Event ID 1 中父进程的 Sysmon GUID | 是 | 是 | 是 | 用于父子进程关联 |
| `EventData.SourceProcessGUID` | 源进程 GUID | 10 | Event ID 10 中发起访问的源进程 GUID | 是 | 是 | 否 | 与 TargetProcessGUID 语义不同 |
| `EventData.TargetProcessGUID` | 目标进程 GUID | 10 | Event ID 10 中被访问进程 GUID | 是 | 是 | 否 | 与 SourceProcessGUID 语义不同 |

## V1 选择

- 主时间：`System.TimeCreated.@SystemTime`，统一为 UTC、带时区的 datetime。
- 备用时间：`EventData.UtcTime`；`CreationUtcTime` 是对象属性时间，不覆盖事件时间。
- 展示用户：优先 `EventData.User`；缺失时保持 `account_name=null` 并展示 `System.Security.@UserID`。
- 行为 PID：`EventData.ProcessId`；`System.Execution.@ProcessID` 单独命名为 `system_event_process_id`。
- 主机：`System.Computer` 可作为 V1 的统一 `computer`。
- 关联：优先 ProcessGuid + Computer + 时间窗口；不单独使用 PID。

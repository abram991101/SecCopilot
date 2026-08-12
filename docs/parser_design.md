# Event ID 1 正式流式解析器设计

## 输入与范围

`src/sysmon_parser.py` 只处理现有 Splunk Attack Data `windows-sysmon.log` 中 Provider 为 `Microsoft-Windows-Sysmon` 的 Event ID 1。其他 Event ID 会计入总读取数，但不会转换成标准安全事件。

## 流式边界

解析器逐行读取文件，只在内存中保留当前一个 `<Event>`。事件起点必须匹配 `<Event>` 或 `<Event ...>`，不会把 `<EventData>` 误认为新事件；因此能够处理跨物理行事件且不会加载完整日志。

单条事件经过以下步骤：

1. 识别逻辑 Event 边界；
2. 使用 ElementTree 解析当前 Event；
3. 读取 System 与 EventData 白名单字段；
4. 跳过非 Event ID 1；
5. 将整数、GUID、时间和哈希转换为候选类型；
6. 使用 `CandidateSecurityEvent` 验证；
7. 失败时保存记录索引和简短错误，继续下一条。

## 字段映射

- `System.TimeCreated.@SystemTime` → `timestamp`，缺失时才使用 `EventData.UtcTime`；
- `System.Execution.@ProcessID` → `system_event_process_id`；
- `System.Security.@UserID` → `account_sid`；
- `System.Computer` → `computer`；
- `EventData.ProcessId` → `process_id`；
- `EventData.User` → `account_name`；
- Process/Parent 字段保持方向语义；
- `Hashes` 按逗号和等号转换成算法到摘要的字典。

解析器不保存完整 XML，不虚构缺失可选字段。`internal_event_id` 使用 UUID5，由 dataset ID、文件名、逻辑记录索引、Computer 和 EventRecordID 稳定生成。

## 实际验证

完整日志读取 21,926 条逻辑事件，Event ID 1 为 406 条，成功转换 406，失败 0。

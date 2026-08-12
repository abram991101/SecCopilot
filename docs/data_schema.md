# V1 候选标准安全事件 Schema

`CandidateSecurityEvent` 是第一版标准安全事件候选模型，不是最终标准告警模型。当前只接受方案 A 选定的 Sysmon Event ID 1。

## 核心字段

`internal_event_id`、`timestamp`、`computer`、`event_id`、`event_type`、`source_type`、`dataset_id`、`mitre_technique`、`original_file_name` 和 `original_record_index` 为必填。

`system_event_process_id` 单独表达 `System.Execution.@ProcessID`，避免与行为进程 `process_id` 混淆。

## Event ID 1 可选字段

- 身份：`account_name`、`account_sid`；
- 行为进程：`process_guid`、`process_id`、`process_image`、`command_line`、`current_directory`、`integrity_level`、`file_hashes`；
- 父进程：`parent_process_guid`、`parent_process_id`、`parent_process_image`、`parent_command_line`。

可选字段缺失时模型仍可验证通过。模型不复制完整原始 XML。

## 派生字段

进程名取 Image 的小写 basename；命令行长度必须等于实际字符数；PowerShell 和远程管理宿主分开判断；命令行特征由已测试的确定性函数计算；`event_category` 对当前范围固定为 `process_create`。

本阶段另新增 `DetectionMatch` 和 `CandidateSecurityAlert`，二者属于规则结果和候选告警层，不改变标准事件事实字段。

## 验证规则

- `event_id` 必须为 1；
- `timestamp` 必须是可解析且带时区的时间；
- GUID 使用 UUID 类型并接受 Sysmon 花括号形式；
- PID/记录索引使用严格整数并限制非负或正数；
- SID 必须符合 Windows SID 基本形态；
- MITRE 编号必须符合 `T1059.001` 形态；
- 未声明字段被拒绝，因此风险评分、告警结论或大模型输出不能混入事件模型。

## 当前限制

该模型只由一份 T1059.001 Sysmon 日志验证。网络、DNS、文件上下文字段尚未进入 V1；Event ID 1 的 Hash 字符串到字典转换已在正式解析器实现。

# 第一版字段选择

第一版只支持 Event ID 1，不把全部 78 个原始字段复制进候选 Schema。

## 核心字段

`internal_event_id`, `timestamp`, `computer`, `event_id`, `event_type`, `source_type`, `dataset_id`, `mitre_technique`, `original_file_name`, `original_record_index`, `system_event_process_id`

## Event ID 1 可选字段

`account_name`, `account_sid`, `process_guid`, `process_id`, `process_image`, `command_line`, `current_directory`, `integrity_level`, `file_hashes`, `parent_process_guid`, `parent_process_id`, `parent_process_image`, `parent_command_line`

## 派生字段

`process_name`, `parent_process_name`, `command_line_length`, `is_powershell`, `is_remote_management_host`, `has_encoded_command`, `has_hidden_window`, `has_execution_policy_bypass`, `has_download_behavior`, `has_no_profile`, `matched_indicators`, `event_category`

派生规则：进程名取路径 basename 并转小写；命令行长度为字符数；PowerShell 分类只看 Image 文件名；五个布尔特征使用边界安全、大小写不敏感的模式；matched_indicators 保存实际命中的特征代码；event_category 对 Event ID 1 固定为 process_create。

## 暂不采用

- `network_and_dns_context`：方案 A 未选上下文事件；待第二类数据验证后启用。
- `raw_xml`：避免复制大型原始记录并降低敏感信息暴露。
- `source_and_target_process_fields`：Event ID 10 暂不在 V1 范围。
- `all_other_sysmon_fields`：未达到首版检测、展示或解释必要性。

# 派生字段提取

`src/feature_extractor.py` 对已验证的 `CandidateSecurityEvent` 返回一个新的模型，不修改源事件或原始命令行。

## 进程语义

`is_powershell` 只根据 `process_image` 的小写 basename 判断，允许：

- `powershell.exe`
- `pwsh.exe`
- `powershell_ise.exe`

`splunk-powershell.exe` 和 `wsmprovhost.exe` 均不是 PowerShell 解释器。`wsmprovhost.exe` 单独设置 `is_remote_management_host=true`。

正式结果为 118 条 PowerShell 进程和 1 条远程管理宿主。命令行中出现 `powershell` 不会改变进程分类。

## 命令行指标

所有模式大小写不敏感，短参数和短词使用命令/参数边界：

- 编码：`encoded_command`、`encoded_command_short`、`from_base64_string`；
- 下载或内存执行：`invoke_expression`、`iex`、`download_string`、`download_file`、`invoke_web_request`、`iwr`、`web_client`；
- 保留扩展指标：`hidden_window`、`execution_policy_bypass`、`no_profile`。

`matched_indicators` 保存实际命中的标准化名称。`has_encoded_command` 和 `has_download_behavior` 由对应指标集合计算。单个指标命中只表示需要关注的迹象。

## 其他派生字段

- `process_name` / `parent_process_name`：完整路径的 lowercase basename；
- `command_line_length`：原始命令行字符数，不改变命令行；
- `event_category`：当前固定为 `process_create`。

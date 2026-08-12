# 告警研判报告

## 1. 告警概览

- 告警 ID：fdec0a5a-a3d4-528f-ab3a-d4c30ff9f69b
- 时间：2021-03-01T22:53:27.638275+00:00
- 主机：win-dc-974.attackrange.local
- 系统风险：49（medium）
- 状态：needs_review

## 2. 已确认事实

- 账户：ATTACKRANGE\Administrator
- 进程：powershell.exe
- 进程路径：C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
- 父进程：powershell.exe
- 命中规则：SC-PS-004
- 命中指标：download_string、iex、web_client
- 命令追溯摘要：sha256:05129a9bc9c5ebb5;length:418
- 源记录：windows-sysmon.log / #1189

## 3. 规则与风险解释

该告警命中 SC-PS-004，系统风险仍由 scoring_version 1.0 计算为 49 分（medium）。V1.1 语义摘要只增强调查上下文，不参与加减分。当前主要缺失信息：完整命令行和完整解码载荷不会进入 V1.1 告警；结构化标签表示可观察语义，不表示行为执行成功；无法仅凭当前事件确认行为是否得到授权。

## 4. 行为上下文

- 行为标签：download_execute、memory_execution、domain_recon
- 载荷可见性：visible_redacted
- 上下文置信度：high
- 提取依据：
- 现有 SC-PS-004 特征确认下载或执行相关指标
- 原始或安全解码文本明确包含 SharpHound 或 Invoke-BloodHound

## 5. 相关安全知识

- **SharpHound 域环境侦察迹象**（KB-PS-DOMAIN-RECON，检索分 1.000）：仅当证据明确出现 SharpHound 时，标记域环境侦察语义，并核验采集范围和授权。
  - 命中原因：行为标签精确匹配: domain_recon；规则 ID 匹配: SC-PS-004；指标或关键词匹配: sharphound；确定性 TF-IDF 辅助相似度 0.612
- **PowerShell 下载或内存执行迹象**（KB-PS-DOWNLOAD-EXECUTE，检索分 0.915）：下载 API 或内存执行关键字表明命令可能获取或直接执行内容，需要核验来源、哈希和业务授权。
  - 命中原因：行为标签精确匹配: download_execute, memory_execution；规则 ID 匹配: SC-PS-004；指标或关键词匹配: download_string, iex, web_client；确定性 TF-IDF 辅助相似度 0.292

## 6. 不确定性

- 完整命令行和完整解码载荷不会进入 V1.1 告警
- 结构化标签表示可观察语义，不表示行为执行成功
- 无法仅凭当前事件确认行为是否得到授权
- 缺少资产重要性和正常业务行为基线
- 缺少网络及后续进程结果上下文
- 当前数据来自 Splunk Attack Data 攻击模拟环境

## 7. 建议排查步骤

1. 核验下载来源、相关文件哈希、数字签名和软件部署记录。
2. 核验域信息采集范围、输出文件及授权安全评估工单。
3. 核验父进程、启动账户与脚本来源是否符合已批准的运维或测试活动。
4. 检查同一主机相邻时间的进程、网络、文件和注册表事件。
5. 保留告警、源记录索引和相关日志，供人工复核与后续取证。

## 8. 处置考虑

- 如确认未经授权，提升该告警的人工调查优先级并保留相关日志证据。
- 在完成业务影响评估后，再考虑隔离主机或限制相关脚本执行。

## 9. 数据来源与版本

- 数据来源：Splunk Attack Data，T1059.001 PowerShell 测试样本
- rule_set_version：1.0
- scoring_version：1.0
- knowledge_base_version：1.0
- assessment_schema_version：1.0
- report_template_version：1.0
- pipeline_version：1.1
- semantic_summary_version：1.0

> 本报告由确定性规则模板生成，仅用于人工复核；不包含人工标签，也不执行自动处置。

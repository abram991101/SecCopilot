# SecCopilot V1.1 结构化语义研判汇总

> 本报告基于 Splunk Attack Data 攻击测试样本，不是生产环境安全态势报告。

## 告警总数

29

## 风险等级分布

- critical：3
- high：4
- medium：22

## 规则分布

- SC-PS-001：7
- SC-PS-004：25

## 结构化行为标签分布

- app_path_bypass：3
- credential_dumping：3
- domain_recon：3
- download_execute：25
- encoded_command：7
- encoded_payload_unknown：2
- low_impact_test_marker：3
- memory_execution：25
- ntfs_ads_execution：1
- registry_modification：3
- registry_script_execution：3
- reverse_shell：2
- wmi_parent_execution：2

## 研判置信度分布

- high：18
- low：2
- medium：9

## 知识条目引用分布

- KB-PS-APP-PATH-BYPASS：3
- KB-PS-CREDENTIAL-DUMP：3
- KB-PS-DOMAIN-RECON：3
- KB-PS-DOWNLOAD-EXECUTE：25
- KB-PS-ENCODED：7
- KB-PS-ENCODED-CONTEXT-LIMIT：4
- KB-PS-LOW-IMPACT-MARKER：3
- KB-PS-NTFS-ADS：1
- KB-PS-REGISTRY-EXECUTION：3
- KB-PS-REVERSE-SHELL：2
- KB-PS-WMI-PARENT：2

## V1.1 数据保护

- 完整命令行未进入告警、研判或报告。
- 解码载荷只在内存中用于确定性分析，仅保留长度和 SHA-256。
- 人工标签和复核理由不参与运行时生成。
- 新语义不参与风险评分，风险等级仍表示人工调查优先级。

## 当前限制

- 缺少生产正常行为基线、真实资产重要性和跨事件结果上下文。
- 行为标签表示字符串及组合证据，不证明对应行为执行成功。

# SecCopilot V1 规则化研判汇总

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

## 行为标签分布

- download_execute：25
- encoded_command：7
- encoded_payload_unknown：7
- memory_execution：25
- wmi_parent_execution：2

## 知识条目引用分布

- KB-PS-DOWNLOAD-EXECUTE：25
- KB-PS-ENCODED：7
- KB-PS-ENCODED-CONTEXT-LIMIT：7
- KB-PS-WMI-PARENT：2

## 高优先级告警摘要

- high/critical 告警数量：7
- 告警 ID：1420e3f9-5525-50bf-82cc-c51df5f405c0、23bd0bc7-de84-5ec8-9602-2bbb965c582e、09b62737-05ba-50f2-b3e0-633399ea28cb、d41c6001-5d02-5ad6-b064-382f23828e09、fcd48284-7295-5d23-87f0-0a8c05f8cf3c、281935a0-4267-57a2-ba2d-0209b23930ca、42df6a5f-024d-5dfc-8538-42dec6161b25

## 证据不足告警摘要

- 低上下文置信度或编码载荷未知：29
- 告警 ID：d47124c1-eb42-53b0-b2c8-fcee663bc812、fdec0a5a-a3d4-528f-ab3a-d4c30ff9f69b、f0127862-f558-5f74-9901-0490ec45687b、c28da8cb-da80-5367-8acc-124425a8ef0f、b4e20ab8-b9d2-5b02-8fc6-01ac827a08b0、973e28f6-69cc-5dca-8b45-1f492a012ac2、1420e3f9-5525-50bf-82cc-c51df5f405c0、987e683b-c638-5705-af51-a9d533a33d8e、23bd0bc7-de84-5ec8-9602-2bbb965c582e、09b62737-05ba-50f2-b3e0-633399ea28cb、d41c6001-5d02-5ad6-b064-382f23828e09、fcd48284-7295-5d23-87f0-0a8c05f8cf3c、c8864711-2627-5f57-badc-fd796850b189、ebac77f0-153e-5cc2-988b-e87d8116b152、ee3212a6-f896-539d-be35-b890e51d884d、6f183487-cf09-5514-b392-0c61aa2d7dd1、d268d7e3-5ca1-5a3d-bcf0-79750858b13a、d7fb8c56-d78a-5c98-a1fa-449679851737、281935a0-4267-57a2-ba2d-0209b23930ca、40578888-26d7-512a-8c4e-2cd423af13d5、873b6836-3031-53d0-a589-50106eac1891、879cd8bf-1c90-56e6-8b33-fab3dbbbfd74、0e4a8f54-23a1-54a5-b87f-d1a773b45328、0142b3fe-a24b-59ee-a021-152287580d44、4b363d2b-73da-5965-a879-43ed2701cb32、712b05f7-97f7-5129-ab5f-125094ce3222、028ff926-e65d-5f88-b80d-56cf1d24a495、4ca8c235-6e71-57ad-9285-7365590a6486、42df6a5f-024d-5dfc-8538-42dec6161b25

## 当前限制

- 运行时告警仅保留命令行哈希和长度，无法从当前 29 条输出识别具体工具或载荷语义。
- 缺少生产环境正常行为基线、真实资产重要性、网络和后续进程上下文。
- 系统风险等级仅表示人工处置优先级。

## 后续人工复核重点

- 在授权流程中核验完整命令、父进程、启动账户和脚本来源。
- 检查相邻时间的网络、文件、注册表和后续进程事件。
- 核验合法运维、软件部署或安全测试工单。

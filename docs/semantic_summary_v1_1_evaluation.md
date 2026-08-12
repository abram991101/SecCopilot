# V1.1 安全语义摘要离线评估

> 本评估基于 Splunk Attack Data 攻击测试样本和最终人工复核黄金标签，仅用于离线覆盖观察，不是生产环境准确率。

## V1 冻结基线

- 告警 ID 完全一致：True
- 规则差异：0
- 风险差异：0
- V1.1 风险分布：{'critical': 3, 'high': 4, 'medium': 22}
- 风险范围：45–72

## 行为标签覆盖

- `credential_dumping`：期望 3，实际 3，正确 3，漏识别 0，非预期 0。
- `domain_recon`：期望 3，实际 3，正确 3，漏识别 0，非预期 0。
- `reverse_shell`：期望 2，实际 2，正确 2，漏识别 0，非预期 0。
- `app_path_bypass`：期望 3，实际 3，正确 3，漏识别 0，非预期 0。
- `registry_script_execution`：期望 3，实际 3，正确 3，漏识别 0，非预期 0。
- `ntfs_ads_execution`：期望 1，实际 1，正确 1，漏识别 0，非预期 0。
- `wmi_parent_execution`：期望 2，实际 2，正确 2，漏识别 0，非预期 0。
- `low_impact_test_marker`：期望 3，实际 3，正确 3，漏识别 0，非预期 0。
- `encoded_payload_unknown`：期望 2，实际 2，正确 2，漏识别 0，非预期 0。

## 工具识别

- Mimikatz：{'expected_count': 3, 'actual_count': 3, 'correct_count': 3, 'missed_count': 0, 'unexpected_count': 0}
- SharpHound：{'expected_count': 3, 'actual_count': 3, 'correct_count': 3, 'missed_count': 0, 'unexpected_count': 0}

## 安全解码

- 尝试：4
- 成功：4
- 失败：0
- 超限：0
- 状态：{'not_present': 25, 'success_utf16le': 4}
- 未执行载荷，未保存完整解码文本。

## 知识检索变化

- `credential_dumping`：V1 Top1/Top3 = 0/0；V1.1 Top1/Top3 = 3/3；期望 3。
- `domain_recon`：V1 Top1/Top3 = 0/0；V1.1 Top1/Top3 = 3/3；期望 3。
- `reverse_shell`：V1 Top1/Top3 = 0/0；V1.1 Top1/Top3 = 2/2；期望 2。
- `app_path_bypass`：V1 Top1/Top3 = 0/0；V1.1 Top1/Top3 = 3/3；期望 3。
- `registry_script_execution`：V1 Top1/Top3 = 0/0；V1.1 Top1/Top3 = 3/3；期望 3。
- `ntfs_ads_execution`：V1 Top1/Top3 = 0/0；V1.1 Top1/Top3 = 1/1；期望 1。
- `wmi_parent_execution`：V1 Top1/Top3 = 0/2；V1.1 Top1/Top3 = 2/2；期望 2。
- `low_impact_test_marker`：V1 Top1/Top3 = 0/0；V1.1 Top1/Top3 = 3/3；期望 3。
- `encoded_payload_unknown`：V1 Top1/Top3 = 2/2；V1.1 Top1/Top3 = 2/2；期望 2。

## 研判置信度

- V1：{'low': 27, 'medium': 2, 'high': 0}
- V1.1：{'low': 2, 'medium': 9, 'high': 18}

## 报告与隔离检查

- 报告：29/29
- 行为特定排查步骤缺失：0
- 禁止性确定结论：0
- 人工字段泄漏：0
- 长 Base64 载荷：0
- 不安全命令/载荷字段：0
- 运行时引用人工 CSV 或黄金集：[]

## 结论

V1.1 在不改变规则和评分的前提下，把原始命令仍在内存时可确认的行为语义转换为结构化摘要。黄金标签只参与本评估，不参与运行时推断。

# 数据来源与许可证说明

## 上游数据

- Dataset：Splunk Attack Data
- Upstream repository：https://github.com/splunk/attack_data
- Upstream license：Apache License 2.0
- Upstream commit：`14016bd4e7c2abb5406cd67c810f88dc948b02a0`
- 当前分析范围：MITRE ATT&CK T1059.001 PowerShell，Windows Sysmon Event ID 1

Splunk Attack Data 是公开的攻击测试数据集，并非由 SecCopilot 作者创建。本项目使用其中一份经过选择的 Windows Sysmon 日志进行检测、风险排序、回归测试与作品演示。规则命中和测试样本标签不代表真实生产环境中的攻击成功、准确率或误报率。

## 仓库内包含的内容

完整的 `third_party/attack_data/` 及原始日志不会提交到 SecCopilot 仓库。仓库只保留运行只读 Streamlit 演示和公开测试所需的小型处理产物，包括 V1/V1.1 告警、评分告警和规则化研判 JSONL。这些产物来自上述公开攻击测试数据，且不包含完整原始命令行或完整解码载荷。

需要执行完整真实日志回归的用户，应自行从上游仓库获取对应数据，并将文件放到：

```text
third_party/attack_data/datasets/attack_techniques/T1059.001/atomic_red_team/windows-sysmon.log
```

请勿执行无筛选的完整 Git LFS 数据下载。应遵循上游项目文档与许可证，只选择性获取完成验证所需的文件。

## 许可证边界

- SecCopilot 自有源代码和项目文档使用仓库根目录中的 MIT License。
- Splunk Attack Data 及其上游内容继续受 Apache License 2.0 约束。
- SecCopilot 的 MIT License 不替代、不修改上游数据的 Apache-2.0 License。

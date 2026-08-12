# SecCopilot：安全告警智能研判系统

SecCopilot 是一个面向安全日志检测、告警优先级排序和分析的研究生求职作品集项目。它以公开攻击测试日志为输入，通过确定性规则、结构化安全语义、本地知识检索和规则化中文研判，形成可解释、可回归、可通过只读 Streamlit 界面展示的安全分析链路。

> 当前范围严格限定为 Splunk Attack Data、MITRE ATT&CK T1059.001 PowerShell 和 Sysmon Event ID 1。规则命中表示需要人工核查，不代表攻击成功或主机失陷。

## 核心结果

```text
21,926 raw Sysmon events
→ 406 Event ID 1 candidate detections
→ 29 prioritized alerts
```

| 指标 | 真实运行结果 |
|---|---:|
| PowerShell 解释器进程 | 118 |
| SC-PS-001 编码命令 | 7 |
| SC-PS-004 下载或内存执行迹象 | 25 |
| 同时命中两条规则 | 3 |
| 唯一告警 | 29 |
| 风险分布 | medium 22 / high 4 / critical 3 |
| Markdown 研判报告 | 29 |
| `unittest` 测试 | 160 |

## 核心架构

```text
Sysmon XML
→ CandidateSecurityEvent 标准事件
→ SC-PS-001 / SC-PS-004 确定性检测
→ CandidateSecurityAlert 单事件聚合告警
→ RiskAssessment 确定性风险评分
→ SecuritySemanticSummary 结构化安全语义
→ 本地知识检索
→ RuleBasedAssessment 规则化中文研判
→ Markdown 报告与只读 Streamlit 展示
→ 独立人工复核与离线评估
```

标准事件、规则匹配、候选告警、风险评估和研判结果使用独立模型，避免把推断写回原始事实。核心实现使用 Python 3.11、Pydantic、PyYAML、Pandas、Streamlit 和 `unittest`。知识检索结合行为标签、规则 ID、指标关键词与项目内部实现的确定性 TF-IDF 排序，不依赖向量数据库或在线服务。

## 检测规则

- `SC-PS-001`：PowerShell 进程同时出现编码命令特征。
- `SC-PS-004`：PowerShell 进程同时出现下载或内存执行特征。

规则采用大小写不敏感、短参数边界安全的确定性匹配。非 PowerShell 进程即使出现相同关键词也不会触发这两条规则；同一事件命中多条规则时只生成一个聚合告警。

## V1 与 V1.1

V1 建立冻结回归基线，只在告警中保留命令行长度、哈希和通用指标。V1.1 在原始命令仍位于内存时进行受限、只读的语义提取和 PowerShell Base64 解码分析，然后丢弃原文：

- 不保存完整命令行或完整解码载荷；
- 不执行任何载荷；
- 只保存确定性识别出的工具、行为、指标、载荷可见性、长度和 SHA-256；
- 不读取人工复核标签进行运行时推断。

V1.1 增加了 Mimikatz、SharpHound、反向 Shell、AppPathBypass、注册表脚本执行、NTFS ADS、WMI 父进程和低影响测试标记等结构化语义。V1 与 V1.1 的 29 个告警 ID、规则命中、风险分和风险等级逐条一致。

## 本地知识与规则化研判

项目包含 11 个中文 YAML 知识条目。检索过程优先使用精确行为标签和规则 ID，再结合指标关键词与确定性 TF-IDF 排序返回 Top 3 参考知识。规则化研判分别记录已确认事实、风险解释、知识引用、不确定性、人工排查步骤和条件性处置考虑，不输出“攻击成功”或“主机已失陷”等超出证据的结论。

## 只读 Streamlit 演示

界面包含项目概览、告警中心、告警详情、V1/V1.1 对比、研判报告、离线评估和项目说明。展示层只读取仓库内已验证的 JSONL、CSV、JSON 和 Markdown 产物，不读取原始日志、不重新执行检测，也不提供数据编辑、标签修改或自动处置功能。

## 数据来源

数据来自公开的 [Splunk Attack Data](https://github.com/splunk/attack_data)，上游许可证为 Apache License 2.0，本项目使用的提交为 `14016bd4e7c2abb5406cd67c810f88dc948b02a0`。完整上游仓库和原始日志不包含在 SecCopilot 仓库中；仓库只提交运行演示和公开测试需要的小型处理产物。

详细来源、许可证边界和完整回归数据准备方式见 [数据来源说明](docs/data_provenance.md)。SecCopilot 自有代码和文档使用 [MIT License](LICENSE)。

## 环境与安装

要求 Python 3.11。

Windows PowerShell：

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

macOS / Linux：

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## 启动 Streamlit

```powershell
python -m streamlit run app.py
```

演示所需的 V1/V1.1 评分告警和研判产物包含在仓库中，启动界面不依赖 `third_party/` 或本机绝对路径。

## 测试

### Public / clean-clone tests

```powershell
python -m unittest discover -s tests -v
```

干净 clone 中，普通单元测试、fixture 测试和基于已提交演示产物的测试会正常运行；只有真正需要完整上游日志的集成测试会明确显示为 `skipped`。

### Full upstream-dataset regression

完整回归需要自行获取上游日志并放置在：

```text
third_party/attack_data/datasets/attack_techniques/T1059.001/atomic_red_team/windows-sysmon.log
```

随后执行：

```powershell
python -m unittest discover -s tests -v
python scripts/check_regression.py
```

当原始日志存在时，集成测试不会跳过，并会验证 `21,926 → 406 → 29`、两条规则命中数和固定风险分布。请仅按上游说明选择性获取所需 Git LFS 文件，不要下载完整数据集。

## 工程质量与限制

- 160 项测试覆盖跨行 XML、错误隔离、参数边界、稳定告警 ID、安全 Base64 解码、人工标签隔离、路径穿越、Streamlit 数据加载和固定回归基线；
- 当前只分析一份攻击模拟日志、Sysmon Event ID 1 和两条 PowerShell 规则；
- 风险评分只表示人工调查优先级，不表示攻击成功概率；
- 没有生产环境正常行为基线、真实资产重要性或跨事件运行时上下文；
- 人工复核结果不能称为生产误报率、真实准确率或攻击成功率；
- 不包含大模型、在线威胁情报、数据库、API、登录或自动处置。

## 进一步阅读

- [作品集项目摘要](docs/portfolio_summary.md)
- [中文简历项目描述](docs/resume_bullets.md)
- [面试常见问题](docs/interview_qa.md)
- [架构设计](docs/architecture.md)
- [V1.1 语义摘要设计](docs/security_semantic_summary.md)
- [V1/V1.1 离线评估](docs/semantic_summary_v1_1_evaluation.md)
- [5–8 分钟演示讲解](docs/demo_walkthrough.md)

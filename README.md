# SecCopilot

**安全告警智能研判系统**

A deterministic security alert triage and analysis pipeline built on public Splunk Attack Data, with explainable scoring, structured security semantics, regression testing, and a read-only Streamlit dashboard.

[![Tests](https://github.com/abram991101/SecCopilot/actions/workflows/tests.yml/badge.svg)](https://github.com/abram991101/SecCopilot/actions/workflows/tests.yml)
[![Python 3.11](https://img.shields.io/badge/Python-3.11-3776AB?logo=python&logoColor=white)](https://www.python.org/downloads/release/python-3110/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

SecCopilot 面向安全日志检测、告警优先级排序和人工研判场景。项目以真实公开攻击测试日志为输入，通过确定性规则、结构化安全语义、本地知识检索和规则化中文研判，形成一条可解释、可测试、可回归的安全分析链路。

> 当前范围限定为 Splunk Attack Data、MITRE ATT&CK T1059.001 PowerShell 和 Sysmon Event ID 1。规则命中仅表示需要人工核查，不代表攻击成功或主机失陷。

## 核心结果

```text
21,926 raw Sysmon events
        ↓ streaming parse + Event ID filtering
406 candidate Process Create events
        ↓ deterministic detection + per-event aggregation
29 prioritized alerts
```

| 指标 | 真实运行结果 |
|---|---:|
| `SC-PS-001` PowerShell 编码命令 | 7 |
| `SC-PS-004` 下载或内存执行迹象 | 25 |
| 双规则命中 | 3 |
| 唯一告警 | 29 |
| 风险分布 | medium 22 / high 4 / critical 3 |
| V1.1 Markdown 研判报告 | 29 |
| 完整本地测试 | 160 / 160 passed |
| clean-clone 测试 | 155 passed / 5 integration skipped |

以上统计来自公开攻击测试样本，不是生产环境准确率、检出率或误报率。

## Demo

### Overview

![SecCopilot 项目概览与风险分布](docs/images/overview.png)

<details>
<summary>查看告警详情与 V1/V1.1 对比</summary>

### Alert Detail

![SecCopilot 告警详情、规则命中与风险解释](docs/images/alert-detail.png)

### V1 vs V1.1

![SecCopilot V1 与 V1.1 语义覆盖对比](docs/images/v1-v1_1-comparison.png)

</details>

## 项目亮点

- **真实数据驱动**：先剖析 21,926 条 Windows Sysmon XML 事件，再确定 Event ID、字段模型与检测规则。
- **确定性检测与聚合**：实现两条边界安全的 PowerShell 规则，同一事件命中多规则时只生成一个稳定告警。
- **可解释风险排序**：基础规则分、多规则加分和指标加分均可追溯；风险等级只表示人工调查优先级。
- **V1 / V1.1 冻结回归**：V1.1 增加语义能力，但 29 个告警 ID、规则命中和风险结果逐条保持不变。
- **安全语义提取**：在原始命令仍在内存时识别 Mimikatz、SharpHound、反向 Shell 等行为，不保存完整命令或解码载荷。
- **本地知识与规则化研判**：11 个中文 YAML 知识条目，结合精确标签、规则 ID、关键词和确定性 TF-IDF 排序生成可核查研判。
- **工程化验证**：160 项 `unittest`、固定回归基线、GitHub Actions，以及只读 Streamlit 演示层。

## 核心架构

```text
Splunk Attack Data / Sysmon XML
              ↓
CandidateSecurityEvent
              ↓
Deterministic Detection Rules
              ↓
CandidateSecurityAlert
              ↓
RiskAssessment
              ↓
Security Semantic Extraction
              ↓
Local Knowledge Retrieval
              ↓
Rule-Based Assessment
              ↓
Markdown Reports + Streamlit Dashboard
```

标准事件、规则匹配、候选告警、风险评估和研判结果使用独立模型，避免将推断写回已确认事实。核心实现使用 Python 3.11、Pydantic、PyYAML、Pandas、Streamlit 和 `unittest`，不依赖大模型、向量数据库或在线服务。

## V1 与 V1.1

| Capability | V1 | V1.1 |
|---|---|---|
| 检测规则与风险评分 | 冻结基线 | 保持不变 |
| 告警 ID / 数量 | 29 个稳定 ID | 与 V1 逐条一致 |
| 命令信息 | 长度、哈希、有限摘要 | 保持相同脱敏输出 |
| PowerShell Base64 | 仅识别编码特征 | 受限、只读解码分析；不执行、不保存原文 |
| 安全语义 | 通用规则指标 | 增加工具、行为、执行上下文和载荷可见性 |
| 具体行为识别 | 有限 | Mimikatz、SharpHound、反向 Shell、AppPathBypass、NTFS ADS 等 |
| 研判知识匹配 | 规则级上下文 | 优先使用结构化语义精确匹配 |

V1.1 的目标是提高研判语义覆盖，而不是增加告警或改变风险分。**29 个告警结果不会因为 V1.1 的语义增强而改变。**

## 两条检测规则

- `SC-PS-001`：PowerShell 进程同时出现编码命令特征。
- `SC-PS-004`：PowerShell 进程同时出现下载或内存执行特征。

规则采用大小写不敏感、短参数边界安全的确定性匹配。非 PowerShell 进程即使出现相同关键词也不会触发；同一事件命中多条规则时只生成一个聚合告警。

## 只读 Streamlit 展示

Dashboard 包含项目概览、告警中心、告警详情、V1/V1.1 对比、研判报告、离线评估和项目说明。展示层只读取仓库内已验证的 JSONL、CSV、JSON 和 Markdown，不读取原始日志、不重新执行检测，也不提供标签修改或自动处置入口。

## 快速运行

要求 Python 3.11。

### Windows PowerShell

```powershell
git clone https://github.com/abram991101/SecCopilot.git
cd SecCopilot

py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt

python -m streamlit run app.py
```

### macOS / Linux

```bash
git clone https://github.com/abram991101/SecCopilot.git
cd SecCopilot

python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt

python -m streamlit run app.py
```

演示需要的 V1/V1.1 评分告警和研判产物已经包含在仓库中，启动 Dashboard 不依赖 `third_party/` 或本机绝对路径。

## 测试与回归

Public / clean-clone test suite：

```powershell
python -m unittest discover -s tests -v
```

- clean clone：`155 passed / 5 skipped`
- 完整本地数据环境：`160 / 160 passed`
- 5 个 skip 均为需要完整上游日志的集成回归测试。

完整回归需要自行获取单份上游日志并放到：

```text
third_party/attack_data/datasets/attack_techniques/T1059.001/atomic_red_team/windows-sysmon.log
```

随后执行：

```powershell
python scripts/check_regression.py
```

该回归固定验证 `21,926 → 406 → 29`、规则命中和风险分布。请仅选择性获取所需 Git LFS 文件，不要下载完整数据集。

## 项目结构

```text
SecCopilot/
├── app.py                 # Streamlit 只读入口
├── src/                   # 解析、检测、评分、语义、知识检索与展示逻辑
├── config/                # 规则、字段、评分和回归基线
├── knowledge/             # 本地中文安全知识条目
├── data/                  # 小型演示产物、评估统计与 Markdown 报告
├── docs/                  # 架构、设计、评估与作品集文档
├── scripts/               # 流水线、评分、研判与回归命令
├── tests/                 # 单元、fixture、集成与回归测试
└── .github/workflows/     # clean-clone CI
```

## 数据来源与许可证

```text
Data source: Splunk Attack Data
Upstream license: Apache License 2.0
Upstream commit: 14016bd4e7c2abb5406cd67c810f88dc948b02a0
```

- SecCopilot 自有代码与文档：MIT License
- Splunk Attack Data 上游数据：Apache License 2.0

完整上游仓库和原始日志不包含在本仓库中。详细来源与许可证边界见 [数据来源说明](docs/data_provenance.md)。

## 当前限制

- 仅分析一份 Splunk Attack Data 攻击模拟日志、Sysmon Event ID 1 和两条 PowerShell 规则；
- 没有生产环境正常行为基线、真实资产重要性或跨事件运行时上下文；
- 风险评分表示调查优先级，不表示攻击成功概率；
- 人工复核结果不能称为生产误报率、真实准确率或攻击成功率；
- 不包含大模型、在线威胁情报、数据库、API、登录或自动处置。

## 进一步阅读

- [作品集项目摘要](docs/portfolio_summary.md)
- [架构设计](docs/architecture.md)
- [V1.1 安全语义设计](docs/security_semantic_summary.md)
- [V1/V1.1 离线评估](docs/semantic_summary_v1_1_evaluation.md)
- [5–8 分钟演示讲解](docs/demo_walkthrough.md)
- [面试常见问题](docs/interview_qa.md)

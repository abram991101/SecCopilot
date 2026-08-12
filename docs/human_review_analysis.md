# V1 人工复核分析

## 1. 数据范围

本分析只覆盖 Splunk Attack Data T1059.001 测试日志产生的 29 条 V1 候选告警。人工复核源文件为 `data/review/v1_alert_review.csv`，29 条均标记为 `preliminary_reviewed`。

本结果只能称为“基于 Splunk Attack Data 测试样本的人工复核标签分布”，不能称为生产环境误报率、规则真实准确率或真实攻击检出率。

## 2. 完整性与复核方法

- 总行数 29，`alert_id` 29 个且全部唯一；
- 29 个 ID 与原始 `v1_alerts.jsonl` 完全对应；
- 规则 ID 与原告警一致，系统分数和等级与评分 JSONL 一致；
- 人工标签和严重度均在允许枚举中；
- `review_reason` 全部非空；
- 未复核记录 0，明显标签—严重度矛盾 0；
- 源 CSV 为 GB18030/CP936 编码，不是 UTF-8。分析器只读兼容该编码；为跨平台使用，后续可人工另存一个 UTF-8 副本，但本轮没有改动源文件。

人工判断综合了规则、指标、父进程、脱敏摘要、测试环境和可见载荷语义。`likely_true_positive` 表示规则正确命中可疑行为，不表示真实企业主机已失陷。

## 3. 人工标签分布

| 人工标签 | 数量 | 占 29 条比例 |
|---|---:|---:|
| likely_true_positive | 27 | 93.10% |
| likely_benign | 0 | 0.00% |
| unclear | 2 | 6.90% |

- 22 条系统 medium 告警全部为 `likely_true_positive`；
- 4 条系统 high 中，2 条为 `likely_true_positive`，2 条为 `unclear`；
- 3 条系统 critical 均为 `likely_true_positive`，但人工严重度均为 medium。

没有 `likely_benign` 样本，因此无法评估模型区分合法生产行为的能力。

## 4. 人工严重度分布

| 人工严重度 | 数量 | 比例 |
|---|---:|---:|
| low | 0 | 0.00% |
| medium | 5 | 17.24% |
| high | 19 | 65.52% |
| critical | 5 | 17.24% |

## 5. 各规则复核结果

### SC-PS-001：PowerShell 编码命令

- 涉及告警：7；
- likely_true_positive：5；likely_benign：0；unclear：2；
- 人工严重度：medium 5、high 2；
- 系统等级：high 4、critical 3；平均系统分 62.29；
- 常见指标：`from_base64_string` 3、`iex` 3、`encoded_command_short` 2、`encoded_command` 2；
- 父进程：`powershell.exe` 5、`wmiprvse.exe` 2；
- 主要模式：Atomic marker 编码后 IEX 3、载荷未知编码命令 2、WMI 父进程编码执行 2。

两条纯编码命令因载荷不可见被标为 `unclear/medium`；两条 WMI 父进程样本为 `likely_true_positive/high`。这说明编码命令的风险取决于载荷可见性和父进程上下文，统一基础分无法表达全部差异。

### SC-PS-004：PowerShell 下载或内存执行迹象

- 涉及告警：25；
- likely_true_positive：25；likely_benign：0；unclear：0；
- 人工严重度：medium 3、high 17、critical 5；
- 系统等级：medium 22、critical 3；平均系统分 50.32；
- 常见指标：`iex` 24、`web_client` 13、`download_string` 9、`download_file` 4；
- 父进程：`powershell.exe` 16、`cmd.exe` 9；
- 主要模式：WebClient 下载执行 4、Mimikatz 3、SharpHound 3、注册表/脚本执行 3、AppPathBypass 3、ServerXmlHttp 下载执行 3、marker 3、反向 Shell 2、NTFS 备用数据流 1。

主要不确定性是当前规则无法区分下载执行、凭据转储、域侦察、反向 Shell、低影响测试 marker 与授权运维；摘要截断也会限制最终影响判断。

## 6. 三条多规则告警

记录索引 2843、15665、21220 均同时命中 `SC-PS-001` 和 `SC-PS-004`：

- 系统分数：均为 72 / critical；
- 人工标签：均为 likely_true_positive；
- 人工严重度：均为 medium；
- 可见模式：`FromBase64String + IEX`，但载荷为低影响 Atomic Red Team marker 写入。

人工结果支持“保留两个规则命中”，但不支持对所有双规则告警无条件加 15 分。这里检测正确性与最终行为影响必须分开。

## 7. 系统风险与人工判断对比

| 对比结果 | 数量 | 比例 |
|---|---:|---:|
| 等级一致 | 2 | 6.90% |
| 系统高于人工 | 5 | 17.24% |
| 系统低于人工 | 22 | 75.86% |
| 相差超过一个等级 | 8 | 27.59% |

交叉分布：

| 系统等级 | 人工 medium | 人工 high | 人工 critical |
|---|---:|---:|---:|
| medium | 0 | 17 | 5 |
| high | 2 | 2 | 0 |
| critical | 3 | 0 | 0 |

- 一致：5570、7007，均为 `wmiprvse.exe` 父进程编码执行，系统和人工均为 high；
- 系统高一个等级：4425、4590，编码载荷不可见，系统 high、人工 medium/unclear；
- 系统高两个等级：2843、15665、21220，规则组合升至 critical，但已知 marker 载荷影响有限，人工为 medium；
- 系统低两个等级：1120、13011、20146 为 Mimikatz 凭据转储；16530、16552 为 TCPClient 交互式 Shell，系统 medium、人工 critical；
- 系统低一个等级的 17 条主要为 SharpHound、下载执行、注册表操作、AppPathBypass、ServerXmlHttp 和 NTFS 备用数据流模式。

每条不一致告警的差值与简短原因见 `data/profiles/v1_risk_human_comparison.csv`。

## 8. 重复与相似告警

发现 7 组完全相同命令 SHA-256，覆盖 22 条告警；这些命令出现在不同时间，部分跨越两台 AttackRange 主机。另形成 10 个数量不少于 2 的语义模式组：

| 相似模式 | 数量 |
|---|---:|
| WebClient 下载文件后执行 | 4 |
| Mimikatz 凭据转储 | 3 |
| SharpHound 域侦察 | 3 |
| 注册表/脚本执行 | 3 |
| AppPathBypass | 3 |
| ServerXmlHttp 下载执行 | 3 |
| 编码 + IEX marker | 3 |
| 载荷未知编码命令 | 2 |
| TCPClient 交互式 Shell | 2 |
| WMI 父进程编码执行 | 2 |

这些行为来自同一 Atomic Red Team 数据集，命令哈希和人工理由支持“相同或高度相似测试行为”的判断；但源字段没有 Atomic 测试 ID，不能确认具体测试编号。不同记录索引、时间或主机的告警应独立保留，用于审计和回归。后续可增加只读聚类视图，不应删除、合并或改写原告警。

## 9. 当前结论

- 两条规则在本攻击测试样本中主要命中了人工认可的可疑行为；
- `SC-PS-004` 的统一基础分对明确凭据转储、反向 Shell 和复合下载执行表现偏低；
- 纯编码命令和低影响 marker 说明规则命中强度不能直接代表最终严重度；
- V1 评分适合继续作为冻结回归基线，但不适合直接解释为生产风险或攻击成功概率。

## 10. 数据局限

- 只有攻击测试数据，没有正常生产基线和 `likely_benign` 样本；
- 人工复核使用脱敏和截断摘要，部分原始载荷不可见；
- 资产重要性、身份权限、网络连接、后续进程和处置结果均未知；
- 多条告警是重复攻击模拟，29 条不是独立同分布的生产样本；
- 人工严重度评价行为影响，人工标签评价规则命中质量，两者不能混为同一指标。

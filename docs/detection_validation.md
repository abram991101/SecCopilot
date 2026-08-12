# 正式检测结果验证

## 统计口径变化

上一阶段分析将 `wsmprovhost.exe` 放入“其他 PowerShell 宿主”，得到 119 条 PowerShell 相关进程。正式实现只认可 `powershell.exe`、`pwsh.exe` 和 `powershell_ise.exe`，因此新结果为 118；`wsmprovhost.exe` 单列为 1 条远程管理宿主。

旧候选命中和正式规则命中一致：

| 项目 | 旧统计 | 正式结果 | 差异 |
|---|---:|---:|---:|
| PowerShell 进程 | 119 | 118 | -1 |
| SC-PS-001 | 7 | 7 | 0 |
| SC-PS-004 | 25 | 25 | 0 |

`wsmprovhost.exe` 没有命中两条正式规则，因此进程分类修正没有改变规则数量。

## 完整日志结果

- 总事件：21,926；
- Event ID 1：406；
- 转换成功：406；失败：0；
- 编码特征（所有进程）：7；
- 下载/内存执行特征（所有进程）：34；
- SC-PS-001：7；
- SC-PS-004：25；
- 同时命中两条：3；
- 唯一聚合告警：29；
- 未命中正式规则的 Event ID 1：377；
- 非 PowerShell 关键词事件被过滤：9。

## 脱敏证据示例

| 原始记录索引 | 规则 | 命令摘要 | 进程 | 父进程 |
|---:|---|---|---|---|
| 1120 | SC-PS-004 | `sha256:d34e3a93a58f2e9b;length:230` | powershell.exe | cmd.exe |
| 1189 | SC-PS-004 | `sha256:05129a9bc9c5ebb5;length:418` | powershell.exe | powershell.exe |
| 1230 | SC-PS-004 | `sha256:95a493a7cf2134b7;length:1176` | powershell.exe | powershell.exe |

JSONL 不包含原始命令行，只保存摘要、实际指标和记录索引。

## 潜在误报

- 编码参数可能属于合法自动化、软件部署或测试；
- WebClient、IEX、Invoke-WebRequest 等可能出现在管理员脚本；
- 数据来自攻击模拟，没有正常业务基线和攻击成功标签；
- 所有告警状态固定为 `needs_review`，必须人工确认。

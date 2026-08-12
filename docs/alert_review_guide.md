# 告警人工复核指南

`data/review/v1_alert_review.csv` 为 29 条候选告警提供逐行复核入口。所有记录初始 `review_status=unreviewed`，系统没有代替复核人员填写结论。

## 建议复核顺序

1. 核对 `matched_rule_ids`、规则名称和实际命中的指标；
2. 核对 PowerShell 进程名称、完整进程路径和父进程名称；
3. 查看最长 160 字符的脱敏命令摘要、原命令长度和 SHA-256；
4. 判断命令是否可能来自合法运维、自动化、软件安装、更新或测试；
5. 关注同一告警是否命中多条规则或多个不同指标；
6. 判断当前证据是否足够，并在 `review_reason` 与 `reviewer_notes` 中记录依据。

## 人工字段

- `review_status`：初始为 `unreviewed`；
- `human_label`：允许填写 `likely_true_positive`、`likely_benign` 或 `unclear`；
- `human_severity`：允许填写 `low`、`medium`、`high` 或 `critical`；
- `review_reason`、`reviewer_notes`：由复核人员填写事实依据和补充信息。

## 不能直接判断攻击成功的原因

数据来自攻击模拟且没有正常业务基线、主机处置结果、跨事件上下文或攻击成功标签。编码参数、WebClient、IEX 等也可能出现在授权运维和测试中。因此规则和风险等级只用于安排人工核查优先级，不能视为入侵结论。

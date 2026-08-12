# 跨事件关联可行性

| 关系 | 上下文事件 | GUID存在 | GUID+Computer成功 | 成功率 | 无法关联 | PID命中但GUID未命中 | 60分钟内 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Event 1 ProcessGuid = Event 3 ProcessGuid | 979 | 979 | 10 | 1.02% | 969 | 23 | 0 |
| Event 1 ProcessGuid = Event 22 ProcessGuid | 49 | 49 | 13 | 26.53% | 36 | 21 | 0 |
| Event 1 ProcessGuid = Event 11 ProcessGuid | 243 | 243 | 182 | 74.90% | 61 | 0 | 182 |
| Event 1 ProcessGuid = Event 23 ProcessGuid | 3846 | 3846 | 439 | 11.41% | 3407 | 0 | 436 |
| Event 1 ProcessGuid = Event 10 SourceProcessGUID | 16150 | 16150 | 499 | 3.09% | 15651 | 5 | 492 |
| Event 1 ProcessGuid = Event 10 TargetProcessGUID | 16150 | 16150 | 2378 | 14.72% | 13772 | 292 | 1413 |

## Event ID 10 任一侧精确并集

- Source 或 Target 任一 GUID+Computer 命中：2802/16150（17.35%）。
- 仅源进程：424；仅目标进程：2303；两侧同时：75；均未命中：13348。

## 结论

- 最简单的实证关联：`event_id_1_to_11`。
- Computer 应作为附加条件：是。
- 建议首版实验时间窗口：1 小时；是否缩短应由更多数据验证。
- Event ID 3/22 的已匹配样本时间早于对应 Process Create，时序不满足稳定上下文预期。
- Event ID 10 的 SourceProcessGUID 与 TargetProcessGUID 分别统计，不能因名称相似而合并。
- PID 会重复使用；必须至少附加 Computer 和时间窗口，优先使用 ProcessGuid。
- 关联可用于后续上下文增强，但 V1 仍选择单 Event ID 1，以降低实现和讲解复杂度。

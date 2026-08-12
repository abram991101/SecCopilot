# SecCopilot V1 本地安全知识库

本目录只服务于当前 Sysmon Event ID 1、MITRE ATT&CK T1059.001 和两条 V1 规则。条目是用于解释和人工核验的本地资料，不是攻击成功判定，也不包含可执行攻击脚本。

运行时按行为标签、规则 ID、可观察指标和确定性文本相似度检索，最多返回三条。新增或实质修改条目时应提升 `knowledge_base_version`，补充测试并重新执行离线评估。

所有 `response_considerations` 都是条件性人工处置考虑；系统不会自动封禁、隔离或修改主机。

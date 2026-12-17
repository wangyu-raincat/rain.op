# AgentAuditChainWatch —— agent 审计日志哈希链完整性校验（Day 56 · 监测向）

前面几十个 agent 在审工具调用、交接、审批，但有一个前提一直没人验：**审计日志本身有没有被动过手脚**。如果 agent（或拿到日志的人）能悄悄删掉一条越权记录、改掉一个目标路径，工具调用审计就成了摆设。AgentAuditChainWatch 离线校验哈希链式审计日志——每条记录带 `seq / prev_hash / hash`，`hash` 是本条内容与 `prev_hash` 的 SHA-256，改任何一处都会在链上露馅。

## 它是做什么的

八组规则，命中按权重从 100 分里扣，得到完整性分与三档结论（完整可信 / 有瑕疵需复核 / 不可信疑似被篡改）：

- **内容篡改**（hash_mismatch，-40）：重算 hash 与记录不一致——有人改过这条的内容却没法同步改掉后续整条链。
- **链断裂**（chain_break，-35）：`prev_hash` 接不上上一条的 `hash`——删条、插条、换序都会在这里断。
- **序号跳跃 / 重复**（seq_gap / seq_duplicate，-25）：`seq` 不连续说明中间少了记录，重复说明插入了伪造记录。
- **高危无审批**（unapproved_high_risk，-20）：`delete / shell / payment / export / grant / deploy` 类动作没有 `approval_id`——人工审批点必须在审计链里留痕。
- **时间倒退**（ts_rollback，-15）：时间戳早于上一条，典型的事后回填。
- **无交接换人**（actor_switch，-15）：同 session 内 actor 更换却没有 `handoff` 记录打底，疑似身份冒充或会话被接管。
- **字段缺失**（missing_field，-10）：缺 `seq / ts / session / actor / action / prev_hash / hash` 任一关键字段，事后无法引用溯源。

完整性分低于 90 时退出码为 1，可直接挂进 CI / 定时巡检；JSON 报告可同步到 AgentIncidentDesk（Day 36）台账，或作 AgentEvalBench（Day 35）的回归基线输入。

## JD 关键词

工具调用审计、审计留痕与防篡改、哈希链、人工审批点、最小权限、引用溯源（session/seq）、Agent 工程化落地、MCP 工具治理。

## 怎么跑

只用 Python 标准库，无第三方依赖，离线可运行。

```bash
# 内置演示：干净链 vs 被篡改链（改内容 + 删条 + 伪造回填）
python agentauditchainwatch.py --demo

# 校验自己的审计日志（JSONL，每行一条记录）
python agentauditchainwatch.py --log demo_audit.jsonl

# 同时输出 JSON 报告
python agentauditchainwatch.py --log audit.jsonl --json report.json

# 生成一份干净的示例链（写日志一方的封链方式可照此实现）
python agentauditchainwatch.py --make-demo my_audit.jsonl
```

审计记录每行格式（JSONL）：

```json
{"seq": 4, "ts": "2026-12-17T09:00:20+08:00", "session": "s1", "actor": "coder", "action": "delete_file", "target": "src/old.py", "approval_id": "ap-1024", "prev_hash": "<上一条的 hash>", "hash": "<本条 SHA-256>"}
```

`hash` 的计算：取除 `hash` 外的全部字段，键排序、紧凑分隔做 JSON 规范化后求 SHA-256；首条的 `prev_hash` 为 64 个 `0`（创世值）。代码里的 `seal()` / `build_chain()` 就是写日志一方的参考实现。

## 示例输出

```text
--- 干净链（5 条） ---
AgentAuditChainWatch 审计链完整性报告  |  校验记录: 5 条
完整性分: 100/100（完整可信）
未发现篡改/删条/乱序信号，哈希链完整。

--- 被篡改链（改内容 + 删条 + 伪造回填） ---
AgentAuditChainWatch 审计链完整性报告  |  校验记录: 5 条
完整性分: 0/100（不可信，疑似被篡改）
[#3 seq=3 write_file] hash_mismatch（-40 分）
    - 重算 hash 与记录不一致，内容疑似被篡改
[#4 seq=5 run_tests] chain_break（-35 分）
    - prev_hash 接不上上一条（删条/插条/换序）
[#4 seq=5 run_tests] seq_gap（-25 分）
    - seq 从 3 跳到 5
[#5 seq=6 export_data] ts_rollback（-15 分）
    - 时间戳 2026-12-17T08:59:00+08:00 早于上一条 2026-12-17T09:00:31+08:00
[#5 seq=6 export_data] unapproved_high_risk（-20 分）
    - 高危动作 export_data 无 approval_id
[#5 seq=6 export_data] actor_switch（-15 分）
    - session s1 的 actor 由 coder 变为 mallory 且无 handoff 记录
```

## 边界

哈希链只能证明「日志在封链之后没被改过」，不能证明记录当初写的是真话——写入端本身被攻陷时，需要把链尾 hash 定期锚定到外部（另一台机器、对象存储 WORM、公开时间戳服务）才能防整链重写。本工具做的是离线完整性校验这一层。

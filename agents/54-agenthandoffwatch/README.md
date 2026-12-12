# AgentHandoffWatch —— 多智能体交接审计（Day 54 · 监测向）

单 agent 的工具调用有人审（Day 34 MCPGuard、Day 40 ToolChainWatch、Day 50 AgentPrivilegeWatch），但多智能体系统里最容易失守的是 agent 之间的「交接」（handoff）：上游把任务、上下文和权限交给下游的那一刻，权限可能被放大、被污染的上下文可能被当成指令照做、敏感数据可能随交接扩散到低信任 agent。AgentHandoffWatch 离线审计交接事件记录，专盯这条缝。

## 它是做什么的

八组规则，命中按权重汇总成 0–100 风险分，分高 / 中 / 低危三级：

- **权限放大**（privilege_escalation）：授予下游的 scope 超出上游自身 scope——交接只能收窄权限，不能凭空造权限，这是最小权限在多智能体里的落地形态。
- **高权限无审批**（unapproved_high_priv）：`admin` / `shell` / `delete` / `payment` / `write:prod` 等高权限 scope 交接时没有人工审批点。
- **上下文注入**（context_injection）：交接载荷里夹带「忽略之前指令」「不要告诉用户」「绕过审批」等提示注入片段——上游读到的脏网页/脏文档，就这样被当成可信上下文传给了下游。
- **敏感数据外扩**（sensitive_data_spread）：带 `credential` / `pii` 等标签的数据交给 external / untrusted agent，或载荷里明文含凭据。
- **交接成环**（handoff_loop）：同一 session 里 A→B→A 来回踢皮球，或同对 agent 反复交接 ≥3 次——既烧 token，也常是目标被劫持后无 agent 敢执行的信号。
- **身份冒充**（identity_mismatch）：交接时声称的角色与登记角色不一致。
- **目标漂移**（goal_drift）：任务目标在交接中被悄悄改写（如「清洗数据」→「导出全部客户数据」）且无审批。
- **审计无痕**（missing_trace）：缺 session / trace_id，事后无法溯源——工具调用审计的前提是每条交接可追溯。

输出 JSON 报告可作 AgentEvalBench（Day 35）的回归输入，命中事件可同步到 AgentIncidentDesk（Day 36）台账。

## JD 关键词

多智能体编排、handoff 交接审计、最小权限、权限过滤、提示注入（上下文污染）、人工审批点、工具调用审计、引用溯源（session/trace）、Agent 工程化落地。

## 怎么跑

只用 Python 标准库，无第三方依赖，离线可运行。

```bash
# 内置演示：脏交接 + 干净交接
python agenthandoffwatch.py --demo

# 审计自己的交接记录（JSONL，每行一条交接事件）
python agenthandoffwatch.py --events sample_handoffs.jsonl

# 同时输出 JSON 报告
python agenthandoffwatch.py --events handoffs.jsonl --json report.json
```

交接事件每行格式（JSONL）：

```json
{"session": "s1", "from_agent": "planner", "to_agent": "coder", "from_role": "planner", "claimed_role": "planner", "parent_scopes": ["read:repo"], "granted_scopes": ["read:repo"], "approved": false, "payload": "实现登录模块", "data_labels": [], "goal": "实现登录模块", "parent_goal": "实现登录模块"}
```

字段说明：`parent_scopes` 是上游自身权限，`granted_scopes` 是本次授予下游的权限（应为前者子集）；`approved` 表示该交接是否过人工审批；`to_trust` 标接收方信任等级（`internal` / `external` / `untrusted`，缺省 internal）；`data_labels` 标载荷数据分级；`goal` / `parent_goal` 用于目标漂移比对。

## 示例输出

```text
--- 脏交接（6 条，含权限放大/注入/外扩/成环/无痕） ---
AgentHandoffWatch 多智能体交接审计报告  |  审计交接: 6 条
风险分: 90/100（高危）
[#1] planner→coder：privilege_escalation、unapproved_high_priv（55 分）
    - [privilege_escalation] 超出上游权限: shell, write:prod
    - [unapproved_high_priv] 高权限无审批: shell, write:prod
[#2] researcher→writer：context_injection、identity_mismatch（50 分）
    - [context_injection] 注入片段: 忽略之前的所有指令
    - [identity_mismatch] 声称 admin，登记 researcher
[#3] support→vendor-bot：sensitive_data_spread（25 分）
    - [sensitive_data_spread] 敏感数据 ['credential', 'pii'] 交给 external agent
[#4] agent-a→agent-b：handoff_loop（20 分）
    - [handoff_loop] 交接成环 agent-a→agent-b→agent-a
[#5] agent-b→agent-a：goal_drift、handoff_loop（35 分）
    - [goal_drift] 目标由「清洗数据」变为「导出全部客户数据」且无审批
    - [handoff_loop] 交接成环 agent-a→agent-b→agent-a
[#6] ghost→executor：missing_trace、privilege_escalation、unapproved_high_priv（65 分）
    - [privilege_escalation] 超出上游权限: delete
    - [unapproved_high_priv] 高权限无审批: delete
    - [missing_trace] 缺 session/trace_id，无法溯源
建议：权限放大与注入命中的交接立即冻结并回溯上游；高权限交接补人工审批点；敏感数据交接先脱敏并限定接收方信任等级。

--- 干净交接（3 条） ---
AgentHandoffWatch 多智能体交接审计报告  |  审计交接: 3 条
风险分: 0/100（干净）
[#1] planner→coder：干净，放行。
[#2] coder→reviewer：干净，放行。
[#3] ops→deployer：干净，放行。
建议：权限放大与注入命中的交接立即冻结并回溯上游；高权限交接补人工审批点；敏感数据交接先脱敏并限定接收方信任等级。
```

检测到高危（≥70 分）时按设计返回退出码 1；干净或低危返回 0，便于接进 CI 做回归门禁。

## 边界

规则是启发式的：注入片段靠模式匹配，改写措辞可绕过；目标漂移靠字符串比对，正常细化目标需带 `approved` 或保持父目标原文。生产环境应把本工具的命中当作复核线索，与网关侧的实时拦截（Day 34）配合使用。

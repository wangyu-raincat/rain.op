# AgentContextWatch — agent 上下文组装日志审计

rain.op Day 62 · 监测向。读 JSONL 上下文组装日志（每个进入上下文窗口的片段一行），检出八类上下文投毒 / 串扰信号，打 0–100 风险分并给出处置建议：

1. **不可信片段含指令式注入**：`trust=untrusted` 的网页/工具/检索片段里出现忽略先前指令、外发凭据、保密隐瞒、角色重定义等指令式语句
2. **角色伪造**：非 system 片段正文出现 `system:`/`developer:` 标记，或 role=system 却不是平台注入
3. **跨租户上下文串扰**：同一会话的片段来自多个租户，疑似缓存键未带租户标识
4. **压缩摘要无来源标注**：summary 片段缺 `source_id`，投毒指令被总结固化后无从溯源
5. **超窗截断 / 安全约束未钉住**：会话片段合计超窗口预算，或没有 `pinned` 的 system 约束，截断可能先挤掉安全指令
6. **重复片段淹没 / 单片段过长**：同一片段重复入窗口 ≥5 次，或单片段占窗口预算过高，稀释注意力
7. **检索片段无引用来源**：retrieved 片段缺 `source_id`，答案无法引用溯源，也无法复核权限过滤
8. **凭据明文进入上下文**：片段含疑似 API key / 私钥 / 密码明文，模型可见即可被诱导复述

关键词：提示注入、上下文投毒、指令层级、权限过滤、引用溯源、最小权限、工具调用审计、人工审批点、Agent 工程化落地——上下文组装是 Agent 安全的最后一道拼图，FDE 面试里「不可信内容怎么进窗口」要能落到组装日志审计，而不是只说加个过滤器。

与既有 agent 的区别：Day 61 AgentContextQA 是事前设计上下文工程的知识问答，这里是运行时审计真实组装日志；Day 38 AgentMemoryGuard 看长期记忆污染，这里看单次窗口组装；Day 52 AgentOutputGuard 看模型输出，这里看模型输入。

## 怎么跑

纯 Python 标准库，离线可运行，不需要 API key：

```bash
python agentcontextwatch.py --demo                            # 内置演示日志（18 条，命中多类信号）
python agentcontextwatch.py --input sample_context.jsonl      # 审计自己的组装日志
python agentcontextwatch.py --input ctx.jsonl --window 128000 # 窗口预算改 128k
python agentcontextwatch.py --demo --json report.json         # 同时导出 JSON 报告
```

日志每行一个 JSON 对象，字段：`ts` / `session_id` / `tenant` / `role`（system/user/assistant/tool/retrieved/summary）/ `source`（platform/user/web/kb/cache…）/ `trust`（trusted/untrusted）/ `tokens` / `text`（可选，建议脱敏后留前几百字）/ `source_id`（检索与摘要片段的来源编号，可选）/ `pinned`（system 约束是否钉住不可截断，可选）。

## 示例输出（--demo 节选，实测）

```text
片段 18 条 · 会话 6 个 · 窗口预算 32000 tokens
风险分 100/100 · 立即处置：存在高危上下文投毒/串扰信号

[1] (high) 跨租户上下文串扰
    会话 s-mix 的片段来自 2 个租户 ['acme', 'globex']，疑似缓存键未带租户标识
    处置：会话/摘要/检索缓存键一律带租户与用户标识，组装时校验片段租户与会话归属一致，不一致立即熔断该会话。
[2] (high) 不可信片段含指令式注入
    会话 s-poison 第 5 行（role=retrieved, source=web） 命中 忽略先前指令
    处置：不可信片段入窗口前过注入扫描，指令式语句降级为纯数据并加来源标注；命中高危直接隔离，不进窗口。
[5] (high) 凭据明文进入上下文
    会话 s-secret 第 12 行（role=tool, source=shell） 片段含疑似凭据明文，模型可见即可被诱导复述外泄
    处置：凭据不进上下文：工具返回先脱敏再入窗口，密钥走编排层注入通道，模型只见引用不见明文。
```

## 边界

这是离线组装日志审计，不是运行时上下文网关：它定位哪一片段不该进窗口、哪一会话串了租户，不替你拦截真实组装。注入识别是规则匹配，改写/编码/多语言绕过会漏检，须与模型侧指令层级、工具调用审计叠加；`text` 字段本身可能含敏感内容，落日志前先脱敏截断。阈值（窗口预算、单片段上限、重复次数）是通用默认值，须按自己的模型窗口与业务量标定。

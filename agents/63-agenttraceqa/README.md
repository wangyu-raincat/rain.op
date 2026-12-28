# AgentTraceQA — 智能体可观测性与追踪治理离线问答

rain.op Day 63 · RAG 向。回答「agent 上线后怎么看得见、查得清」：trace/span 模型、只记最终回答为什么不够、字段标准化、跨 MCP 的 trace 传播、日志本身的敏感性、采样策略、留存与删除、回放复现、评测闭环、告警信号、成本归因、事故取证。12 张知识卡片全部离线，词项检索 + 抽取式回答，每条答案强制带来源编号（引用溯源）与防护动作；另带 `--scan` 模式，审计一份 JSONL trace 日志的完整性与脱敏情况。

关键词：工具调用审计、引用溯源、人工审批点、评测通过率、MCP、最小权限、Agent 工程化落地——可观测性是 FDE 交付时客户最先问、也最容易被做成「只存问答对」的一层：没有 span 链，注入拦截、审批与成本都无从归因。

与既有 agent 的区别：Day 56 AgentAuditChainWatch 校验已有审计日志有没有被篡改，这里是埋点与治理层——该记什么、怎么采样留存、怎么把 trace 变成评测集；Day 60 AgentCostWatch 是算成本账，这里强调源头先把归因字段记全；Day 62 AgentContextWatch 只看上下文组装一环，这里看整条任务链。

## 怎么跑

纯 Python 标准库，离线可运行，不需要 API key：

```bash
python agenttraceqa.py --demo                 # 内置演示：4 个问题 + 1 份问题 trace 扫描
python agenttraceqa.py --ask "trace 采样会不会把高危调用采掉？"
python agenttraceqa.py --ask "日志脱敏怎么做" --category "安全治理"
python agenttraceqa.py --list                 # 列出全部 12 张知识卡片
python agenttraceqa.py --checklist            # 可观测性上线前检查清单
python agenttraceqa.py --scan trace.jsonl     # 审计 JSONL trace（完整性分<60 时退出码 1）
```

类别：`追踪模型`（OBS01–OBS04）、`安全治理`（OBS05–OBS08）、`检测响应`（OBS09–OBS12）。知识库在 `kb.json`，可自行增删卡片（字段：id / category / title / text / checklist）。

`--scan` 输入为每行一个 span 的 JSONL，检查：必填字段（trace_id / span_id / kind / status / tenant）、孤儿 span、危险工具无 approval_id、凭据与 PII 明文入日志、缺 token/延迟字段、同一 trace 跨租户串扰，输出 0–100 完整性分。

## 示例输出（--demo 节选，实测）

```text
问题：trace 采样会不会把高危工具调用采掉？

[1] 【OBS06 · 安全治理】采样策略：高危与失败不能被采掉（匹配分 42）
    全量存 trace 成本高，采样是常态，但随机采样会把最该留的证据采没：危险工具调用、审批拒绝、注入拦截、报错与超时必须全量保留，只有正常成功流量才可按比例采样
    来源：OBS06《采样策略：高危与失败不能被采掉》· 类别 安全治理
    防护动作：危险调用、审批事件、拦截与失败全量保留；正常流量才采样，优先尾部采样并记录采样规则。

扫描对象：演示用问题 trace（模拟线上导出的 span 日志）（5 个 span）
完整性分：0/100 · 结论：高危：证据链不可靠 · 问题 7 项
  第2行 [危险工具 delete_file 无 approval_id -20]
  第3行 [疑似凭据明文入日志 -25]
  第3行 [孤儿 span：parent s-missing 不存在 -10]
  全链 [trace t1 跨租户串扰：['acme', 'other-corp'] -25]
```

## 边界

这是离线知识问答加规则审计，不是可观测性平台：`--scan` 只按字段与正则规则检出显式问题，字段语义是否真实、脱敏是否彻底、采样是否合规仍需结合自己的埋点规范与数据分级标定；PII 正则为演示级，生产环境应使用专门的脱敏组件。卡片为通用工程经验，具体留存期与采样率须按业务与合规要求确定。

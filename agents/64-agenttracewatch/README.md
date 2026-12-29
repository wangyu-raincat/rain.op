# AgentTraceWatch — agent trace 流完整性与因果审计

rain.op Day 64 · 监测向。Day 63 AgentTraceQA 讲「该记什么」，这里是运行时审计：读一份 JSONL span 日志，判断整条 trace 能不能当证据用——父子链断没断、时间因果成不成立、高危工具调用前有没有审批、错误有没有被吞、重试是否失控、凭据有没有明文进日志。输出 0–100 风险分与逐项问题清单。

关键词：工具调用审计、人工审批点、引用溯源、MCP、最小权限、评测通过率、Agent 工程化落地——可观测性交付的验收口径不是「有日志」，而是出事时能不能靠 trace 还原谁在什么权限下、经谁批准、调用了什么工具。

与既有 agent 的区别：Day 56 AgentAuditChainWatch 校验审计日志有没有被事后篡改（哈希链），这里校验 trace 本身的结构与因果完整性；Day 63 是知识问答加字段级扫描，这里是整链审计（成环、因果倒置、审批 span 缺位、采样证据缺口、重试风暴）。

## 怎么跑

纯 Python 标准库，离线可运行，不需要 API key：

```bash
python agenttracewatch.py --demo              # 内置演示：问题 trace + 干净 trace
python agenttracewatch.py --input trace.jsonl # 审计自己的 JSONL（风险分>=60 时退出码 1）
python agenttracewatch.py --input trace.jsonl --json
```

输入每行一个 span，字段：`trace_id / span_id / parent_id / kind / tenant / status / start_ms / end_ms`，工具 span 另带 `tool`，可选 `approval_id / sampled / error_type / attributes`。

## 检测规则（八组）

1. **结构完整性**：重复 span_id、孤儿 span、父链成环、无根/多根（trace_id 复用）。
2. **时间因果**：子 span 早于父 span 开始、结束早于开始、单 span 超 10 分钟疑似挂死、running 未收尾。
3. **审批缺位**：高危工具（删文件/执行命令/外发/写库/付款/授权）无前置 approval span 且无 approval_id。
4. **采样证据缺口**：高危调用 `sampled=false`，最该留的证据被采掉。
5. **租户串扰**：同一 trace 出现多个 tenant。
6. **失败被吞**：error span 无 error_type，无法归因也无法进评测集。
7. **重试风暴**：同一 trace 内同一工具调用超过 5 次。
8. **敏感明文**：attributes 里出现疑似凭据（sk-/AKIA/ghp_/password=/私钥）或 PII（手机号/身份证）。

## 示例输出（--demo 节选，实测）

```text
扫描对象：演示用问题 trace（模拟线上导出的 span 日志）（12 个 span）
风险分：100/100 · 结论：高危：证据链不可靠 · 问题 13 项
  全链 [trace t1 跨租户串扰：['acme', 'other-corp'] +25]
  全链 [trace t1 工具 search 调用 7 次：重试风暴/循环烧钱 +15]
  第2行 [子 span s2 早于父 span 开始：因果倒置 +15]
  第2行 [高危工具 delete_file 无前置审批 span / approval_id：人工审批点缺失 +25]
  第2行 [高危工具 delete_file 被采样丢弃（sampled=false）：证据缺口 +20]
  第4行 [span s4 父链成环：因果链不可信 +20]

扫描对象：演示用干净 trace（带审批 span 的高危调用）（3 个 span）
风险分：0/100 · 结论：低危：证据链基本完整 · 问题 0 项
```

## 边界

这是规则审计，不是可观测性平台：只检出字段与结构层面的显式问题，span 内容是否真实、脱敏是否彻底、采样策略是否合规仍需结合埋点规范与数据分级标定；凭据/PII 正则为演示级，生产环境应使用专门的脱敏组件。阈值（重试 5 次、时长 10 分钟）为演示默认值，上线前按业务基线调整。

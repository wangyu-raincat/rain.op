# AgentCostWatch — agent 运行时成本账本审计

rain.op Day 60 · 监测向。读 JSONL 成本账本（每次模型/付费工具调用一行），检出八类成本滥用信号，打 0–100 风险分并给出处置建议：

1. **单任务预算超限**：任务累计成本超过单任务预算（默认 $1.00）
2. **单用户成本占比突增**：单个用户占总成本过半且超预算，疑似刷量
3. **高成本档位未审批**：opus/pro/ultra 等高成本模型或 `tier=high` 无审批标记就被调用
4. **重试风暴**：同任务同工具失败重试 ≥5 次
5. **同参循环烧钱**：同任务同工具同 `args_hash` 重复 ≥8 次
6. **长输出膨胀**：单次输出 >8000 tokens
7. **未鉴权付费调用**：`auth=false` 却产生付费调用（Denial of Wallet 入口）
8. **成本速率异常**：单任务烧钱速率过快

关键词：预算熔断、配额限流、成本归因、人工审批点、最小权限、工具调用审计、Agent 工程化落地——账单治理是 Agent 上线后最先撞到的问题，FDE 面试里「怎么防滥用刷量」不只要设计，还要能审计账本定位哪笔钱不对。

与既有 agent 的区别：Day 59 AgentCostQA 是事前设计预算/熔断/配额的知识问答，这里是运行时审计真实账本；Day 40 ToolChainWatch 看调用链行为异常，这里只看钱；Day 46 AgentDriftWatch 看行为基线漂移，这里看成本信号。

## 怎么跑

纯 Python 标准库，离线可运行，不需要 API key：

```bash
python agentcostwatch.py --demo                          # 内置演示账本（18 条，命中 7 类信号）
python agentcostwatch.py --input sample_usage.jsonl      # 审计自己的账本
python agentcostwatch.py --input usage.jsonl --budget 5  # 单任务预算改 $5
python agentcostwatch.py --demo --json report.json       # 同时导出 JSON 报告
```

账本每行一个 JSON 对象，字段：`ts` / `task_id` / `user` / `model` / `tool` / `args_hash` / `output_tokens` / `cost_usd` / `status`（ok/error）/ `auth`（是否鉴权）/ `approved`（高成本档位是否已审批，可选）/ `tier`（可选）。

## 示例输出（--demo 节选，实测）

```text
记录 18 条 · 任务 5 个 · 用户 4 个 · 总成本 $2.41
风险分 100/100 · 立即处置：存在高危成本滥用信号

[1] (high) 单任务预算超限
    任务 t-loop 累计 $1.20，超过单任务预算 $1.00（8 次调用）
    处置：编排层每轮调用前预扣预算，触顶立即熔断并返回已有结果；超限任务进人工审批点复核。
[3] (high) 高成本档位未审批
    任务 t-escalate 使用高成本模型 claude-opus（$0.90）且无审批标记
    处置：模型档位由编排层代码决定，升档必须过人工审批点，防提示注入诱导改用最贵模型。
[7] (high) 未鉴权付费调用
    任务 t-anon 未鉴权却产生付费调用 $0.20（用户 anon）
    处置：所有能触发付费调用的入口先鉴权再计费，免费层单独设硬顶，防 Denial of Wallet。
```

## 边界

这是离线账本审计，不是运行时预算网关：它定位哪笔钱烧得不对、给出熔断/配额/审批处置，不替你拦截真实调用。阈值（预算、占比、重试/循环次数、输出上限、速率）是通用默认值，须按自己的模型价格与业务量标定；高成本模型按名称特征（opus/-pro/o1/o3/ultra/max）或 `tier` 字段识别，新模型上线时记得更新。

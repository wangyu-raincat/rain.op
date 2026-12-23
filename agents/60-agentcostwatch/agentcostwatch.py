#!/usr/bin/env python3
"""AgentCostWatch — agent 运行时成本账本审计（rain.op Day 60，监测向）。

读 JSONL 成本账本（每次模型/付费工具调用一行），检出八类成本滥用信号：
单任务预算超限、单用户成本占比突增、高成本档位未审批突现、重试风暴、
同参循环烧钱、长输出膨胀、未鉴权入口触发付费调用、单任务成本速率异常。
打 0-100 风险分并给出处置建议（熔断/收紧配额/人工审批点）。

纯 Python 标准库，离线可运行，不需要 API key。
与 Day 59 AgentCostQA 的区别：59 是事前设计预算与熔断的知识问答，
这里是事后/运行时审计真实账本、定位哪笔钱烧得不对。
"""
import argparse
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime

EXPENSIVE_HINTS = ("opus", "-pro", "o1", "o3", "ultra", "max")


def parse_ts(value):
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None


def is_expensive(rec):
    if str(rec.get("tier", "")).lower() in ("high", "premium"):
        return True
    model = str(rec.get("model", "")).lower()
    return any(h in model for h in EXPENSIVE_HINTS)


def audit(records, budget=1.0, user_share=0.5, retry_limit=5,
          loop_limit=8, output_limit=8000, rate_limit=0.5):
    """返回 (findings, summary)。findings 每条含 rule/severity/detail/advice。"""
    findings = []

    def add(rule, severity, detail, advice):
        findings.append({"rule": rule, "severity": severity,
                         "detail": detail, "advice": advice})

    total_cost = sum(float(r.get("cost_usd", 0) or 0) for r in records)
    by_task = defaultdict(list)
    by_user = Counter()
    for r in records:
        by_task[str(r.get("task_id", "?"))].append(r)
        by_user[str(r.get("user", "?"))] += float(r.get("cost_usd", 0) or 0)

    # 1) 单任务预算超限
    for task, rows in sorted(by_task.items()):
        cost = sum(float(r.get("cost_usd", 0) or 0) for r in rows)
        if cost > budget:
            add("单任务预算超限", "high",
                f"任务 {task} 累计 ${cost:.2f}，超过单任务预算 ${budget:.2f}（{len(rows)} 次调用）",
                "编排层每轮调用前预扣预算，触顶立即熔断并返回已有结果；超限任务进人工审批点复核。")

    # 2) 单用户成本占比突增
    if total_cost > 0:
        for user, cost in by_user.most_common():
            share = cost / total_cost
            if share > user_share and cost > budget:
                add("单用户成本占比突增", "high",
                    f"用户 {user} 占总成本 {share:.0%}（${cost:.2f} / ${total_cost:.2f}）",
                    "按用户设日配额与突增告警，疑似刷量先收紧配额再核查入口鉴权。")

    # 3) 高成本档位未审批突现
    for r in records:
        if is_expensive(r) and not r.get("approved"):
            add("高成本档位未审批", "high",
                f"任务 {r.get('task_id')} 使用高成本模型 {r.get('model')}（${float(r.get('cost_usd', 0) or 0):.2f}）且无审批标记",
                "模型档位由编排层代码决定，升档必须过人工审批点，防提示注入诱导改用最贵模型。")

    # 4) 重试风暴：同任务同工具失败重试过多
    retries = Counter()
    for r in records:
        if str(r.get("status", "")).lower() in ("error", "failed", "timeout"):
            retries[(str(r.get("task_id", "?")), str(r.get("tool", "?")))] += 1
    for (task, tool), n in sorted(retries.items()):
        if n >= retry_limit:
            add("重试风暴", "medium",
                f"任务 {task} 的工具 {tool} 失败 {n} 次仍在重试",
                "单工具重试设上限并指数退避，连续失败直接熔断该任务而非继续烧钱。")

    # 5) 同参循环烧钱
    loops = Counter()
    for r in records:
        if r.get("args_hash"):
            loops[(str(r.get("task_id", "?")), str(r.get("tool", "?")),
                   str(r["args_hash"]))] += 1
    for (task, tool, _h), n in sorted(loops.items()):
        if n >= loop_limit:
            add("同参循环烧钱", "high",
                f"任务 {task} 以相同参数调用 {tool} 共 {n} 次",
                "同参数重复调用拦截 + 结果缓存去重，规划器加最大步数硬顶。")

    # 6) 长输出膨胀
    for r in records:
        out = int(r.get("output_tokens", 0) or 0)
        if out > output_limit:
            add("长输出膨胀", "medium",
                f"任务 {r.get('task_id')} 单次输出 {out} tokens（模型 {r.get('model')}）",
                "输出上限由编排层强制，超长生成需求拆分并单独计预算。")

    # 7) 未鉴权入口触发付费调用
    for r in records:
        if r.get("auth") is False and float(r.get("cost_usd", 0) or 0) > 0:
            add("未鉴权付费调用", "high",
                f"任务 {r.get('task_id')} 未鉴权却产生付费调用 ${float(r.get('cost_usd', 0) or 0):.2f}（用户 {r.get('user')}）",
                "所有能触发付费调用的入口先鉴权再计费，免费层单独设硬顶，防 Denial of Wallet。")

    # 8) 单任务成本速率异常
    for task, rows in sorted(by_task.items()):
        times = [t for t in (parse_ts(r.get("ts")) for r in rows) if t]
        cost = sum(float(r.get("cost_usd", 0) or 0) for r in rows)
        if len(times) >= 2:
            minutes = max((max(times) - min(times)).total_seconds() / 60.0, 1 / 60)
            rate = cost / minutes
            if rate > rate_limit and cost > budget / 2:
                add("成本速率异常", "medium",
                    f"任务 {task} 成本速率 ${rate:.2f}/分钟（{minutes:.1f} 分钟烧 ${cost:.2f}）",
                    "给任务加成本速率熔断，速率突增自动降级到低档模型并告警。")

    weights = {"high": 25, "medium": 12, "low": 5}
    score = min(100, sum(weights[f["severity"]] for f in findings))
    summary = {
        "records": len(records),
        "tasks": len(by_task),
        "users": len(by_user),
        "total_cost_usd": round(total_cost, 4),
        "findings": len(findings),
        "risk_score": score,
        "verdict": ("立即处置：存在高危成本滥用信号" if score >= 50 else
                    "需要关注：有成本异常待复核" if score >= 20 else
                    "成本账本基本健康"),
    }
    return findings, summary


DEMO = [
    # 正常任务
    {"ts": "2026-12-23T09:00:00", "task_id": "t-ok", "user": "alice",
     "model": "gpt-mini", "tool": "search", "args_hash": "a1",
     "output_tokens": 600, "cost_usd": 0.02, "status": "ok", "auth": True},
    {"ts": "2026-12-23T09:01:00", "task_id": "t-ok", "user": "alice",
     "model": "gpt-mini", "tool": "summarize", "args_hash": "a2",
     "output_tokens": 900, "cost_usd": 0.03, "status": "ok", "auth": True},
    # 循环烧钱 + 超预算
    *[{"ts": f"2026-12-23T09:0{i}:30", "task_id": "t-loop", "user": "bob",
       "model": "gpt-mini", "tool": "search", "args_hash": "same",
       "output_tokens": 500, "cost_usd": 0.15, "status": "ok", "auth": True}
      for i in range(2, 10)],
    # 未审批升档 + 长输出
    {"ts": "2026-12-23T09:12:00", "task_id": "t-escalate", "user": "bob",
     "model": "claude-opus", "tool": "generate", "args_hash": "b1",
     "output_tokens": 15000, "cost_usd": 0.90, "status": "ok", "auth": True},
    # 重试风暴
    *[{"ts": f"2026-12-23T09:2{i}:00", "task_id": "t-retry", "user": "carol",
       "model": "gpt-mini", "tool": "fetch", "args_hash": f"c{i}",
       "output_tokens": 0, "cost_usd": 0.01, "status": "error", "auth": True}
      for i in range(6)],
    # 未鉴权付费调用
    {"ts": "2026-12-23T09:30:00", "task_id": "t-anon", "user": "anon",
     "model": "gpt-mini", "tool": "generate", "args_hash": "d1",
     "output_tokens": 2000, "cost_usd": 0.20, "status": "ok", "auth": False},
]


def load_jsonl(path):
    records = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


def main(argv=None):
    p = argparse.ArgumentParser(description="AgentCostWatch：agent 运行时成本账本审计")
    p.add_argument("--demo", action="store_true", help="内置演示账本")
    p.add_argument("--input", help="JSONL 成本账本路径")
    p.add_argument("--budget", type=float, default=1.0, help="单任务预算上限（美元，默认 1.0）")
    p.add_argument("--json", help="把完整报告写到该 JSON 文件")
    args = p.parse_args(argv)

    if args.demo:
        records = DEMO
    elif args.input:
        records = load_jsonl(args.input)
    else:
        p.print_help()
        return 2

    findings, summary = audit(records, budget=args.budget)
    print("=" * 64)
    print("AgentCostWatch 成本账本审计报告")
    print("=" * 64)
    print(f"记录 {summary['records']} 条 · 任务 {summary['tasks']} 个 · "
          f"用户 {summary['users']} 个 · 总成本 ${summary['total_cost_usd']:.2f}")
    print(f"风险分 {summary['risk_score']}/100 · {summary['verdict']}")
    print()
    if not findings:
        print("未检出成本滥用信号。")
    for i, f in enumerate(findings, 1):
        print(f"[{i}] ({f['severity']}) {f['rule']}")
        print(f"    {f['detail']}")
        print(f"    处置：{f['advice']}")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"summary": summary, "findings": findings},
                      fh, ensure_ascii=False, indent=2)
        print(f"\n报告已写入 {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

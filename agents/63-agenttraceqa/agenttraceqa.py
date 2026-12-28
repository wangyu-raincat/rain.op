#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AgentTraceQA -- 智能体可观测性与追踪治理离线问答（rain.op Day 63 · RAG 向）

回答「agent 上线后怎么看得见、查得清」的问题：trace/span 模型、
只记最终回答为什么不够、字段标准化、跨 MCP 的 trace 传播、日志
本身的敏感性、采样策略、留存与删除、回放复现、评测闭环、告警
信号、成本归因、事故取证。12 张知识卡片全部离线，词项检索 +
抽取式回答，每条答案强制带来源编号与防护动作；另带 --scan 模式，
审计一份 JSONL trace 日志的完整性与脱敏情况（缺字段、孤儿 span、
危险工具无审批、凭据/PII 明文入日志、跨租户串扰）。

与 Day 56 AgentAuditChainWatch（审计日志哈希链校验）不同：那是
校验已有日志有没有被篡改；这里是埋点与治理层——该记什么、怎么
采样留存、怎么把 trace 变成评测集。
与 Day 60 AgentCostWatch（成本账本审计）不同：那是算账；这里是
源头埋点先把归因字段记全。
与 Day 62 AgentContextWatch（上下文组装日志审计）不同：那只看
组装一环；这里看整条任务链。

只用 Python 标准库，离线可运行，不调用任何外部 API。

用法：
    python agenttraceqa.py --demo            # 内置演示：4 个问题 + 1 份问题 trace 扫描
    python agenttraceqa.py --ask "trace 采样会不会把高危调用采掉？"
    python agenttraceqa.py --ask "日志脱敏怎么做" --category "安全治理"
    python agenttraceqa.py --list            # 列出全部知识卡片
    python agenttraceqa.py --checklist       # 可观测性上线前检查清单
    python agenttraceqa.py --scan trace.jsonl  # 审计 JSONL trace 日志
"""
import argparse
import json
import os
import re
import sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_KB = os.path.join(HERE, "kb.json")


def tokenize(text):
    """中文按单字 + 二元字串切分，英文/数字按词切分。"""
    text = text.lower()
    tokens = re.findall(r"[a-z0-9_]+", text)
    chars = re.findall(r"[一-鿿]", text)
    tokens.extend(chars)
    tokens.extend("".join(pair) for pair in zip(chars, chars[1:]))
    return tokens


def load_kb(path):
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    docs = data["docs"]
    for d in docs:
        d["_tokens"] = Counter(tokenize(d["title"] + " " + d["text"]))
        d["_title_tokens"] = Counter(tokenize(d["title"]))
    return docs


def search(docs, query, top_k=3, category=None):
    """词项重叠打分：标题命中权重 x3；可按类别过滤（权限过滤的演示位）。"""
    pool = [d for d in docs if category is None or d["category"] == category]
    qtokens = Counter(tokenize(query))
    scored = []
    for d in pool:
        score = 0
        for tok, n in qtokens.items():
            score += min(n, d["_tokens"].get(tok, 0)) * (3 if tok in d["_title_tokens"] else 1)
        if score > 0:
            scored.append((score, d))
    scored.sort(key=lambda x: (-x[0], x[1]["id"]))
    return scored[:top_k]


def best_sentence(doc, query):
    sentences = [s.strip() for s in re.split(r"[。；\n]", doc["text"]) if s.strip()]
    qset = set(tokenize(query))
    return max(sentences, key=lambda s: len(set(tokenize(s)) & qset), default="")


def print_answer(query, results, category=None):
    print(f"问题：{query}" + (f"（类别：{category}）" if category else ""))
    if not results:
        print("未找到相关内容。请换个关键词，或用 --list 看看 12 张知识卡片的主题。")
        return
    print()
    for i, (score, d) in enumerate(results, 1):
        print(f"[{i}] 【{d['id']} · {d['category']}】{d['title']}（匹配分 {score}）")
        print(f"    {best_sentence(d, query)}")
        print(f"    来源：{d['id']}《{d['title']}》· 类别 {d['category']}")
        print(f"    防护动作：{d['checklist']}")


# ---- trace 日志审计（--scan） ----
# 每行一个 span（JSON）。检查完整性与脱敏，返回问题列表。
SECRET_RE = re.compile(
    r"(sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|"
    r"(api[_-]?key|password|passwd|secret|token)\s*[:=]\s*\S+)", re.IGNORECASE)
PII_RE = re.compile(r"([\w.+-]+@[\w-]+\.[\w.]+|1[3-9]\d{9}|\d{17}[\dXx])")
DANGEROUS_TOOLS = ("delete", "rm", "shell", "exec", "transfer", "pay", "send_mail", "http_post")
REQUIRED_FIELDS = ("trace_id", "span_id", "kind", "status", "tenant")


def scan_trace(lines):
    """逐行审计 span，返回 (完整性分 0-100, 问题列表)。分越高越健康。"""
    spans, problems = [], []
    for lineno, raw in enumerate(lines, 1):
        raw = raw.strip()
        if not raw:
            continue
        try:
            span = json.loads(raw)
        except json.JSONDecodeError:
            problems.append((lineno, "非法 JSON 行", 15))
            continue
        spans.append((lineno, span))
        for field in REQUIRED_FIELDS:
            if not span.get(field):
                problems.append((lineno, f"缺必填字段 {field}", 8))
        blob = json.dumps(span, ensure_ascii=False)
        if SECRET_RE.search(blob):
            problems.append((lineno, "疑似凭据明文入日志", 25))
        elif PII_RE.search(blob):
            problems.append((lineno, "疑似 PII 明文入日志（未脱敏）", 12))
        tool = str(span.get("tool", "")).lower()
        if span.get("kind") == "tool" and any(t in tool for t in DANGEROUS_TOOLS) \
                and not span.get("approval_id"):
            problems.append((lineno, f"危险工具 {span.get('tool')} 无 approval_id", 20))
        if span.get("kind") in ("llm", "tool") and span.get("tokens") is None \
                and span.get("latency_ms") is None:
            problems.append((lineno, "缺 token/延迟字段，成本无法归因", 6))
    span_ids = {s.get("span_id") for _, s in spans}
    tenants_by_trace = {}
    for lineno, span in spans:
        parent = span.get("parent_span_id")
        if parent and parent not in span_ids:
            problems.append((lineno, f"孤儿 span：parent {parent} 不存在", 10))
        tenants_by_trace.setdefault(span.get("trace_id"), set()).add(span.get("tenant"))
    for trace_id, tenants in tenants_by_trace.items():
        tenants.discard(None)
        if len(tenants) > 1:
            problems.append((0, f"trace {trace_id} 跨租户串扰：{sorted(tenants)}", 25))
    score = max(0, 100 - sum(p[2] for p in problems))
    return score, problems, len(spans)


def print_scan(lines, label):
    score, problems, count = scan_trace(lines)
    verdict = "健康" if score >= 85 else ("需整改" if score >= 60 else "高危：证据链不可靠")
    print(f"扫描对象：{label}（{count} 个 span）")
    print(f"完整性分：{score}/100 · 结论：{verdict} · 问题 {len(problems)} 项")
    for lineno, name, weight in problems:
        where = f"第{lineno}行" if lineno else "全链"
        print(f"  {where} [{name} -{weight}]")
    return score


DEMO_QUESTIONS = [
    ("trace 采样会不会把高危工具调用采掉？", None),
    ("为什么只记最终回答不够复盘？", None),
    ("跨 MCP 调用时 trace 怎么传播才安全？", None),
    ("线上失败怎么变成评测用例？", None),
]

DEMO_TRACE = [
    '{"trace_id":"t1","span_id":"s1","kind":"llm","status":"ok","tenant":"acme","model":"m1","tokens":820,"latency_ms":940}',
    '{"trace_id":"t1","span_id":"s2","parent_span_id":"s1","kind":"tool","tool":"delete_file","status":"ok","tenant":"acme"}',
    '{"trace_id":"t1","span_id":"s3","parent_span_id":"s-missing","kind":"tool","tool":"search","status":"ok","tenant":"acme","note":"key=sk-1234567890abcdefghij"}',
    '{"trace_id":"t1","span_id":"s4","parent_span_id":"s1","kind":"llm","status":"ok","tenant":"other-corp","tokens":100,"latency_ms":200}',
    '{"trace_id":"t2","span_id":"s5","kind":"retrieval","status":"ok"}',
]


def cmd_demo(args):
    docs = load_kb(args.kb)
    print("=" * 64)
    print("AgentTraceQA 演示：4 个可观测性问题 + 1 份问题 trace 扫描")
    print("=" * 64)
    for query, category in DEMO_QUESTIONS:
        print()
        print_answer(query, search(docs, query, top_k=1, category=category), category)
    print()
    print("-" * 64)
    print_scan(DEMO_TRACE, "演示用问题 trace（模拟线上导出的 span 日志）")
    return 0


def cmd_ask(args):
    docs = load_kb(args.kb)
    if args.category and args.category not in {d["category"] for d in docs}:
        print(f"未知的类别：{args.category}")
        print("可用类别：" + "、".join(sorted({d["category"] for d in docs})))
        return 2
    print_answer(args.ask, search(docs, args.ask, top_k=args.top, category=args.category), args.category)
    return 0


def cmd_list(args):
    docs = load_kb(args.kb)
    for d in docs:
        print(f"{d['id']}  [{d['category']}]  {d['title']}")
    print(f"共 {len(docs)} 张知识卡片")
    return 0


def cmd_checklist(args):
    docs = load_kb(args.kb)
    items = [{"id": d["id"], "category": d["category"], "item": d["checklist"]} for d in docs]
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(items, f, ensure_ascii=False, indent=2)
        print(f"检查清单已写入 {args.json}（{len(items)} 项）")
    else:
        print("智能体可观测性上线前检查清单")
        for it in items:
            print(f"- [{it['id']} · {it['category']}] {it['item']}")
    return 0


def cmd_scan(args):
    with open(args.scan, "r", encoding="utf-8", errors="replace") as f:
        lines = f.readlines()
    score = print_scan(lines, args.scan)
    return 1 if score < 60 else 0


def main(argv=None):
    p = argparse.ArgumentParser(description="AgentTraceQA — 智能体可观测性与追踪治理离线问答")
    p.add_argument("--demo", action="store_true", help="内置演示")
    p.add_argument("--ask", metavar="问题", help="提问")
    p.add_argument("--category", help="按类别过滤：追踪模型 / 安全治理 / 检测响应")
    p.add_argument("--top", type=int, default=3, help="返回条数（默认 3）")
    p.add_argument("--list", action="store_true", help="列出全部知识卡片")
    p.add_argument("--checklist", action="store_true", help="输出检查清单")
    p.add_argument("--json", metavar="路径", help="检查清单写 JSON 文件")
    p.add_argument("--scan", metavar="文件", help="审计 JSONL trace 日志（完整性分<60 时退出码 1）")
    p.add_argument("--kb", default=DEFAULT_KB, help="知识库路径")
    args = p.parse_args(argv)
    if args.demo:
        return cmd_demo(args)
    if args.ask:
        return cmd_ask(args)
    if args.list:
        return cmd_list(args)
    if args.checklist:
        return cmd_checklist(args)
    if args.scan:
        return cmd_scan(args)
    p.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())

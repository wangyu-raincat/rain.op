#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AgentSandboxQA -- 智能体沙箱隔离与安全执行离线问答（rain.op Day 51 · RAG 向）

回答「怎么把智能体的执行关进沙箱」的问题：沙箱隔离原理与生命周期、
命令执行隔离、文件系统隔离、网络隔离与资源限制、沙箱逃逸面与防御、
隔离技术选型（容器 / gVisor / 微虚拟机）、MCP 工具调用沙箱治理、
凭据隔离与审计闭环。12 张知识卡片全部离线，词项检索 + 抽取式回答，
每条答案强制带来源编号与加固动作。

与 Day 50 AgentPrivilegeWatch（权限边界监测）不同：权限监测是读调用
轨迹审计越权行为；这里讲执行层的隔离本身 -- 代码与命令在哪里跑、
能碰哪些文件与网络、逃逸面怎么堵。要审计已有的调用轨迹请用
AgentPrivilegeWatch。
与 Day 34 MCPGuard（MCP 工具调用网关审计）不同：网关审计是拦截与记
录工具调用；这里讲工具执行时的沙箱隔离 -- 工具在什么环境里跑、能访
问什么资源、返回怎么清洗。要做调用网关审计请用 MCPGuard。
与 Day 38 AgentMemoryGuard（记忆污染审计）不同：记忆审计检出长期记
忆里的污染信号；这里讲执行隔离 -- 沙箱一次一实例、用完即销毁，防止
上一个任务的残留污染下一个任务。要审计记忆请用 AgentMemoryGuard。
与 Day 44 AgentApprovalDesk（人工审批审计台）不同：审批台审计已有的
审批台账；这里讲危险操作出沙箱前为什么必须挂人工审批点、怎么设审批
规则。要审计台账请用 AgentApprovalDesk。
与 Day 48 AgentCanaryWatch（蜜罐诱饵监测）不同：蜜罐是埋假凭据诱捕
越界行为；这里讲凭据根本不进沙箱的隔离原则与网关代持。要布诱饵监测
请用 AgentCanaryWatch。

只用 Python 标准库，离线可运行，不调用任何外部 API。

用法：
    python agentsandboxqa.py --demo                 # 内置演示：4 个典型沙箱问题
    python agentsandboxqa.py --ask "沙箱逃逸怎么防？"
    python agentsandboxqa.py --ask "网络怎么隔离" --category "网络与资源"
    python agentsandboxqa.py --list                 # 列出全部知识卡片
    python agentsandboxqa.py --checklist            # 沙箱加固检查清单
    python agentsandboxqa.py --checklist --json checklist.json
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
    """中文按单字 + 二元字串切分，英文/数字按词切分；简单但对沙箱问答够用。"""
    text = text.lower()
    tokens = re.findall(r"[a-z0-9_]+", text)
    chars = re.findall(r"[\u4e00-\u9fff]", text)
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
    """词项重叠打分：标题命中权重 x3；可按类别过滤。"""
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
    """取文档中最相关的一句：与查询词项重叠最多的句子。"""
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
        print(f"    加固动作：{d['checklist']}")


def cmd_ask(args):
    docs = load_kb(args.kb)
    if args.category and args.category not in {d["category"] for d in docs}:
        print(f"未知的类别：{args.category}")
        print("可用类别：" + "、".join(sorted({d["category"] for d in docs})))
        return 2
    results = search(docs, args.ask, top_k=args.top, category=args.category)
    print_answer(args.ask, results, category=args.category)
    return 0


DEMO_QUESTIONS = [
    ("为什么 agent 需要沙箱？", None),
    ("沙箱逃逸怎么防？", None),
    ("容器、gVisor、微虚拟机怎么选？", None),
    ("密钥怎么隔离，不进沙箱？", None),
]


def cmd_demo(args):
    docs = load_kb(args.kb)
    print("=" * 64)
    print("AgentSandboxQA 演示：4 个典型的智能体沙箱问题")
    print("=" * 64)
    for query, category in DEMO_QUESTIONS:
        print()
        results = search(docs, query, top_k=2, category=category)
        print_answer(query, results, category=category)
    print()
    print("提示：用 --ask 自由提问，用 --checklist 导出沙箱加固检查清单。")
    return 0


def cmd_list(args):
    docs = load_kb(args.kb)
    print(f"AgentSandboxQA 知识库：共 {len(docs)} 张卡片")
    print()
    for d in docs:
        print(f"  {d['id']}  【{d['category']}】{d['title']}")
    return 0


def cmd_checklist(args):
    docs = load_kb(args.kb)
    lines = ["AgentSandboxQA 沙箱加固检查清单", "=" * 40, ""]
    for d in docs:
        lines.append(f"[{d['id']}] {d['title']}（{d['category']}）")
        lines.append(f"    {d['checklist']}")
    text = "\n".join(lines)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(
                [{"id": d["id"], "category": d["category"], "title": d["title"],
                  "action": d["checklist"]} for d in docs],
                f, ensure_ascii=False, indent=2,
            )
        print(f"加固清单已写入：{args.json}")
    print(text)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="AgentSandboxQA -- 智能体沙箱隔离与安全执行离线问答")
    parser.add_argument("--kb", default=DEFAULT_KB, help="知识库 JSON 路径（默认 kb.json）")
    parser.add_argument("--ask", metavar="问题", help="直接提问")
    parser.add_argument("--category", metavar="类别", help="只在指定类别里检索")
    parser.add_argument("--top", type=int, default=3, help="返回的卡片数量（默认 3）")
    parser.add_argument("--demo", action="store_true", help="内置演示：4 个典型沙箱问题")
    parser.add_argument("--list", action="store_true", help="列出全部知识卡片")
    parser.add_argument("--checklist", action="store_true", help="沙箱加固检查清单")
    parser.add_argument("--json", metavar="路径", help="与 --checklist 联用，把清单写成 JSON")
    args = parser.parse_args(argv)

    if not os.path.exists(args.kb):
        print(f"知识库不存在：{args.kb}")
        return 2
    if args.demo:
        return cmd_demo(args)
    if args.list:
        return cmd_list(args)
    if args.checklist:
        return cmd_checklist(args)
    if args.ask:
        return cmd_ask(args)
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())

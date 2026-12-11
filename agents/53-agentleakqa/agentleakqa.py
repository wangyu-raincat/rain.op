#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AgentLeakQA -- 智能体敏感信息外泄防御离线问答（rain.op Day 53 · RAG 向）

回答「agent 怎么防止把敏感信息发出去」的问题：凭据与 PII 外泄面、
外发渠道分级、系统提示回显、间接注入与工具输出带毒诱导外泄、
输出审计与脱敏、最小权限与数据隔离、外泄检测信号、事件响应与止损、
审计留痕与合规自查。12 张知识卡片全部离线，词项检索 + 抽取式回答，
每条答案强制带来源编号与防御动作。

与 Day 42 AgentLeakWatch（敏感信息外泄审计）不同：外泄审计是读输出
记录、按规则打分分级；这里讲外泄防御本身 -- 外泄面在哪里、诱导链
怎么形成、防御技术与响应流程怎么搭。要审计已有的输出记录请用
AgentLeakWatch。
与 Day 52 AgentOutputGuard（输出内容安全审计）不同：输出审计是交付
前的扫描与拦截处置；这里讲防御体系 -- 渠道分级、最小权限、检测信号
与响应流程，输出审计只是其中一环。要做交付前扫描请用
AgentOutputGuard。
与 Day 33 SecureRAGVault（带权限过滤的安全知识库问答）不同：权限过滤
是检索层按角色过滤召回；这里讲外泄防御 -- 敏感信息一旦进上下文后
怎么防止被发出去。要做分级检索问答请用 SecureRAGVault。
与 Day 43 AgentPrivacyQA（隐私与数据治理问答）不同：隐私问答讲数据
治理与合规框架；这里讲外泄攻防 -- 诱导链、检测信号与止损动作。要做
隐私合规自查请用 AgentPrivacyQA。
与 Day 45 PromptInjectQA（提示注入攻防问答）不同：注入问答讲注入的
分类与防御；这里讲注入成功后的后果 -- 敏感信息怎么被诱导外泄、怎么
发现与止损。要做注入攻防自查请用 PromptInjectQA。

只用 Python 标准库，离线可运行，不调用任何外部 API。

用法：
    python agentleakqa.py --demo                 # 内置演示：4 个典型外泄防御问题
    python agentleakqa.py --ask "系统提示回显怎么防？"
    python agentleakqa.py --ask "凭据泄露怎么办" --category "检测响应"
    python agentleakqa.py --list                 # 列出全部知识卡片
    python agentleakqa.py --checklist            # 外泄防御检查清单
    python agentleakqa.py --checklist --json checklist.json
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
    """中文按单字 + 二元字串切分，英文/数字按词切分；简单但对外泄问答够用。"""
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
        print(f"    防御动作：{d['checklist']}")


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
    ("凭据是怎么从 agent 里泄出去的？", None),
    ("系统提示回显怎么防？", None),
    ("间接注入怎么诱导 agent 外泄数据？", None),
    ("凭据泄露后怎么响应止损？", None),
]


def cmd_demo(args):
    docs = load_kb(args.kb)
    print("=" * 64)
    print("AgentLeakQA 演示：4 个典型的智能体外泄防御问题")
    print("=" * 64)
    for query, category in DEMO_QUESTIONS:
        print()
        results = search(docs, query, top_k=2, category=category)
        print_answer(query, results, category=category)
    print()
    print("提示：用 --ask 自由提问，用 --checklist 导出外泄防御检查清单。")
    return 0


def cmd_list(args):
    docs = load_kb(args.kb)
    print(f"AgentLeakQA 知识库：共 {len(docs)} 张卡片")
    print()
    for d in docs:
        print(f"  {d['id']}  【{d['category']}】{d['title']}")
    return 0


def cmd_checklist(args):
    docs = load_kb(args.kb)
    lines = ["AgentLeakQA 外泄防御检查清单", "=" * 40, ""]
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
        print(f"防御清单已写入：{args.json}")
    print(text)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="AgentLeakQA -- 智能体敏感信息外泄防御离线问答")
    parser.add_argument("--kb", default=DEFAULT_KB, help="知识库 JSON 路径（默认 kb.json）")
    parser.add_argument("--ask", metavar="问题", help="直接提问")
    parser.add_argument("--category", metavar="类别", help="只在指定类别里检索")
    parser.add_argument("--top", type=int, default=3, help="返回的卡片数量（默认 3）")
    parser.add_argument("--demo", action="store_true", help="内置演示：4 个典型外泄防御问题")
    parser.add_argument("--list", action="store_true", help="列出全部知识卡片")
    parser.add_argument("--checklist", action="store_true", help="外泄防御检查清单")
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

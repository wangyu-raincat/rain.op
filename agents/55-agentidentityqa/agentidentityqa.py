#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AgentIdentityQA -- 智能体身份与凭据治理离线问答（rain.op Day 55 · RAG 向）

回答「agent 该以谁的身份行事、凭据怎么管」的问题：独立身份与四层
主体、委托授权与转委托、短期令牌与轮换吊销、身份冒充防线、交接
不传身份、MCP 双向身份、动态授权与最小权限、审计归因。12 张知识
卡片全部离线，词项检索 + 抽取式回答，每条答案强制带来源编号与
治理动作。

与 Day 50 AgentPrivilegeWatch（权限边界监测）不同：权限监测是读调用
轨迹、检出越权行为；这里讲身份地基 -- 主体怎么建、委托怎么签、
凭据怎么管。要审计已有轨迹的越权请用 AgentPrivilegeWatch。
与 Day 54 AgentHandoffWatch（多智能体交接审计）不同：交接审计是事后
检出权限放大与身份冒充；这里讲事前设计 -- 交接时为什么不传身份、
接收方怎么重新申请委托。要审计交接记录请用 AgentHandoffWatch。
与 Day 44 AgentApprovalDesk（人工审批审计）不同：审批审计查台账合规；
这里讲审批与身份的绑定 -- 批准的是哪个主体对哪组参数的执行。要查
审批台账请用 AgentApprovalDesk。
与 Day 37 AgentGovQA（智能体治理与合规问答）不同：治理问答讲合规
框架全景；这里只深挖身份与凭据一层。要做治理全景自查请用
AgentGovQA。

只用 Python 标准库，离线可运行，不调用任何外部 API。

用法：
    python agentidentityqa.py --demo              # 内置演示：4 个典型身份治理问题
    python agentidentityqa.py --ask "agent 能借用我的账号吗？"
    python agentidentityqa.py --ask "令牌泄露怎么办" --category "凭据生命周期"
    python agentidentityqa.py --list              # 列出全部知识卡片
    python agentidentityqa.py --checklist         # 身份治理检查清单
    python agentidentityqa.py --checklist --json checklist.json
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
    """中文按单字 + 二元字串切分，英文/数字按词切分；简单但对身份治理问答够用。"""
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
        print(f"    治理动作：{d['checklist']}")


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
    ("agent 能不能借用真人的账号行事？", None),
    ("代用户行事的委托授权要包含什么？", None),
    ("提示里自称管理员算身份吗？", None),
    ("长期密钥和短期令牌哪个更安全？", None),
]


def cmd_demo(args):
    docs = load_kb(args.kb)
    print("=" * 64)
    print("AgentIdentityQA 演示：4 个典型的智能体身份治理问题")
    print("=" * 64)
    for query, category in DEMO_QUESTIONS:
        print()
        results = search(docs, query, top_k=2, category=category)
        print_answer(query, results, category=category)
    print()
    print("提示：用 --ask 自由提问，用 --checklist 导出身份治理检查清单。")
    return 0


def cmd_list(args):
    docs = load_kb(args.kb)
    print(f"AgentIdentityQA 知识库：共 {len(docs)} 张卡片")
    print()
    for d in docs:
        print(f"  {d['id']}  【{d['category']}】{d['title']}")
    return 0


def cmd_checklist(args):
    docs = load_kb(args.kb)
    lines = ["AgentIdentityQA 身份治理检查清单", "=" * 40, ""]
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
        print(f"治理清单已写入：{args.json}")
    print(text)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="AgentIdentityQA -- 智能体身份与凭据治理离线问答")
    parser.add_argument("--kb", default=DEFAULT_KB, help="知识库 JSON 路径（默认 kb.json）")
    parser.add_argument("--ask", metavar="问题", help="直接提问")
    parser.add_argument("--category", metavar="类别", help="只在指定类别里检索")
    parser.add_argument("--top", type=int, default=3, help="返回的卡片数量（默认 3）")
    parser.add_argument("--demo", action="store_true", help="内置演示：4 个典型身份治理问题")
    parser.add_argument("--list", action="store_true", help="列出全部知识卡片")
    parser.add_argument("--checklist", action="store_true", help="身份治理检查清单")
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

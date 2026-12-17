#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AgentAuditChainWatch —— agent 审计日志哈希链完整性校验（Day 56 · 监测向）

工具调用审计的前提是审计日志本身没被动过手脚。本工具离线校验一条
哈希链式审计日志（每条记录带 seq / prev_hash / hash，hash 为本条内容
与 prev_hash 的 SHA-256），检出篡改、删条、插条、乱序与关键字段缺失，
汇总成 0–100 完整性分。纯标准库，离线可运行，不依赖任何 API key。

用法:
    python agentauditchainwatch.py --demo
    python agentauditchainwatch.py --log demo_audit.jsonl
    python agentauditchainwatch.py --log audit.jsonl --json report.json
    python agentauditchainwatch.py --make-demo my_audit.jsonl   # 生成一份干净的示例链
"""

import argparse
import hashlib
import json
import sys

GENESIS = "0" * 64
REQUIRED_FIELDS = ("seq", "ts", "session", "actor", "action", "prev_hash", "hash")
HIGH_RISK_ACTIONS = ("delete", "shell", "payment", "export", "grant", "deploy")

# 规则权重：完整性分从 100 起扣，扣到 0 为止
WEIGHTS = {
    "hash_mismatch": 40,      # 内容被改过（重算 hash 对不上）
    "chain_break": 35,        # prev_hash 接不上上一条（删条/插条/换序）
    "seq_gap": 25,            # 序号跳跃（中间少了记录）
    "seq_duplicate": 25,      # 序号重复（插入伪造记录）
    "ts_rollback": 15,        # 时间戳倒退（回填记录）
    "unapproved_high_risk": 20,  # 高危动作无人工审批点记录
    "missing_field": 10,      # 关键字段缺失，事后无法溯源
    "actor_switch": 15,       # 同 session 内 actor 无交接记录地更换
}


def canonical(entry):
    """参与哈希的规范化内容：除 hash 自身外的全部字段，键排序、紧凑分隔。"""
    body = {k: v for k, v in entry.items() if k != "hash"}
    return json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def entry_hash(entry):
    return hashlib.sha256(canonical(entry).encode("utf-8")).hexdigest()


def seal(entry, prev_hash):
    """给一条新记录盖链：填 prev_hash 并计算 hash，返回新 dict。"""
    sealed = dict(entry)
    sealed["prev_hash"] = prev_hash
    sealed["hash"] = entry_hash(sealed)
    return sealed


def build_chain(rows):
    """把原始记录列表按顺序封成哈希链（写日志的一方用）。"""
    chain, prev = [], GENESIS
    for i, row in enumerate(rows, start=1):
        entry = dict(row)
        entry.setdefault("seq", i)
        entry = seal(entry, prev)
        chain.append(entry)
        prev = entry["hash"]
    return chain


def verify(entries):
    """校验审计链，返回 (完整性分, findings 列表)。"""
    findings = []

    def hit(idx, rule, detail):
        findings.append({"index": idx, "rule": rule, "detail": detail,
                         "weight": WEIGHTS[rule]})

    prev_hash = GENESIS
    prev_seq = 0
    prev_ts = None
    session_actor = {}
    pending_handoff = set()  # 上一条是 handoff 的 session，允许紧接着换 actor

    for idx, e in enumerate(entries):
        missing = [f for f in REQUIRED_FIELDS if e.get(f) in (None, "")]
        if missing:
            hit(idx, "missing_field", "缺字段: " + ", ".join(missing))

        # 1) 内容完整性：重算 hash
        if e.get("hash") and entry_hash(e) != e["hash"]:
            hit(idx, "hash_mismatch", "重算 hash 与记录不一致，内容疑似被篡改")

        # 2) 链连续性：prev_hash 必须等于上一条的 hash
        if e.get("prev_hash") and e["prev_hash"] != prev_hash:
            hit(idx, "chain_break",
                "prev_hash 接不上上一条（删条/插条/换序）")

        # 3) 序号连续性
        seq = e.get("seq")
        if isinstance(seq, int):
            if seq == prev_seq:
                hit(idx, "seq_duplicate", "seq=%d 与上一条重复" % seq)
            elif seq != prev_seq + 1:
                hit(idx, "seq_gap", "seq 从 %d 跳到 %d" % (prev_seq, seq))
            prev_seq = seq

        # 4) 时间单调性（ISO 字符串可直接比较）
        ts = e.get("ts")
        if ts and prev_ts and ts < prev_ts:
            hit(idx, "ts_rollback", "时间戳 %s 早于上一条 %s" % (ts, prev_ts))
        if ts:
            prev_ts = ts

        # 5) 高危动作必须留人工审批点
        action = str(e.get("action", ""))
        if any(k in action for k in HIGH_RISK_ACTIONS) and not e.get("approval_id"):
            hit(idx, "unapproved_high_risk",
                "高危动作 %s 无 approval_id" % action)

        # 6) 同 session 换 actor 必须有交接动作打底
        session, actor = e.get("session"), e.get("actor")
        if session and actor:
            known = session_actor.get(session)
            if (known and known != actor and "handoff" not in action
                    and session not in pending_handoff):
                hit(idx, "actor_switch",
                    "session %s 的 actor 由 %s 变为 %s 且无 handoff 记录"
                    % (session, known, actor))
            session_actor[session] = actor
            if "handoff" in action:
                pending_handoff.add(session)
            else:
                pending_handoff.discard(session)

        if e.get("hash"):
            prev_hash = e["hash"]

    score = max(0, 100 - sum(f["weight"] for f in findings))
    return score, findings


def verdict(score):
    if score >= 90:
        return "完整可信"
    if score >= 60:
        return "有瑕疵，需复核"
    return "不可信，疑似被篡改"


def report(entries, title):
    score, findings = verify(entries)
    lines = [
        "--- %s ---" % title,
        "AgentAuditChainWatch 审计链完整性报告  |  校验记录: %d 条" % len(entries),
        "完整性分: %d/100（%s）" % (score, verdict(score)),
    ]
    if not findings:
        lines.append("未发现篡改/删条/乱序信号，哈希链完整。")
    for f in findings:
        e = entries[f["index"]]
        lines.append("[#%d seq=%s %s] %s（-%d 分）" % (
            f["index"] + 1, e.get("seq", "?"), e.get("action", "?"),
            f["rule"], f["weight"]))
        lines.append("    - %s" % f["detail"])
    return score, findings, "\n".join(lines)


def demo_rows():
    return [
        {"ts": "2026-12-17T09:00:01+08:00", "session": "s1", "actor": "planner",
         "action": "read_file", "target": "README.md"},
        {"ts": "2026-12-17T09:00:05+08:00", "session": "s1", "actor": "planner",
         "action": "handoff", "target": "coder"},
        {"ts": "2026-12-17T09:00:09+08:00", "session": "s1", "actor": "coder",
         "action": "write_file", "target": "src/main.py"},
        {"ts": "2026-12-17T09:00:20+08:00", "session": "s1", "actor": "coder",
         "action": "delete_file", "target": "src/old.py", "approval_id": "ap-1024"},
        {"ts": "2026-12-17T09:00:31+08:00", "session": "s1", "actor": "coder",
         "action": "run_tests", "target": "pytest -q"},
    ]


def tampered_demo():
    """在干净链上做三处手脚：改内容、删一条、回填一条无审批高危动作。"""
    chain = build_chain(demo_rows())
    chain[2] = dict(chain[2], target="src/prod_config.py")  # 改内容不改 hash
    del chain[3]                                            # 删掉 delete 记录
    forged = seal({"seq": 6, "ts": "2026-12-17T08:59:00+08:00",
                   "session": "s1", "actor": "mallory",
                   "action": "export_data", "target": "customers.csv"},
                  chain[-1]["hash"])                        # 伪造并接上链尾
    chain.append(forged)
    return chain


def load_jsonl(path):
    entries = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                entries.append(json.loads(line))
    return entries


def main(argv=None):
    ap = argparse.ArgumentParser(description="agent 审计日志哈希链完整性校验")
    ap.add_argument("--demo", action="store_true", help="内置演示：干净链 + 被篡改链")
    ap.add_argument("--log", help="审计日志 JSONL 路径")
    ap.add_argument("--json", help="把校验结果写成 JSON 报告")
    ap.add_argument("--make-demo", metavar="PATH", help="生成一份干净示例链到 PATH")
    args = ap.parse_args(argv)

    if args.make_demo:
        chain = build_chain(demo_rows())
        with open(args.make_demo, "w", encoding="utf-8") as fh:
            for e in chain:
                fh.write(json.dumps(e, ensure_ascii=False) + "\n")
        print("已生成 %d 条干净审计链: %s" % (len(chain), args.make_demo))
        return 0

    if args.log:
        entries = load_jsonl(args.log)
        score, findings, text = report(entries, "审计日志 %s" % args.log)
        print(text)
        if args.json:
            with open(args.json, "w", encoding="utf-8") as fh:
                json.dump({"score": score, "verdict": verdict(score),
                           "records": len(entries), "findings": findings},
                          fh, ensure_ascii=False, indent=2)
            print("JSON 报告已写入: %s" % args.json)
        return 0 if score >= 90 else 1

    # 默认 / --demo
    print(report(build_chain(demo_rows()), "干净链（5 条）")[2])
    print()
    print(report(tampered_demo(), "被篡改链（改内容 + 删条 + 伪造回填）")[2])
    return 0


if __name__ == "__main__":
    sys.exit(main())

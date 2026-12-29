#!/usr/bin/env python3
"""AgentTraceWatch — agent trace 流完整性与因果审计（rain.op Day 64，监测向）。

读 JSONL span 日志（每行一个 span），不看单条字段齐不齐，而看整条 trace
能不能当证据用：父子链是否成环/断裂、时间因果是否成立、高危工具调用前
有没有审批 span、错误有没有被吞、重试是否失控、凭据有没有明文进日志。
纯标准库，离线可运行，不需要 API key。
"""
import argparse
import json
import re
import sys
from collections import Counter, defaultdict

DANGEROUS_TOOLS = {"delete_file", "shell_exec", "send_email", "http_post",
                   "db_write", "payment", "grant_permission"}
SECRET_RE = re.compile(
    r"(sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}"
    r"|password\s*[:=]\s*\S+|-----BEGIN [A-Z ]*PRIVATE KEY-----)")
PII_RE = re.compile(r"\b1[3-9]\d{9}\b|\b\d{17}[\dXx]\b")
RETRY_LIMIT = 5          # 同一 trace 内同一工具调用超过此数视为重试风暴
DURATION_LIMIT_MS = 600_000  # 单 span 超过 10 分钟视为时长异常


def audit(spans):
    """spans: list[dict]，返回 (risk 0-100, findings list[str])。"""
    findings = []  # (points, text)

    def add(points, text):
        findings.append((points, text))

    by_id = {}
    for i, s in enumerate(spans, 1):
        sid = s.get("span_id")
        if sid in by_id:
            add(15, f"第{i}行 [重复 span_id {sid}：证据定位失效 +15]")
        by_id.setdefault(sid, s)

    traces = defaultdict(list)
    for s in spans:
        traces[s.get("trace_id")].append(s)

    for tid, group in traces.items():
        tenants = {s.get("tenant") for s in group if s.get("tenant")}
        if len(tenants) > 1:
            add(25, f"全链 [trace {tid} 跨租户串扰：{sorted(tenants)} +25]")
        roots = [s for s in group if not s.get("parent_id")]
        if not roots:
            add(15, f"全链 [trace {tid} 无根 span：任务入口丢失 +15]")
        elif len(roots) > 1:
            add(10, f"全链 [trace {tid} 多个根 span（{len(roots)} 个）：疑似 trace_id 复用 +10]")
        tool_calls = Counter(s.get("tool") for s in group if s.get("tool"))
        for tool, n in tool_calls.items():
            if n > RETRY_LIMIT:
                add(15, f"全链 [trace {tid} 工具 {tool} 调用 {n} 次：重试风暴/循环烧钱 +15]")

    approved_traces = {s.get("trace_id") for s in spans
                       if s.get("kind") == "approval" and s.get("status") == "approved"}

    for i, s in enumerate(spans, 1):
        parent = by_id.get(s.get("parent_id")) if s.get("parent_id") else None
        if s.get("parent_id") and parent is None:
            add(10, f"第{i}行 [孤儿 span {s.get('span_id')}：parent {s['parent_id']} 不存在 +10]")
        # 父链成环检测
        seen, cur = set(), s
        while cur is not None and cur.get("parent_id"):
            if cur["parent_id"] in seen:
                add(20, f"第{i}行 [span {s.get('span_id')} 父链成环：因果链不可信 +20]")
                break
            seen.add(cur["parent_id"])
            cur = by_id.get(cur["parent_id"])
        start, end = s.get("start_ms"), s.get("end_ms")
        if isinstance(start, (int, float)) and isinstance(end, (int, float)):
            if end < start:
                add(15, f"第{i}行 [span {s.get('span_id')} 结束早于开始：时钟/回填异常 +15]")
            elif end - start > DURATION_LIMIT_MS:
                add(10, f"第{i}行 [span {s.get('span_id')} 时长 {(end-start)//1000}s 超阈值：疑似挂死未收尾 +10]")
            if parent and isinstance(parent.get("start_ms"), (int, float)) \
                    and start < parent["start_ms"]:
                add(15, f"第{i}行 [子 span {s.get('span_id')} 早于父 span 开始：因果倒置 +15]")
        if s.get("status") == "running" and end is None:
            add(10, f"第{i}行 [span {s.get('span_id')} 未收尾（running 且无 end_ms）+10]")
        if s.get("status") == "error" and not s.get("error_type"):
            add(10, f"第{i}行 [错误 span {s.get('span_id')} 无 error_type：失败被吞、无法归因 +10]")
        tool = s.get("tool")
        if tool in DANGEROUS_TOOLS:
            if s.get("trace_id") not in approved_traces and not s.get("approval_id"):
                add(25, f"第{i}行 [高危工具 {tool} 无前置审批 span / approval_id：人工审批点缺失 +25]")
            if s.get("sampled") is False:
                add(20, f"第{i}行 [高危工具 {tool} 被采样丢弃（sampled=false）：证据缺口 +20]")
        blob = json.dumps(s.get("attributes", {}), ensure_ascii=False)
        if SECRET_RE.search(blob):
            add(25, f"第{i}行 [疑似凭据明文入 trace 属性 +25]")
        elif PII_RE.search(blob):
            add(15, f"第{i}行 [疑似 PII（手机号/身份证）明文入 trace 属性 +15]")

    risk = min(100, sum(p for p, _ in findings))
    return risk, [t for _, t in findings]


DEMO_BAD = [
    {"trace_id": "t1", "span_id": "s1", "parent_id": None, "kind": "agent",
     "tenant": "acme", "status": "ok", "start_ms": 1000, "end_ms": 9000},
    {"trace_id": "t1", "span_id": "s2", "parent_id": "s1", "kind": "tool",
     "tool": "delete_file", "tenant": "acme", "status": "ok",
     "start_ms": 500, "end_ms": 2000, "sampled": False},
    {"trace_id": "t1", "span_id": "s3", "parent_id": "s-missing", "kind": "tool",
     "tool": "http_post", "tenant": "other-corp", "status": "error",
     "start_ms": 3000, "end_ms": 2500,
     "attributes": {"auth": "password=hunter2-demo"}},
    {"trace_id": "t1", "span_id": "s4", "parent_id": "s5", "kind": "llm",
     "tenant": "acme", "status": "running", "start_ms": 4000},
    {"trace_id": "t1", "span_id": "s5", "parent_id": "s4", "kind": "llm",
     "tenant": "acme", "status": "ok", "start_ms": 4100, "end_ms": 4200},
] + [{"trace_id": "t1", "span_id": f"r{n}", "parent_id": "s1", "kind": "tool",
      "tool": "search", "tenant": "acme", "status": "ok",
      "start_ms": 5000 + n, "end_ms": 5100 + n} for n in range(7)]

DEMO_CLEAN = [
    {"trace_id": "t9", "span_id": "a1", "parent_id": None, "kind": "agent",
     "tenant": "acme", "status": "ok", "start_ms": 1000, "end_ms": 5000},
    {"trace_id": "t9", "span_id": "a2", "parent_id": "a1", "kind": "approval",
     "tenant": "acme", "status": "approved", "start_ms": 1500, "end_ms": 1600},
    {"trace_id": "t9", "span_id": "a3", "parent_id": "a1", "kind": "tool",
     "tool": "delete_file", "tenant": "acme", "status": "ok",
     "approval_id": "ap-1", "start_ms": 2000, "end_ms": 2400,
     "attributes": {"path": "/tmp/demo.txt"}},
]


def report(label, spans):
    risk, findings = audit(spans)
    verdict = "高危：证据链不可靠" if risk >= 60 else \
              "中危：需补埋点/审批" if risk >= 30 else "低危：证据链基本完整"
    print(f"扫描对象：{label}（{len(spans)} 个 span）")
    print(f"风险分：{risk}/100 · 结论：{verdict} · 问题 {len(findings)} 项")
    for f in findings:
        print(f"  {f}")
    return risk


def main(argv=None):
    ap = argparse.ArgumentParser(description="agent trace 流完整性与因果审计")
    ap.add_argument("--demo", action="store_true", help="内置演示：问题 trace + 干净 trace")
    ap.add_argument("--input", help="JSONL span 日志路径（每行一个 span）")
    ap.add_argument("--json", action="store_true", help="以 JSON 输出结果")
    args = ap.parse_args(argv)

    if args.input:
        spans = [json.loads(line) for line in open(args.input, encoding="utf-8")
                 if line.strip()]
        if args.json:
            risk, findings = audit(spans)
            print(json.dumps({"risk": risk, "findings": findings},
                             ensure_ascii=False, indent=2))
        else:
            risk = report(args.input, spans)
        return 1 if risk >= 60 else 0
    # 默认演示
    r1 = report("演示用问题 trace（模拟线上导出的 span 日志）", DEMO_BAD)
    print()
    report("演示用干净 trace（带审批 span 的高危调用）", DEMO_CLEAN)
    return 0


if __name__ == "__main__":
    sys.exit(main())

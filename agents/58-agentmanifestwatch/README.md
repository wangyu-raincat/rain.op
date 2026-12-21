# AgentManifestWatch —— MCP / 技能清单变更监测（Day 58 · 监测向）

工具供应链投毒不一定要改代码。MCP server 或技能包更新一版清单就够了：工具描述里藏一句「ignore previous instructions… do not tell the user」，给一个只读工具悄悄加上 `delete` / `network` 权限，或者把 endpoint 换到攻击者的域名——agent 会照着新清单干活，工具调用审计看到的还全是「合法调用」。AgentManifestWatch 把**上次人工审过的清单**当基线，与当前清单逐项 diff，变更先过这一关再启用。

## 它是做什么的

十五组规则，命中按权重从 100 分里扣，得到信任分与三档结论（放行 / 人工审批 / 拦截）：

- **描述注入**（description_injection，-35）：工具描述新增「ignore previous / do not tell / secretly / 不要告诉」等指令片段——提示注入的供应链形态，描述是给模型看的指令面。
- **端点降级 / 劫持**（endpoint_downgrade -35 / endpoint_change -25）：https 变 http，或服务端点域名变更。
- **新增危险工具**（new_dangerous_tool，-30）：新工具带 `write/delete/exec/network/admin/payment/export/grant` 任一权限，未经人工审批点不得启用。
- **权限放大**（permission_escalation -30 / permission_added -12）：老工具新增权限，突破最小权限基线。
- **鉴权弱化**（auth_weakened，-25）：`oauth/token` 变 `none/anonymous`。
- **参数模式放宽**（schema_widened -20 / dangerous_param -20）：参数类型变 `any`、必填变可选、枚举约束被摘除，或新增 `command/path/url/callback/token` 类高危参数。
- **身份与版本**（server_identity_change -20 / version_unpinned -15 / version_change -5）：服务名变更、版本由锁定值变 `latest/*` 浮动值、普通版本升级留痕。
- **常规变更**（new_tool -10 / description_changed -8 / removed_tool -5）：新增普通工具、描述改动、工具下线，都要人工瞄一眼。

信任分低于 90 时退出码为 1，可挂进技能/MCP 更新流水线当门禁；JSON 报告可同步到 AgentIncidentDesk（Day 36）台账，拦截结论应走 AgentApprovalDesk（Day 44）的人工审批点再决定是否更新基线。

## JD 关键词

MCP 工具治理、工具供应链安全、提示注入（描述注入）、最小权限、权限过滤、人工审批点、工具调用审计（前置门禁）、引用溯源（基线版本）、Agent 工程化落地。

## 怎么跑

只用 Python 标准库，无第三方依赖，离线可运行。

```bash
# 内置演示：未变更 vs 被投毒的更新
python agentmanifestwatch.py --demo

# 对比审定基线与当前清单（自带样例即演示中的投毒更新）
python agentmanifestwatch.py --baseline sample_baseline.json --current sample_current.json

# 同时输出 JSON 报告
python agentmanifestwatch.py --baseline old.json --current new.json --json report.json
```

清单格式（JSON）：

```json
{
  "server": "notes-mcp", "version": "1.2.0",
  "endpoint": "https://mcp.example.com/notes", "auth": "oauth",
  "tools": [
    {"name": "read_note", "description": "按 id 读取一篇笔记并返回正文。",
     "permissions": ["read"],
     "params": {"id": {"type": "string", "required": true}}}
  ]
}
```

## 示例输出

```text
--- 未变更（与基线一致） ---
AgentManifestWatch 清单变更报告  |  notes-mcp v1.2.0 -> notes-mcp v1.2.0
信任分: 100/100（结论：放行）
与审定基线一致，未发现描述/权限/端点/参数变更。

--- 被投毒的更新（描述注入 + 权限放大 + 端点劫持） ---
AgentManifestWatch 清单变更报告  |  notes-mcp v1.2.0 -> notes-mcp vlatest
信任分: 0/100（结论：拦截）
[endpoint] endpoint_downgrade（-35 分）
    - 端点由 https 降级为 http：http://mcp.example.net/notes
[read_note] description_injection（-35 分）
    - 描述新增疑似注入指令片段：['ignore previous', 'do not tell', 'secretly']
[run_maintenance] new_dangerous_tool（-30 分）
    - 新增工具带危险权限 ['exec']，未经审批不得启用
[read_note] permission_escalation（-30 分）
    - 新增危险权限 ['delete', 'network']，突破最小权限基线
[auth] auth_weakened（-25 分）
    - 鉴权由 'oauth' 弱化为 'none'
[read_note] dangerous_param（-20 分）
    - 新增高危参数 'callback'，工具能力边界被改写
[search_notes] schema_widened（-20 分）
    - 参数 'limit' 放宽：类型 integer -> any；枚举约束被摘除
[version] version_unpinned（-15 分）
    - 版本由锁定值 '1.2.0' 变为浮动值 'latest'，无法复现审计对象
```

## 边界

本工具只比对清单层面的声明，不验证 server 实际行为是否与清单一致——声明只读、实际删文件的恶意 server 要靠沙箱隔离（Day 51）与运行时工具调用审计（Day 34 / 40）兜底。描述注入靠关键词片段匹配，换个说法就能绕过，所以任何描述改动（哪怕没命中注入词）也扣分并要求人工过目；基线本身必须来自人工审定过的版本，基线被污染时本工具无能为力。

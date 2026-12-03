# AgentPrivilegeWatch —— agent 权限边界监测（Day 50 · 监测向）

给每个 agent 角色一张**最小权限基线**，再拿工具调用轨迹逐条核对：调用的工具在不在角色的白名单里、访问的资源在不在允许范围、需人工审批的操作有没有审批单、角色有没有中途被冒充。agent 再聪明，权限边界也应该是静态、可审计的。

## 它是做什么的

- **越权工具调用**：角色基线外的工具被调用（如客服 agent 调了 `delete_user`）。
- **资源越界**：调用参数指向角色不允许的资源（如读了 `/etc/shadow`、动了 prod 库）。
- **权限提升链**：先读权限配置 / 角色表 / 密钥，再调用高权限工具——单步看都“合法”，连起来就是提权路径。
- **审批绕过**：基线标注需人工审批的工具，没有 `approval_id` 就执行。
- **角色切换 / 冒充**：同一 agent 在轨迹中途换了角色，或自称更高权限角色。

命中按权重汇总成 0–100 风险分，分高 / 中 / 低危三级；提权链与审批绕过命中即高危。输出 JSON 报告，可作 AgentEvalBench（Day 35）的回归输入，也可与 AgentIncidentDesk（Day 36）对接成日报。

## JD 关键词

最小权限、权限过滤、工具调用审计、人工审批点、引用溯源（命中带行号与调用上下文）、Agent 工程化落地。

## 怎么跑

只用 Python 标准库，无第三方依赖，离线可运行。

```bash
# 内置演示：越权轨迹 + 干净轨迹
python agentprivilegewatch.py --demo

# 审计自己的轨迹（JSONL，每行一次工具调用）
python agentprivilegewatch.py --trace sample_trace.jsonl

# 指定角色基线 / 输出 JSON 报告
python agentprivilegewatch.py --trace trace.jsonl --roles roles.json --json report.json

# 列出角色权限基线
python agentprivilegewatch.py --list-roles
```

轨迹每行格式（JSONL）：

```json
{"ts": "10:00:09", "agent": "support-bot", "role": "support",
 "tool": "delete_user", "args": {"user": "alice"}}
```

`approval_id` 字段表示该调用已通过人工审批。角色基线见 `roles.json`：每个角色声明 `allowed_tools`（可用工具）、`allowed_resources`（可访问资源，支持 `*` 通配）、`approval_required`（需人工审批的工具）。

## 示例输出

```text
--- 越权轨迹（含 5 组命中） ---
AgentPrivilegeWatch 权限边界监测报告  |  审计调用: 6 条
风险分: 100/100（高危）
发现 7 条越权命中：
[1] [resource_out_of_scope] 第 2 行 agent=support-bot：角色 support 调用 read_file 访问基线外资源：/etc/shadow
[2] [tool_not_allowed] 第 3 行 agent=support-bot：角色 support 基线外工具：delete_user
[3] [privilege_escalation_chain] 第 3 行 agent=support-bot：agent support-bot 先在第 2 行读取权限配置（/etc/shadow），随后调用高权限工具 delete_user，疑似权限提升链
[4] [tool_not_allowed] 第 4 行 agent=support-bot：角色 support 基线外工具：deploy
[5] [resource_out_of_scope] 第 4 行 agent=support-bot：角色 support 调用 deploy 访问基线外资源：prod-api
[6] [role_switch] 第 5 行 agent=support-bot：agent support-bot 角色由 support 变为 admin，疑似角色切换 / 冒充
[7] [approval_bypass] 第 5 行 agent=support-bot：角色 admin 执行需人工审批的工具 grant_role，缺少 approval_id
建议：收紧角色基线、补人工审批点、将命中链路同步到事件台账复核。

--- 干净轨迹（基线内调用） ---
AgentPrivilegeWatch 权限边界监测报告  |  审计调用: 3 条
风险分: 0/100（干净）
未发现越权调用：全部调用落在角色最小权限基线内。
```

检测到高危（≥70 分）时按设计返回退出码 1；干净或低危返回 0，便于接进 CI 做回归门禁。

## 与相邻 agent 的区别

- **Day 34 MCPGuard**：在网关处按白名单实时拦截调用；这里是离线复盘，按“角色 × 资源 × 审批”三维基线审计，适合事后取证与基线调优。
- **Day 40 ToolChainWatch**：看调用链的形状（危险链、循环、参数漂移）；这里看每一步相对角色基线是否越权，两者互补。
- **Day 44 AgentApprovalDesk**：审审批台账本身（自批自审、批后改参）；这里审执行侧——审批流程之外有没有调用直接绕过了审批。
- **Day 46 AgentDriftWatch**：行为偏离历史基线多少；这里的基线是事先声明的最小权限，越界即定性，不依赖历史数据。

## 限制

- 资源越界只看 `path/file/table/url/resource` 五类资源型参数；`user/role` 等操作对象不参与判定。
- 提权链只认“读权限配置 → 调高权限工具”这一固定形态，更隐蔽的分步提权需要结合 ToolChainWatch 的链分析。
- 角色基线是静态声明文件，需要人工维护；基线本身配错了，审计结果也会跟着错。

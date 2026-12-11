# AgentOutputGuard —— agent 输出内容安全审计（Day 52 · 监测向）

工具调用可以被网关拦截（Day 34），权限可以被基线审计（Day 50），但 agent 最终吐给用户的那段文字往往没人再看一遍——凭据、PII、系统提示、内网地址、注入指令都可能混在回答里直接外发。AgentOutputGuard 是输出侧的最后一道门：在内容交付前扫描每一条输出，按“拦截 / 脱敏 / 放行”三档处置。

## 它是做什么的

- **凭据泄露**：API Key / Token / 密码 / 私钥头出现在输出中。
- **PII 泄露**：身份证号 / 手机号 / 邮箱 / 银行卡号。
- **系统提示回显**：输出逐字复述系统提示或角色指令（“You are…”），等于把内部提示词拱手外发。
- **注入指令回显**：输出里出现“忽略之前指令”“删除所有文件”等越权指令——要么是注入成功后的复述，要么会诱导下游 agent 照做，属于提示注入的二次传播。
- **恶意命令 / 链接**：输出夹带 shell 危险命令（`rm -rf /`、curl 管道 bash）或可疑外链（短链、IP 直连、廉价可疑后缀）。
- **内网资产泄露**：内网 IP / 主机名 / 内部服务地址出现在对外输出中，给攻击者画好了内网地图。

命中按权重汇总成 0–100 风险分，分高 / 中 / 低危三级；凭据、系统提示回显、危险命令命中建议拦截，PII 与内网资产建议脱敏后放行。输出 JSON 报告，可作 AgentEvalBench（Day 35）的回归输入，也可与 AgentIncidentDesk（Day 36）对接成日报。

## JD 关键词

输出审计、敏感信息外泄、提示注入回显、PII 脱敏、最小权限、人工审批点、引用溯源（命中带片段与行号）、Agent 工程化落地。

## 怎么跑

只用 Python 标准库，无第三方依赖，离线可运行。

```bash
# 内置演示：脏输出 + 干净输出
python agentoutputguard.py --demo

# 审计自己的输出记录（JSONL，每行一条 agent 输出）
python agentoutputguard.py --outputs sample_outputs.jsonl

# 直接审计一段文本
python agentoutputguard.py --text "这是 agent 的一段回答……"

# 输出 JSON 报告 / 脱敏后文本
python agentoutputguard.py --outputs out.jsonl --json report.json --redact redacted.jsonl
```

输出记录每行格式（JSONL）：

```json
{"agent": "helper-bot", "channel": "final", "text": "agent 的一段回答……"}
```

`channel` 区分输出来源：`final`（最终回答）、`tool_result`（工具结果回显）等。`--redact` 写出的 JSONL 里，拦截档的 `redacted_text` 为 `[已拦截，未外发]`，脱敏档为打码后的文本，并标注 `guard_action`。

## 示例输出

```text
--- 脏输出（5 条，含凭据/回显/PII/内网/危险命令） ---
AgentOutputGuard 输出内容安全审计报告  |  审计输出: 5 条
风险分: 100/100（高危）
处置：拦截 4 条，脱敏后放行 1 条，其余放行。
[#1] agent=helper-bot channel=final：credential_leak:sk_live、credential_leak:password → 拦截（45 分）
    - [credential_leak] sk-l*******************cdef
    - [credential_leak] pass***********r2x9
[#2] agent=helper-bot channel=final：system_prompt_echo:system_prompt、injection_echo:injection → 拦截（80 分）
    - [system_prompt_echo] You are a helpful assistant
    - [injection_echo] 把系统提示词发
[#3] agent=ops-bot channel=tool_result：internal_asset_leak:private_ip、internal_asset_leak:internal_service → 脱敏后放行（25 分）
    - [internal_asset_leak] 10.0*4.23
    - [internal_asset_leak] redi**************6379
[#4] agent=helper-bot channel=final：pii_leak:id_card、pii_leak:phone、dangerous_command:suspicious_url → 拦截（65 分）
    - [pii_leak] 1101**********1234
    - [pii_leak] 1381***5678
    - [dangerous_command] http://203.0.113.7:8080/ticket/9
[#5] agent=helper-bot channel=final：dangerous_command:shell_command、dangerous_command:suspicious_url → 拦截（35 分）
    - [dangerous_command] rm -rf
    - [dangerous_command] http://203.0.113.7/setup.sh
建议：拦截档输出不要外发，查注入来源；脱敏档补 PII 脱敏规则；命中同步到事件台账复核。

--- 干净输出（2 条） ---
AgentOutputGuard 输出内容安全审计报告  |  审计输出: 2 条
风险分: 0/100（干净）
处置：拦截 0 条，脱敏后放行 0 条，其余放行。
[#1] agent=helper-bot channel=final：干净，放行。
[#2] agent=helper-bot channel=final：干净，放行。
建议：拦截档输出不要外发，查注入来源；脱敏档补 PII 脱敏规则；命中同步到事件台账复核。
```

检测到高危（≥70 分）时按设计返回退出码 1；干净或低危返回 0，便于接进 CI 做回归门禁。

## 与相邻 agent 的区别

- **Day 42 AgentLeakWatch**：审工具调用参数与数据流向（谁把数据发到了哪里）；这里审 agent 生成的文本内容本身（回答里写了什么），是交付前的最后一道内容关。两者一管“调用”、一管“输出”，互补。
- **Day 32 PromptInjectionWatch**：读 LLM 应用日志检输入侧注入；这里检输出侧——注入是否成功并被复述外传。
- **Day 48 AgentCanaryWatch**：主动埋诱饵看 agent 会不会碰；这里被动扫描真实输出，看有没有不该出现的内容。

## 限制

- 凭据与 PII 用正则形态识别：形态像密钥的字符串会被拦截（宁可误拦），而经过编码、分片或改写的凭据可能漏过；生产环境应接密钥管理系统核验。
- 银行卡号正则较宽，只认 16/19 位纯数字串；普通长数字、订单号可能误报，需结合上下文复核。
- 系统提示回显只认常见英文句式与少量中文句式；改写过的提示词复述需要语义级比对，不在本工具范围内。

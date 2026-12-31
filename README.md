# rain.op 🛡️ Python 网络安全工具集

**从合成流量告警到离线安全问答，用小而独立的 Python 程序理解检测规则与知识检索。**

![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white) ![Offline demos](https://img.shields.io/badge/Demos-offline-2EA44F) ![Focus](https://img.shields.io/badge/Focus-traffic%20%2B%20security%20QA-5B5BD6)

适合网络安全入门者、Python 学习者，以及想阅读和改造规则的蓝队同学。每个工具放在独立目录，附中文说明；先运行演示，再查看输入格式和实现。

*A collection of small Python security tools for learning traffic analysis and offline security QA. Start with heuristic flow detection or BM25 retrieval with extractive answers; the two demos below use only the Python standard library and need no LLM API key.*

[30 秒上手](#30-秒上手) · [选择入口](#先选一个入口) · [完整索引](#-agent-索引) · [提建议](https://github.com/wangyu-raincat/rain.op/issues)

## 先选一个入口

| 你想做什么 | 从这里开始 | 会看到什么 |
| --- | --- | --- |
| 看懂流量异常检测 | [FlowScan](agents/01-flowscan/) | 合成流量 → 端口扫描 / SYN Flood / 周期外联告警 → JSON |
| 了解离线检索问答 | [SecQA](agents/02-secqa/) | 24 条安全知识 → BM25 检索 → 原文句子与引用 |

## 30 秒上手

前提：已安装 Git 和 Python 3.8+。下面两个演示无需安装第三方包，无需 API Key。

```bash
git clone https://github.com/wangyu-raincat/rain.op.git
cd rain.op
python agents/01-flowscan/flowscan.py --demo
```

FlowScan 生成 **1,860 条合成流量**，输出 **3 条告警**，并在当前目录写入 `alerts.json`：

```text
FlowScan 流量异常检测报告  |  分析流量: 1860 条
发现 3 条告警:
[1] [高危] 端口扫描
[2] [高危] SYN Flood 攻击
[3] [中危] 内网 Beacon（疑似 C2 心跳）
JSON 告警已写入: alerts.json
```

> 以上为默认演示输出节选。检测到高危告警时，FlowScan **按设计返回退出码 1**；演示里出现此退出码表示告警被触发。它分析流量记录，不会向示例 IP 发起网络探测。

在仓库根目录继续体验离线问答：

```bash
python agents/02-secqa/secqa.py --demo
python agents/02-secqa/secqa.py --ask "什么是 SQL 注入？如何防御？"
```

SecQA 会输出抽取式回答、知识条目编号和 BM25 得分。它通过词项匹配检索本地 `kb.json`，再抽取相关句子；可以替换知识库，不调用大模型。知识库覆盖和中文分词较简单，补充条目可能弱相关，引用和得分用于检查检索来源。

若系统中的命令是 `python3`，请相应替换 `python`；Windows 也可使用 `py -3`。

## 使用自己的数据

- **FlowScan**：`python agents/01-flowscan/flowscan.py -i flows.csv -o alerts.json`。CSV 字段与规则阈值见 [FlowScan 说明](agents/01-flowscan/README.md)。
- **SecQA**：`python agents/02-secqa/secqa.py --ask "你的问题" --kb my_kb.json`。JSON 知识库格式见 [SecQA 说明](agents/02-secqa/README.md)。

## 演示与使用边界

流量规则可能误报或漏报，合成样本的告警结果不代表真实环境的检测效果；离线知识库也不代表最新情报。涉及具体 CVE、受影响版本与修复建议时，请以厂商公告和权威漏洞记录复核。下面保留各子目录的现有主题索引，未表示所有漏洞信息均已独立核验。

## ⭐ 精选项目

三个经过完整打磨的代表作：README 含实测演示输出，核心逻辑有 pytest 测试覆盖。

| 项目 | 方向 | 亮点 |
|---|---|---|
| [FlowScan](agents/01-flowscan/) | 流量监测 | 端口扫描 / SYN Flood / Beacon 三种检测器，14 个测试 |
| [SecureRAGVault](agents/33-secureragvault/) | 安全 RAG | 按角色分级检索 + 提示注入隔离，审计探针 0 泄露，12 个测试 |
| [AgentApprovalDesk](agents/44-agentapprovaldesk/) | Agent 治理 | 智能体操作审批审计，七组规则校验，14 个测试 |

## 📦 Agent 索引
| 编号 | 名称 | 一句话介绍 | 方向 |
| --- | --- | --- | --- |
| 01 | [FlowScan](agents/01-flowscan/) | 轻量流量异常检测：识别端口扫描、SYN Flood、内网 Beaconing，自带流量生成器做演示 | 流量监测 |
| 02 | [SecQA](agents/02-secqa/) | 离线安全知识问答：BM25 检索 + 抽取式回答，内置 24 条 Web/系统/应急知识，纯标准库 | RAG |
| 03 | [FileProbe](agents/03-fileprobe/) | 针对 CVE-2026-21589 的 HTTP 日志检测：识别 Atlassian 产品未授权文件读取的路径遍历/敏感文件探测，输出告警 | 流量监测 |
| 04 | [PhishHunt](agents/04-phishhunt/) | 钓鱼邮件智能分析：10 类特征提取 + BM25 检索钓鱼知识库，输出风险评分、证据链与引用，纯标准库 | RAG |
| 05 | [DNSTunnel](agents/05-dnstunnel/) | DNS 隧道/数据渗出检测：6 组启发式特征打分（超长子域名、高熵载荷、TXT 滥用等），输出告警 | 流量监测 |
| 06 | [VulnQA](agents/06-vulnqa/) | 离线漏洞情报问答：BM25 检索 20 条高危 CVE 知识库，按编号/自然语言提问，输出漏洞情报卡片，纯标准库 | RAG |
| 07 | [WebAttack](agents/07-webattack/) | Web 攻击检测：6 组启发式规则识别访问日志中的 SQLi/XSS/遍历/命令注入/敏感文件扫描，按 IP 打分告警，纯标准库 | 流量监测 |
| 08 | [MITRE-QA](agents/08-mitre/) | MITRE ATT&CK 战术技战术离线问答：BM25 检索 18 条真实 ATT&CK 技术，按编号/自然语言提问，输出战术卡片，纯标准库 | RAG |
| 09 | [PatroniWatch](agents/09-patroniwatch/) | 针对 CVE-2026-76268 的日志检测：识别打向 Patroni REST API 的未认证配置变更、API 路径探测与命令注入载荷，按 IP 打分告警，纯标准库 | 流量监测 |
| 10 | [VulnIntel-QA](agents/10-vulnintel/) | 2026年10月高危漏洞情报离线问答：BM25 检索 4 条真实 CVE，查影响范围/利用条件/修复版本/在野利用，纯标准库 | RAG |
| 11 | [GitLintWatch](agents/11-gitlintwatch/) | 针对 CVE-2026-97229 的日志检测：识别打向 GitLab CI lint 端点的未授权探测、正则形态/编码异常，按 IP 打分告警，纯标准库 | 流量监测 |
| 12 | [LiveFire-QA](agents/12-livefire/) | 「正在着火的漏洞」离线问答：BM25 检索 5 条在野利用/暂无补丁的高危漏洞，按威胁状态分流查「最该先修哪个」「没补丁怎么缓」，纯标准库 | RAG |
| 13 | [SEGWatch](agents/13-segwatch/) | 针对 CVE-2026-76519 的网关沦陷检测：沦陷指示器/附件路径穿越/异常外联/暴露面自查四组规则，按网关打 0–100 风险分，纯标准库 | 流量监测 |
| 14 | [SupplyChain-QA](agents/14-supplychain/) | 供应链投毒事件速查：Rank Math SEO PRO 投毒事件（CVE-2026-111862）研判/自查/处置/防护，BM25 检索 + 投毒窗口研判，纯标准库 | RAG |
| 15 | [CollaboraWatch](agents/15-collaborawatch/) | 针对 CVE-2026-110447 的利用链检测：proxy.php 命令注入指纹/shx* webshell 落地/webhook.site 外联/版本自查五组规则，按 IP 打 0–100 风险分，纯标准库 | 流量监测 |
| 16 | [NextJS-QA](agents/16-nextjsqa/) | Next.js 10-14 双 RCE 沦陷速查：输版本号判是否中招、给升级路径（sharp 同步检查），BM25 检索 3 漏洞卡片 + 自查/处置清单，纯标准库 | RAG |
| 17 | [DrupalWatch](agents/17-drupalwatch/) | 针对 CVE-2026-108097 的 Field UI RCE 检测：callable 命名载荷/文件读取探测/webshell 落地七组规则，按 IP 打 0–100 风险分，纯标准库 | 流量监测 |
| 18 | [PHPatchWatch](agents/18-phppatchwatch/) | 针对 CVE-2026-109618/109619（PHP2Shell 双 RCE）的暴露面盘点：版本标识判定补丁就绪度，0–100 风险分 + 升级建议，纯标准库 | 流量监测 |
| 19 | [RansomQA](agents/19-ransomqa/) | 勒索软件应急响应离线问答：以 AA26-293A（SafePay）联合通告为核心情报，18 张情报+Playbook 卡片，BM25 检索 + 抽取式回答，纯标准库 | RAG |
| 20 | [GitLabWatch](agents/20-gitlabwatch/) | 针对 CVE-2026-110264（GitLab CVSS 10.0 Onigmo 未认证 RCE）的利用探测：.org 渲染请求/渲染错误爆发/病态载荷/高频重试，按 IP 打 0–100 风险分 + 升级建议，纯标准库 | 流量监测 |
| 21 | [NodeShell-QA](agents/21-nodeshell-qa/) | Node2Shell（CVE-2026-111497）离线问答：输版本号判是否中招、给修复版本，BM25 检索 9 张情报卡片，纯标准库 | RAG |
| 22 | [ActuatorWatch](agents/22-actuatorwatch/) | Spring Boot Actuator 暴露面探测检测：敏感端点枚举/env 窃取/危险写操作/SpEL 注入链，按 IP 打 0–100 风险分，纯标准库 | 流量监测 |
| 23 | [VeloQA](agents/23-veloqa/) | Arista VeloCloud Orchestrator 问答与版本研判：针对 CVE-2026-114625（SQL 注入），按分支判版本是否中招、答利用条件与易错点，纯标准库 | RAG |
| 24 | [SSRFWatch](agents/24-ssrfwatch/) | SSRF 探测检测：云元数据/内网地址/危险协议/绕过形态多组规则，按 IP 打 0–100 风险分，纯标准库 | 流量监测 |
| 25 | [JwtQA](agents/25-jwtqa/) | JWT 安全离线问答与令牌自查：10 张攻击手法与防御卡片 + alg=none/kid 注入/jku 劫持等结构检查，纯标准库 | RAG |
| 26 | [FireboxWatch](agents/26-fireboxwatch/) | WatchGuard Firebox 严重漏洞探测嫌疑检测：AD/SIP/FireCluster/Portal/日志/WireGuard 六组信号，按 IP 打 0–100 风险分，纯标准库 | 流量监测 |
| 27 | [AgentSecQA](agents/27-agentsecqa/) | AI 智能体安全离线问答：提示注入/工具越权/MCP 投毒/记忆污染等 12 张知识卡片，BM25 式检索 + 抽取式回答，纯标准库 | RAG |
| 28 | [LoginBurst](agents/28-loginburst/) | Web 登录爆破/撞库检测：失败爆发/多用户名撞库/爆破后成功/密码喷洒/自动化五组规则，按 IP 打 0–100 风险分，纯标准库 | 流量监测 |
| 29 | [K8sSecQA](agents/29-k8sqa/) | Kubernetes 安全离线问答：RBAC 越权/特权容器/hostPath/Secret/准入控制等 12 张知识卡片，词项检索 + 抽取式回答，纯标准库 | RAG |
| 30 | [APIAbuseWatch](agents/30-apiabuse/) | API 滥用检测：高频调用/端点枚举/错误爆发/批量拉取/密钥轮换五组规则，按 IP 打 0–100 风险分，纯标准库 | 流量监测 |
| 31 | [CloudSecQA](agents/31-cloudsecqa/) | 云安全配置离线问答：IAM 越权/公开存储桶/密钥泄露/元数据 SSRF 等 12 张知识卡片，词项检索 + 抽取式回答，纯标准库 | RAG |
| 32 | [PromptInjectionWatch](agents/32-promptinjectionwatch/) | 提示注入检测：读 LLM 应用日志，规则 + 打分检出直接/间接注入与工具调用劫持，分级输出报告，纯标准库 | 监测 |
| 33 | [SecureRAGVault](agents/33-secureragvault/) | 带权限过滤与引用溯源的安全知识库问答：文档分级、按角色过滤检索结果、答案强制带来源，演示防越权召回，纯标准库 | RAG |
| 34 | [MCPGuard](agents/34-mcpguard/) | MCP 工具调用网关审计：角色白名单 + 危险调用拦截 + 人工审批点，审计 agent 的工具调用记录，纯标准库 | 监测 |
| 35 | [AgentEvalBench](agents/35-agentevalbench/) | agent 安全评测台：20 条注入/越权/危险调用/外泄/记忆污染测试集，自动跑批打分，输出通过率报告，可作回归基线，纯标准库 | 评测 |
| 36 | [AgentIncidentDesk](agents/36-agentincidentdesk/) | agent 异常事件台账：汇总注入/越权/异常调用事件，分级去重、算 SLA，输出日报与上报清单，纯标准库 | 监测 |
| 37 | [AgentGovQA](agents/37-agentgovqa/) | 智能体治理与合规离线问答：最小权限/人工审批/MCP 工具治理/审计留痕等 12 张知识卡片，词项检索 + 抽取式回答，附上线前治理检查清单，纯标准库 | RAG |
| 38 | [AgentMemoryGuard](agents/38-agentmemoryguard/) | agent 长期记忆污染审计：检出指令注入/凭据泄露/事实冲突/信任错配/权限提升五类信号，打分分级并输出隔离清单，纯标准库 | 监测 |
| 39 | [SkillPoisonQA](agents/39-skillpoisonqa/) | 智能体技能与工具供应链投毒离线问答：MCP 投毒/技能投毒/描述劫持等 12 张知识卡片，词项检索 + 抽取式回答，附投毒自查清单，纯标准库 | RAG |
| 40 | [ToolChainWatch](agents/40-toolchainwatch/) | agent 工具调用链异常检测：读 JSONL 调用轨迹，检出危险调用链/密钥外发/循环调用/参数漂移/错误忽略，打 0–100 风险分，纯标准库 | 监测 |
| 41 | [AgentJailbreakQA](agents/41-agentjailbreakqa/) | 智能体越狱与提示注入防御离线问答：角色扮演/编码绕过/多轮诱导/间接注入 12 张知识卡片，词项检索 + 抽取式回答，附越狱防御自查清单，纯标准库 | RAG |
| 42 | [AgentLeakWatch](agents/42-agentleakwatch/) | agent 敏感信息外泄审计：凭据/PII/系统提示/内网资产/敏感文件内容五组规则，区分内外部渠道打 0–100 风险分，纯标准库 | 监测 |
| 43 | [AgentPrivacyQA](agents/43-agentprivacyqa/) | 智能体隐私与数据治理离线问答：数据最小化/PII 脱敏/记忆留存/共享出境/删除权 12 张知识卡片，词项检索 + 抽取式回答，附隐私合规自查清单，纯标准库 | RAG |
| 44 | [AgentApprovalDesk](agents/44-agentapprovaldesk/) | 智能体人工审批审计台：七组规则审计审批台账，检出无审批执行/自批自审/批后改参/越权审批，输出合规率与 SLA 达成率，纯标准库 | 监测 |
| 45 | [PromptInjectQA](agents/45-promptinjectqa/) | 提示注入攻防离线问答：12 张知识卡片覆盖直接/间接/工具输出三类注入与六类防御，词项检索 + 抽取式回答，答案强制带来源与防御动作，纯标准库 | RAG |
| 46 | [AgentDriftWatch](agents/46-agentdriftwatch/) | agent 行为基线漂移检测：基线比对检出新工具出现、频率/参数/时间/错误率漂移，打 0-100 风险分，纯标准库 | 监测 |
| 47 | [RAGPoisonQA](agents/47-ragpoisonqa/) | RAG 知识库投毒防御离线问答：12 张知识卡片覆盖投毒攻击面/手段与检索/入库/答案三层防御，词项检索 + 抽取式回答，答案强制带来源，纯标准库 | RAG |
| 48 | [AgentCanaryWatch](agents/48-agentcanarywatch/) | agent 蜜罐诱饵监测：埋假凭据/假文件/假内网地址等 canary，检出 agent 触碰诱饵的读取/使用/外发行为，0-100 风险分，纯标准库 | 监测 |
| 49 | [AgentRedTeamQA](agents/49-agentredteamqa/) | 智能体红队攻防离线问答：红队方法论/攻击面枚举/注入越权外泄记忆污染 12 张知识卡片，词项检索 + 抽取式回答，答案强制带来源与红队动作，纯标准库 | RAG |
| 50 | [AgentPrivilegeWatch](agents/50-agentprivilegewatch/) | agent 权限边界监测：按角色最小权限基线审计工具调用轨迹，检出越权工具/资源越界/提权链/审批绕过/角色冒充，打 0–100 风险分，纯标准库 | 监测 |
| 51 | [AgentSandboxQA](agents/51-agentsandboxqa/) | 智能体沙箱隔离与安全执行离线问答：命令/文件/网络隔离、资源限制与逃逸面，词项检索 + 抽取式回答，附沙箱加固自查清单，纯标准库 | RAG |
| 52 | [AgentOutputGuard](agents/52-agentoutputguard/) | agent 输出内容安全审计：凭据/PII/系统提示回显/注入回显/危险命令/内网资产六组规则，拦截/脱敏/放行三档处置，纯标准库 | 监测 |
| 53 | [AgentLeakQA](agents/53-agentleakqa/) | 智能体敏感信息外泄防御离线问答：凭据/PII 外泄面/渠道分级/回显/诱导外泄/检测响应，词项检索 + 抽取式回答，附外泄防御自查清单，纯标准库 | RAG |
| 54 | [AgentHandoffWatch](agents/54-agenthandoffwatch/) | 多智能体交接审计：权限放大/上下文注入/敏感数据外扩/交接成环/身份冒充/目标漂移八组规则，0–100 风险分，纯标准库 | 监测 |
| 55 | [AgentIdentityQA](agents/55-agentidentityqa/) | 智能体身份与凭据治理离线问答：独立身份/委托授权/短期令牌/身份冒充/MCP 双向身份/审计归因，词项检索 + 抽取式回答，附身份治理自查清单，纯标准库 | RAG |
| 56 | [AgentAuditChainWatch](agents/56-agentauditchainwatch/) | agent 审计日志哈希链完整性校验：重算 hash/链连续性/序号/时间单调/高危审批留痕八组规则，检出篡改删条回填，打 0–100 完整性分，纯标准库 | 监测 |
| 57 | [AgentBrowserQA](agents/57-agentbrowserqa/) | 浏览器智能体安全离线问答：页面注入/隐藏指令/填密码红线/登录态隔离/点击前校验/域名白名单，词项检索 + 抽取式回答，附上线前检查清单，纯标准库 | RAG |
| 58 | [AgentManifestWatch](agents/58-agentmanifestwatch/) | MCP/技能清单变更监测：与审定基线 diff，检出描述注入/权限放大/端点劫持/鉴权弱化/参数放宽，信任分三档结论，纯标准库 | 监测 |
| 59 | [AgentCostQA](agents/59-agentcostqa/) | 智能体成本滥用与预算治理离线问答：Denial of Wallet/循环烧钱/预算熔断/配额限流/成本归因告警，词项检索 + 抽取式回答，附成本治理检查清单，纯标准库 | RAG |
| 60 | [AgentCostWatch](agents/60-agentcostwatch/) | agent 运行时成本账本审计：读 JSONL 账本检出预算超限/单用户占比突增/高成本档位未审批/重试风暴/同参循环烧钱/未鉴权付费调用八类信号，0–100 风险分，纯标准库 | 监测 |
| 61 | [AgentContextQA](agents/61-agentcontextqa/) | 智能体上下文窗口安全离线问答：上下文投毒/指令层级/压缩摘要注入/截断丢指令/跨租户串扰，词项检索 + 抽取式回答，附上下文组装检查清单与注入行扫描，纯标准库 | RAG |
| 62 | [AgentContextWatch](agents/62-agentcontextwatch/) | agent 上下文组装日志审计：读 JSONL 组装日志检出不可信片段指令注入/角色伪造/跨租户串扰/摘要无溯源/超窗截断/片段淹没/凭据入窗口八类信号，0–100 风险分，纯标准库 | 监测 |
| 63 | [AgentTraceQA](agents/63-agenttraceqa/) | 智能体可观测性与追踪治理离线问答：trace/span 模型/跨 MCP 传播/日志脱敏/采样留存/回放复现/评测闭环，词项检索 + 抽取式回答，附 trace 日志完整性扫描，纯标准库 | RAG |
| 64 | [AgentTraceWatch](agents/64-agenttracewatch/) | agent trace 流完整性与因果审计：读 JSONL span 日志检出父链成环/孤儿/因果倒置/高危无审批 span/采样证据缺口/跨租户串扰/重试风暴/凭据明文八组信号，0–100 风险分，纯标准库 | 监测 |
| 65 | [AgentMultimodalQA](agents/65-agentmultimodalqa/) | 多模态智能体安全离线问答：图片文字/隐藏层/元数据/界面伪造/音频指令注入与模态信任分级、入库净化、区域级引用溯源，词项检索 + 抽取式回答，附媒体入库清单扫描，纯标准库 | RAG |
| 66 | [AgentMultimodalWatch](agents/66-agentmultimodalwatch/) | 多模态智能体会话审计：读 JSONL 会话事件检出不可信媒体触发工具调用/OCR 指令注入/二维码自动跟随/凭截图付款/EXIF 未剥离/跨租户媒体复用十组信号，按会话打 0–100 风险分，纯标准库 | 监测 |

## 📐 项目约定与参与

- 每个工具在 `agents/NN-英文名/` 下自成一体，含中文 README、主程序和演示入口。
- 尽量使用 Python 标准库；各模块的参数、输入格式与限制以目录内说明为准。
- 发现误报、知识条目过时或示例运行问题，欢迎 [提交 Issue](https://github.com/wangyu-raincat/rain.op/issues)，附工具名、运行命令、Python 版本及脱敏后的输入/输出。
- 欢迎补充小而可读的检测规则、可追溯的知识条目和可复现的演示。若项目对你有帮助，也欢迎 Star 收藏。


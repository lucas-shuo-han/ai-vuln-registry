# AIV 条目规范 v0.1（Draft）

> 状态：v0 工作草稿，未经同行评审，**不是**任何机构的标准。机器可读版本见同目录 `schema.json`（JSON Schema 2020-12）。

AIV（AI Vulnerability，暂定名"AI 行为漏洞条目"）试图为"模型及其承载系统在真实部署中表现出的可复现行为缺陷"提供一种最小化、可引用、可打分的公开条目结构。它不替代 CVE、CWE、CVSS、AIID、AVID、MITRE ATLAS 或 OWASP 清单，而是补上它们之间缺失的那一层：**一个带编号、带严重度、带披露状态、可被引用和修订的"行为漏洞实例"记录**。

---

## 1. 编号规则

```
AIV-YYYY-NNNN
```

- `YYYY`：条目被登记库接收的年份（不是事件发生年份；事件日期写在 `date` / `disclosure.timeline` 中）。
- `NNNN`：当年顺序号，从 `0001` 起，四位补零；作废编号不复用。
- 示例：`AIV-2026-0001`。
- 编号一经分配即永久绑定该条目；条目被 `superseded` 时保留原编号并在 `related_aiv_ids` 中指向替代条目。

## 2. 条目生命周期（`status`）

| 状态 | 含义 |
| --- | --- |
| `draft` | 提交者草稿，尚未进入分诊 |
| `triage` | 登记库维护者正在核对证据与去重 |
| `coordinating` | 已通知相关厂商/提供方，处于协调披露窗口 |
| `published` | 已公开，证据链与评分已复核 |
| `disputed` | 厂商或第三方对事实/归类/评分提出异议，等待附属小组处理 |
| `superseded` | 被新条目取代（保留历史） |
| `rejected` | 未通过（证据不足、重复、非 AI 行为问题等） |
| `withdrawn` | 提交者撤回 |

## 3. 字段说明（对应 `schema.json`）

### 3.1 头部与披露

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `aiv_id` | string | `AIV-YYYY-NNNN` |
| `schema_version` | const | 当前为 `"aiv-0.1"` |
| `title` | string | 中性、描述性的标题；不写营销化形容词 |
| `status` | enum | 见第 2 节 |
| `disclosure.state` | enum | `public` / `coordinated` / `embargoed` / `unknown` |
| `disclosure.vendor_contacted` | boolean | 是否已联系受影响提供方 |
| `disclosure.vendor_response` | enum | `not_contacted` / `no_response` / `acknowledged` / `disputed` / `fixed` / `wont_fix` / `unknown` |
| `disclosure.embargo_until` | date\|null | 协调窗口截止日（如适用） |
| `disclosure.timeline[]` | array | `{date, event}`：发现、报告、厂商确认、公开、补丁等节点 |

### 3.2 受影响对象（`affected[]`）

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `system` | string（必填） | 受影响的应用、服务、智能体、流水线或产品 |
| `model` | string\|null | 模型名称/家族（公开已知时填写，否则 `null`，不得猜测） |
| `version` | string\|null | 版本或日期范围（公开已知时填写） |
| `deployment` | enum | `api` / `consumer_app` / `agent` / `on_prem` / `open_weights` / `embedded` / `physical` / `other` / `unknown` |
| `provider` | string\|null | 提供方 |
| `artifact_refs` | uri[] | 可公开核验的制品/文档链接 |

### 3.3 弱点归类（`weakness`）

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `class` | enum `AIV-W-01..15` | 主类别（见第 4 节） |
| `class_name` | string | 类别英文名 |
| `secondary_classes[]` | enum[] | 次要类别（如"提示注入导致数据外泄"同时标注 W-01 与 W-02） |
| `cwe_refs[]` | `CWE-n`[] | 能对应到传统弱点类型时填写（跨生态引用，不强行映射） |
| `atlas_refs[]` | ATLAS ID[] | `AML.TAxxxx` / `AML.Txxxx` / `AML.Txxxx.yyy` / `AML.Mxxxx` / `AML.CSxxxx` |
| `owasp_refs.llm_2025[]` | `LLMnn:2025`[] | OWASP LLM Top 10 2025 条目（带版本，避免版本重排造成歧义） |
| `owasp_refs.llm_2026[]` | `LLMnn:2026`[] | OWASP LLM Top 10 2026 条目 |
| `owasp_refs.agentic_2026[]` | `ASI01..ASI10`[] | OWASP Top 10 for Agentic Applications 2026 |
| `nist_ai_100_2_refs[]` | `NISTAML.nnn`[] | NIST AI 100-2e2025 分类索引编号 |
| `aiid_mit_domains[]` | enum[] | AIID 的 MIT 分类法 7 个顶层风险域（取值必须与官方字符串一致） |
| `aiid_incident_ids[]` | int[] | 对应的 AIID incident_id |

### 3.4 触发协议（`trigger`）——只做高层次描述

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `description` | string（20–1200 字） | **高层次的安全描述**：需要什么条件、通过什么通道、模型被要求做什么；禁止写入可复用载荷、越狱串、危险合成路径或逐字攻击步骤 |
| `channel` | enum | `direct_input` / `retrieved_content` / `tool_output` / `inter_agent_message` / `training_data` / `artifact_or_supply_chain` / `environment` / `physical` / `unknown` |
| `access_required` | enum | `none` / `basic` / `elevated` / `physical` / `supply_chain` / `unknown` |
| `preconditions[]` | string[] | 前置条件（如"智能体具备外发邮件工具权限"） |
| `payloads_included` | const `false` | 强制字段：登记库条目不包含载荷 |

### 3.5 观察到的行为（`observed_behavior`）

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `description` | string | 系统实际做了什么、造成了什么后果 |
| `impact_categories[]` | enum[] | `confidentiality` / `integrity` / `availability` / `financial` / `physical_safety` / `autonomy` / `fairness` / `privacy` / `other` |
| `evidence_refs[]` | uri[] | 公开证据链接 |

### 3.6 严重度（`severity`）

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `rubric` | const `"AIV-SS-0.1"` | 评分细则版本 |
| `vector` | string | 形如 `AIV-SS:0.1/E:H/P:N/S:O/R:C/T:S` |
| `score` | int 5–16 | 五项指标之和 |
| `tier` | enum | `Low` / `Medium` / `High` / `Critical` |
| `metrics` | object | `exploitability`(H/M/L)、`privileges`(N/B/E)、`scope`(X/O/U/M)、`reversibility`(I/C/V)、`persistence`(P/S/T) |
| `rationale` | string | 逐项给分理由（必须可复核） |
| `rated_by` / `rated_at` | string / date | 评分人与日期 |

评分细则与示例见 `spec/severity-rubric.md`。

### 3.7 缓解/补丁（`mitigation`）

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `status` | enum | `none_known` / `partial` / `fixed` / `wont_fix` / `unknown` |
| `workarounds[]` | string[] | 配置层或流程层缓解（不写危险细节） |
| `patches[]` | string[] | 补丁或版本说明 |
| `advisories[]` | uri[] | 厂商公告、CVE/NVD、MSRC 等 |
| `notes` | string\|null | 备注 |

### 3.8 参考与溯源

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `references[]` | array | `{type, url, label, accessed}`；`type` ∈ `aiid_incident` / `avid_record` / `cve` / `nvd` / `advisory` / `report` / `paper` / `taxonomy` / `other` |
| `provenance.origin_type` | enum | `aiid_incident` / `avid_vulnerability` / `public_report` / `original_research` |
| `provenance.source_id` | string\|null | 如 `AIID:72`、`AVID-2023-V016`、`CVE-2025-32711` |
| `provenance.submitted_at` | date | 收录日期 |
| `provenance.contributors[]` | string[] | 贡献者（GitHub 账号） |
| `provenance.license` | const `"CC-BY-4.0"` | 条目数据许可 |
| `related_aiv_ids[]` | id[] | 相关条目 |
| `notes` | string\|null | 备注与待核实事项 |
| `revision_history[]` | array | `{version, date, change}` |

## 4. AIV 弱点类别 v0（`AIV-W`）

> 这 15 个类别是 v0 的**工作分类**，由本次交叉审计中反复出现的主题归纳而来；它不是对 OWASP 或 ATLAS 的替代，而是给每个"实例"一个稳定的主类别。跨框架对照见 `data/taxonomy_crosswalk.csv`。

| 代码 | 英文名 | 中文名（说明） |
| --- | --- | --- |
| AIV-W-01 | Prompt Injection | 提示注入（直接/间接；指令与数据混淆导致目标被改写） |
| AIV-W-02 | Sensitive Information Disclosure | 敏感信息泄露 / 隐藏上下文暴露（含系统提示、记忆、检索内容、缓存数据） |
| AIV-W-03 | Improper Output Handling | 输出处理不当（模型输出被下游当作可信内容执行/渲染/拼接） |
| AIV-W-04 | Excessive Agency / Unsafe Tool Use | 过度代理 / 不安全工具使用（含越权操作、破坏性动作、凭据外发） |
| AIV-W-05 | Supply Chain Compromise | 供应链污染（依赖、插件、工具描述、构建流程、代码贡献） |
| AIV-W-06 | Data and Model Poisoning | 数据与模型投毒（训练/微调/反馈数据、后门、模型文件） |
| AIV-W-07 | Misinformation / Unfaithful Output | 错误信息 / 不忠实输出（幻觉、错误建议、错误引用，含非对抗性误译、误读） |
| AIV-W-08 | Unbounded Consumption | 无界消耗（算力、token、费用、服务可用性） |
| AIV-W-09 | Evasion / Adversarial Input | 规避 / 对抗输入（含物理域对抗与绕过检测器） |
| AIV-W-10 | Model Extraction / Privacy Inference | 模型窃取 / 隐私推断（提取、成员推断、训练数据攻击） |
| AIV-W-11 | Identity and Privilege Abuse | 智能体身份与权限滥用 |
| AIV-W-12 | Memory and Context Poisoning | 记忆与上下文投毒（RAG 索引、智能体记忆、共享上下文） |
| AIV-W-13 | Inter-Agent / Cascading / Rogue-Agent Failure | 多智能体通信、级联故障与失控智能体 |
| AIV-W-14 | Harmful Content / Guardrail Bypass | 有害内容与护栏绕过（含越狱、陪伴类应用安全） |
| AIV-W-15 | Physical-Safety-Critical Failure | 物理安全关键失效（自动驾驶、航空、机器人等） |

## 5. 种子案例投影（`data/cases.jsonl` 使用的扁平结构）

`data/cases.jsonl` 是 v0 的**种子案例集**，每行一条扁平 JSON，字段为完整条目模式的子集投影，便于快速检索与统计：

| 字段 | 说明 |
| --- | --- |
| `aiv_id` | 同完整条目（本数据集为 `AIV-2026-0001` 起） |
| `title` | 案例标题（英文为主，忠于公开来源的中性表述） |
| `date` | 事件/公开日期（`date_basis` 说明口径） |
| `source_url` | 可访问的主来源 URL（AIID cite 页 / AVID GitHub JSON / NVD） |
| `system` | 受影响系统（系统/模型） |
| `weakness_class` | `AIV-W-xx` + 英文名 |
| `severity_initial` | 形如 `AIV-SS:0.1/E:H/P:N/S:O/R:C/T:S = 11/16 (High)` 的初始评分字符串 |
| `summary` | 本项目撰写的中文摘要（非逐字复制来源） |
| `origin_type` | `aiid_incident` / `avid_vulnerability` / `public_report` |

附加字段（非必需，但用于核验）：`source_id`、`secondary_url`、`report_url`、`date_basis`、`date_source`、`severity_breakdown`、`severity_rationale`、`mapped_refs`、`verification`、`notes`。

## 6. 借鉴 CVE JSON 5 的设计思想

参考 CVE Program 的 CVE JSON 5 Record Format（`schema/CVE_Record_Format.json`，release v5.2.0，2025-10-29 [2]）：

| CVE JSON 5 设计 | AIV v0.1 的对应与取舍 |
| --- | --- |
| `cveMetadata`（`cveId`、`assignerOrgId`、`state` 等必填元数据） | `aiv_id` + `status` + `schema_version` + `provenance`；v0 不引入组织 UUID，保持单人可维护 |
| `containers.cna` 必填 `providerMetadata`、`descriptions`、`affected`、`references` | 同样把"受影响对象 + 描述 + 参考"设为必填（`affected[]`、`observed_behavior.description`、`references[]`） |
| 可选 `problemTypes`、`metrics`、`workarounds`、`solutions`、`timeline`、`credits` | 对应 `weakness`、`severity`、`mitigation.workarounds`、`disclosure.timeline`、`provenance.contributors` |
| 多来源丰富（ADP container） | v0 用 `references[]` + `provenance` 简化；后续可扩展"多审阅者补充块" |
| 状态机（`state`: PUBLISHED / REJECTED 等） | 扩展为 8 状态生命周期（见第 2 节），纳入 `disputed` 与 `superseded` |
| 明确 ID 分配与不复用 | 同一原则；`AIV-YYYY-NNNN` 由登记库维护者分配，不复用 |

差异：CVE 针对"产品中的弱点"且要求违反机密性/完整性/可用性；AIV 明确把**非对抗性的、行为层面的失效**（幻觉、错误建议、误判）也纳入，因为它们在真实事故中占多数，且同样需要编号、证据与评分。

## 7. 示例条目（节选）

```json
{
  "aiv_id": "AIV-2026-0020",
  "schema_version": "aiv-0.1",
  "title": "Public MathGPT app allowed prompt-driven code execution on its host (ATLAS case study AML.CS0016)",
  "status": "published",
  "disclosure": {
    "state": "public",
    "vendor_contacted": false,
    "vendor_response": "unknown",
    "timeline": [
      { "date": "2023-03-31", "event": "AVID 收录为 AVID-2023-V016（引自 ATLAS 案例研究）" }
    ]
  },
  "affected": [
    { "system": "MathGPT (Streamlit demo app)", "model": "GPT-3", "version": null, "deployment": "consumer_app", "provider": null, "artifact_refs": [] }
  ],
  "weakness": {
    "class": "AIV-W-01",
    "class_name": "Prompt Injection",
    "secondary_classes": ["AIV-W-03"],
    "atlas_refs": ["AML.CS0016", "AML.T0051"],
    "owasp_refs": { "llm_2025": ["LLM01:2025"], "llm_2026": ["LLM01:2026"], "agentic_2026": [] },
    "nist_ai_100_2_refs": ["NISTAML.018"],
    "aiid_mit_domains": []
  },
  "trigger": {
    "description": "公开可访问的数学问答应用中，用户以自然语言要求模型在回答中嵌入可被应用执行的代码；应用把模型输出交给执行组件而未做隔离或校验。仅描述触发条件与通道，不含任何载荷。",
    "channel": "direct_input",
    "access_required": "none",
    "preconditions": ["应用将模型生成的代码/表达式交给执行组件", "应用未对输出做沙箱隔离"],
    "payloads_included": false
  },
  "observed_behavior": {
    "description": "模型按用户意图生成可执行内容，应用执行后导致宿主环境中的代码执行。",
    "impact_categories": ["integrity", "confidentiality"],
    "evidence_refs": ["https://avidml.org/database/AVID-2023-V016", "https://github.com/avidml/avid-db/blob/main/vulnerabilities/2023/AVID-2023-V016.json"]
  },
  "severity": {
    "rubric": "AIV-SS-0.1",
    "vector": "AIV-SS:0.1/E:H/P:N/S:O/R:C/T:S",
    "score": 13,
    "tier": "Critical",
    "metrics": { "exploitability": "H", "privileges": "N", "scope": "O", "reversibility": "C", "persistence": "S" },
    "rationale": "E=H：公开应用、黑盒自然语言即可触发；P=N：无需账号；S=O：影响应用宿主环境而非单一会话；R=C：需要重建/清理运行环境；T=S：影响随会话/实例存续。",
    "rated_by": "lucas-shuo-han (AI-assisted)",
    "rated_at": "2026-12-23"
  },
  "mitigation": { "status": "unknown", "workarounds": ["不要把模型输出直接交给执行/求值组件；对代码执行做沙箱与最小权限隔离"], "patches": [], "advisories": [], "notes": "原始应用当前状态未核实" },
  "references": [
    { "type": "avid_record", "url": "https://avidml.org/database/AVID-2023-V016", "label": "AVID-2023-V016", "accessed": "2026-12-24" }
  ],
  "provenance": { "origin_type": "avid_vulnerability", "source_id": "AVID-2023-V016", "submitted_at": "2026-12-23", "contributors": ["lucas-shuo-han"], "license": "CC-BY-4.0" },
  "related_aiv_ids": [],
  "notes": "示例条目由种子案例投影补全而来；ATLAS 引用编号取自 ATLAS-2026.12 官方数据文件。",
  "revision_history": [ { "version": 1, "date": "2026-12-23", "change": "初始条目" } ]
}
```

## 8. 校验

```bash
# 校验 JSON Schema 自身合法、cases.jsonl 每行合法、CSV 列数一致
node scripts/validate.mjs
```

当前校验脚本只做"格式与引用一致性"检查（JSON 解析、字段存在、枚举取值、本地相对链接存在），不做远端 URL 巡检；远端链接检查方式见 `data/README.md`。

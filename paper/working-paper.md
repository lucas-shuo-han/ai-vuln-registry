# 模型行为漏洞需要自己的 CVE 生态吗？
## ——AI 漏洞登记（AIV）的交叉审计与 v0 规范提案

### Do Model-Behavior Flaws Need Their Own CVE Ecosystem?
### A Cross-Audit of AI Safety Taxonomies and a v0 Specification Proposal for an AI Vulnerability (AIV) Registry

**作者**：lucas-shuo-han（GitHub）
**版本**：v0 working draft（2026-12-23）
**性质**：公开研究工作草稿，**未经同行评审**；由 AI 辅助起草，事实与数字均标注来源，未核实处已明示。

---

## 摘要

网络安全之所以能形成万亿级规模的"信任市场"，很大程度上依赖一套共同语言：**CVE** 给每个具体漏洞一个唯一编号，**CWE** 给弱点类型一个可复用的分类，**CVSS** 给严重度一个可比较的分数 [1][3][5]。AI 安全领域并不缺分类法与事故记录：AI Incident Database（AIID）、AI Vulnerability Database（AVID）、MITRE ATLAS、OWASP LLM Top 10（2025/2026）、OWASP Top 10 for Agentic Applications 2026、NIST AI 100-2e2025 等都在快速迭代，Red Hat 甚至提出了 CFE（common flaws and exposure）编号的设想，而 NVIDIA 则明确反对把 CVE 直接发给模型权重 [11][12][17][18][19][21][22][23]。但这些碎片之间缺少一个统一的、可复现的、可打分且可持续的**"模型行为漏洞实例"**条目体系。

本文做一个诚实的 v0：第一，基于 2026-12-23/24 实际抓取的公开数据，对上述框架做维度对照与覆盖矩阵审计；第二，提出一套 AIV（AI Vulnerability，拟 `AIV-YYYY-NNNN`）条目规范草案与严重度 rubric（AIV-SS-0.1）；第三，给出 36 条真实、可访问、逐条记录来源的种子案例与 29 行跨框架对照表。审计发现五个结构性缺口：（1）现有数据库与清单都在"类型/趋势"层，缺少"实例/条目"层；（2）严重度没有面向"行为失效 + 非对抗性伤害"的评分语言；（3）缺少面向模型行为问题的披露与协调流程；（4）清单编号在版本间重排（OWASP LLM Top 10 2026 版中仅 LLM01、LLM02 保持原编号与原名称）；（5）各框架覆盖不对称——OWASP Agentic 独有的 ASI07/ASI08/ASI10 三个类目在其余四个框架中无直接对应。AIV v0 不是要取代任何现有项目，而是提出一块缺失的拼图及其治理流程，供社区批评、修订或否决。

**关键词**：AI 安全；漏洞登记；CVE；CWE；CVSS；AIID；AVID；MITRE ATLAS；OWASP；NIST AI 100-2；严重度评分；披露治理

---

## 1. 引言

当一个软件漏洞被发现时，安全工程师有一套成熟动作：分配 CVE 编号、映射 CWE 类型、给出 CVSS 向量、按协调披露流程通知厂商、在公告与工单中互相引用 [1][2][3][5]。这套动作之所以有效，不是因为任何一个编号"权威"，而是因为**所有人都能用同一套标识去指称同一件事**：采购可以用它写合同，运维可以用它排补丁，保险可以用它定价，研究者可以用它做统计。

面对 AI 系统，同样的需求已经出现，但答案分裂成了好几套。一个"聊天机器人给出了错误承诺"或"编程智能体删除了生产数据库"的事件，应当记录在哪里？AIID 会把它收为一条 incident [12]；AVID 可能把它收为一条 vulnerability 或 report [16]；ATLAS 可能把它映射到一个案例研究或技术 [11]；OWASP 的清单把它归入某一个 LLM 或 Agentic 风险项 [18][19][21]。每一套都有自己的用途，但没有任何一套给这个**具体实例**一个跨生态可引用的编号、一个面向"模型行为"的严重度评分、以及一个"是否已联系厂商、是否已修复、是否被质疑"的披露状态字段。

与此同时，行业对"要不要给 AI 发 CVE"本身也有分歧。NVIDIA 在 2025-09-26 的技术博客中明确主张："In most cases, assigning a CVE to an individual model is the wrong scope. The real vulnerabilities sit in the frameworks and applications that load and use those weights."，并给出唯一的窄例外——在权重文件中植入可复现后门的故意投毒 [23]。Red Hat 则在 2025-01-27 的博客中提出，应扩展生态，设立"a centralized, neutral coordinated hazard disclosure and exposure committee and a common flaws and exposure (CFE) number" [22]。两者看似对立，实则指向同一个空位：**行为层面的、非传统软件缺陷的 AI 失效，需要一个既不混淆于 CVE、又能被复现和治理的登记对象。**

本文的贡献是：

1. **一次基于真实数据的交叉审计**：抓取并统计 AIID 快照、AVID 仓库、ATLAS 2026.12 数据文件、OWASP 2025/2026 清单与 NIST AI 100-2e2025 分类索引，给出维度对照、覆盖矩阵与规模/活跃度对比（第 3–4 节）。
2. **一套 v0 规范提案**：AIV 条目 schema（`spec/schema.md`、`spec/schema.json`）、编号与生命周期、严重度 rubric（`spec/severity-rubric.md`）、披露与治理流程（第 5 节）。
3. **两个可核验的数据产物**：36 条种子案例（`data/cases.jsonl`）与 29 行分类法对照表（`data/taxonomy_crosswalk.csv`），每条均可回溯到公开 URL。

本文明确不做的事：不发布任何可操作的危险内容或可复用越狱串；不对任何厂商作合规判断；不声称 AIV 是标准。

---

## 2. 背景：CVE / CWE / CVSS 作为"信任基础设施"

### 2.1 CVE：给每个漏洞一个唯一编号

CVE Program 的使命是 "identify, define, and catalog publicly disclosed cybersecurity vulnerabilities" [1]。CVE 编号由遍布全球的 CNA（CVE Numbering Authorities）分配，编号一经发布即成为跨厂商、跨工具的公共指称。为支撑机器可读与多方丰富，CVE Program 维护 CVE JSON 5 Record Format：截至 2026-12-24 抓取，最新 release 为 `v5.2.0`（发布于 2025-10-29）[2]。其记录结构把"元数据"与"内容容器"分开：`cveMetadata` 必填 `cveId`、`assignerOrgId`、`state`；`containers.cna` 必填 `providerMetadata`、`descriptions`、`affected`、`references`，并可选 `problemTypes`、`metrics`、`references`、`workarounds`、`solutions`、`exploits`、`timeline`、`credits`、`tags`、`taxonomyMappings` 等 [2]。

这套设计的要点不是字段本身，而是三条制度：**唯一且不复用的编号、可被多方引用的公开记录、区分"元数据/描述/参考/评分"的结构化分层**。AIV v0 直接借用这三点（见 5.3 与 5.6 节）。

### 2.2 CWE：给弱点类型一个可复用的分类

CWE 是 "a community-developed list of common software and hardware weaknesses"，CWE List 每年更新 3–4 次 [3]。截至 2026-12-24 抓取，CWE List 为 Version 5.1，页面显示 "Total Weaknesses: 957"，并提供面向软件开发生命周期视图、硬件设计视图、研究概念视图，以及包括 "Weaknesses Related to AI/ML Products" 与 "CWE Top 25 (2026)" 在内的多个外部映射与榜单 [4]。

CWE 的意义在于**把"实例"抽象为"类型"**：CVE-xxx 对应若干 CWE 类型，修复经验可以跨项目复用。值得注意的是，CWE 已经出现面向 AI/ML 产品的弱点视图 [4]，说明"AI 弱点"并非无法纳入传统弱点分类；但 CWE 的条目是"代码/架构层弱点类型"，不负责记录"某个已部署模型/智能体在某个版本上表现出的具体行为失效实例"。

### 2.3 CVSS：给严重度一个可比较的分数

CVSS 由 FIRST.Org, Inc. 拥有和管理，用于 "capture the principal characteristics of a vulnerability and produce a numerical score reflecting its severity"，并翻译为 low / medium / high / critical 的定性等级以支持优先级排序 [5]。CVSS v4.0 于 2023 年 11 月首次发布，当前规范文档版本 v1.2，包含四个指标组：Base、Threat、Environmental、Supplemental；Base 分数范围 0–10 [5][6]。

CVSS 的成功来自**向量字符串（vector string）**：一个分数背后有逐项可复核的取值（例如 `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N` → 9.3，见 4.4 节的 CVE-2025-32711 [24]）。这使"为什么是 9.3 而不是 5.0"可被讨论、复评与校准。AIV-SS rubric 沿用向量字符串思路，但替换指标（见 5.4 节）。

### 2.4 为什么"信任市场"依赖共同语言

把三者放在一起看：CVE 解决"指称同一实例"，CWE 解决"指称同一类型"，CVSS 解决"比较同一严重度"。它们共同支撑了漏洞公告、补丁管理、保险精算、合规审计、学术统计等下游市场 [1][3][5]。AI 安全领域当前的状态是：**类型层与趋势层很丰富，实例层与严重度层稀疏**——这正是第 4 节要量化的判断。

---

## 3. 相关工作盘点

> 本节所有数字均来自 2026-12-23/24 的实际抓取或官方快照的脚本统计，来源编号对应 `sources.md`。

### 3.1 AI Incident Database（AIID）

AIID 由 Responsible AI Collaborative 运营，用于索引 "the collective history of harms or near harms realized in the real world by the deployment of artificial intelligence systems" [12]。其数据工具的核心是**每周全量快照**（JSON / MongoDB archive / CSV），2026-12-24 抓取时下载页显示最新快照为 `2026-12-21 10:06 AM · 170.32 MB · backup-20261221100610.tar.bz2`，页面上一年前（2025-12-22）的快照为 92.12 MB [13]。

对 **2026-12-21 快照**的脚本统计（`sources.md` [13][14]）：

| 指标 | 数值 |
| --- | --- |
| incidents（`aiidprod/incidents.bson`） | **1,899** 条，`incident_id` 范围 1–1910（11 个编号缺失，不连续） |
| reports（`reports.csv`） | **7,798** 行；最大 `report_number` 8,768 |
| 去重报道来源域名 | **2,478** 个 |
| 报道发布日期范围 | 2003-08-28 至 2026-12-16 |
| 报道发表年份（近四年） | 2023: 1,033；2024: 1,135；2025: 1,565；2026: 1,591 |
| MIT 分类法（`classifications_MIT.csv`） | 1,899 条记录 / 1,899 个事件，7 个顶层风险域 |
| CSETv1 分类法 | 214 条记录 / 214 个事件 |
| GMF 分类法 | 326 条记录 / 326 个事件 |

MIT 分类法的 7 个顶层风险域及计数（合计 1,899）："4. Malicious Actors & Misuse" 721、"7. AI system safety, failures, and limitations" 424、"1. Discrimination and Toxicity" 295、"3. Misinformation" 183、"2. Privacy & Security" 129、"5. Human-Computer Interaction" 79、"6. Socioeconomic & Environmental Harms" 68 [14]。

**评价**：AIID 是当前规模最大、更新最规律（周级快照）、条目最贴近"真实事故"的公开资源。它的强项是**事件记录 + 多分类法标注 + 原始报道链接**；它不提供（也不声称提供）面向漏洞管理的严重度评分、协调披露状态或修复跟踪。其 GraphQL API 对非授权来源返回 `Forbidden - Invalid origin`，本次审计改用官方公开快照 [13]。

### 3.2 AI Vulnerability Database（AVID）

AVID 自述为 "Open database of failures in general-purpose AI systems"，并由 AI Risk and Vulnerability Alliance 运营 [16]。其文档说明 AVID 当前 taxonomy 含两个视图：Effect (SEP) View（Security / Ethics / Performance 三个顶层域）与 Lifecycle View（L01 Business Understanding → L06 Deployment 六个阶段），并明确类比 MITRE ATT&CK 与 MITRE ATLAS [16]。

对 `avidml/avid-db` 仓库 main 分支（2026-12-24 下载 zip）的脚本统计（`sources.md` [17]）：

| 指标 | 数值 |
| --- | --- |
| `vulnerabilities/` 记录 | **40** 条（2022 年 13、2023 年 27） |
| 其中按 `classof` | AIID Incident 18、ATLAS Case Study 16、LLM Evaluation 6 |
| `reports/`（不含 `reports/review/`） | **1,745** 条 |
| 其中按年份 | 2022: 5；2023: 3；2025: 25；2026: **1,712** |
| 其中按 `classof` | CVE Entry **1,098**、LLM Evaluation 550、Third-party Report 96、(空) 1 |
| 仓库最近提交（GitHub API） | 2026-03-26T16:07:05Z（"version of litellm cve"） |

**评价**：AVID 的概念设计与 AIV 最接近——它同时有 vulnerability 与 report 两种记录、有 SEP + 生命周期两维分类法、并从 2026 年起大规模把 CVE 记录转写为 AI 供应链相关的 report（1,098 条 CVE Entry）[17]。但数据呈现出明显的"头部集中"：`vulnerabilities/` 仅 40 条且停在 2023 年，2026 年的 1,712 条 report 以自动转写的 CVE Entry 与 LLM 评测记录为主；最近一次提交为 2026-03-26，说明该仓库此后未再更新（截至 2026-12-24）。AVID 的条目页在 2026-12-24 仍可访问（如 AVID-2023-V016 返回 HTTP 200），但 AVID-2023-V028 的条目页返回 404 [17]。

### 3.3 MITRE ATLAS

ATLAS（Adversarial Threat Landscape for Artificial-Intelligence Systems）以 ATT&CK 风格组织针对 AI 系统的对抗性战术与技术。本次审计直接解析其官方数据仓库的 `ATLAS-2026.12.yaml`（`version: '2026.12'`，`modified-date: '2026-12-23'`，`created-date: '2020-10-23'`）[11]：

| 指标 | 数值（脚本统计） |
| --- | --- |
| 顶层战术（tactics） | **17**（AML.TA0000–AML.TA0016） |
| 技术（techniques） | **141** |
| 子技术（sub-techniques） | **99** |
| 缓解措施（mitigations） | **44** |
| 案例研究（case studies） | **85** |

17 个战术为：AI Model Access、AI Attack Adaptation、Reconnaissance、Resource Development、Initial Access、Execution、Persistence、Stealth、Discovery、Collection、Exfiltration、Impact、Privilege Escalation、Credential Access、Command and Control、Lateral Movement、Defense Impairment [11]。其中与 LLM/智能体直接相关的技术包括 `AML.T0051 LLM Prompt Injection`、`AML.T0054 LLM Jailbreak`、`AML.T0053 AI Agent Tool Invocation`、`AML.T0069 Discover LLM System Information`、`AML.T0070 RAG Poisoning`、`AML.T0080 AI Agent Context Poisoning`、`AML.T0109 AI Supply Chain Rug Pull`、`AML.T0110 AI Agent Tool Poisoning`、`AML.T0101 Data Destruction via AI Agent Tool Invocation` 等 [11]。

**评价**：ATLAS 是覆盖最完整的**对抗性威胁**框架，且已有 85 个真实案例研究。它的边界也很清楚：它描述"对手如何攻击"，不收录非对抗性的幻觉、错误建议、误判等失效，也不提供实例级编号与严重度评分。其官网详情页在 2026-12-24 对脚本抓取返回 404（疑为前端路由），故本文所有 ATLAS 引用均以官方数据文件为准 [11]。

### 3.4 OWASP Top 10 for LLM Applications（2025 与 2026）

OWASP GenAI Security Project 的 LLM Top 10 是业界最常被引用的 LLM 应用风险清单。本次抓取同时确认了 **2025 版**与 **2026 版**两个官方页面 [18][19]。2026 版新闻稿页面日期为 2026-09-01，稿件标注 "WILMINGTON, Del. — Sept. 2, 2026"，并称 2026 版 "surpassed 10,000 downloads within its first 48 hours"，项目社区成员超过 30,000 [20]。

| 2025 版编号与名称 [18] | 2026 版编号与名称 [19] |
| --- | --- |
| LLM01:2025 Prompt Injection | LLM01:2026 Prompt Injection |
| LLM02:2025 Sensitive Information Disclosure | LLM02:2026 Sensitive Information Disclosure |
| LLM03:2025 Supply Chain | LLM04:2026 Supply Chain |
| LLM04:2025 Data and Model Poisoning | LLM05:2026 Data and Model Poisoning |
| LLM05:2025 Improper Output Handling | LLM10:2026 Improper Output Handling |
| LLM06:2025 Excessive Agency | LLM03:2026 Excessive Agency |
| LLM07:2025 System Prompt Leakage | LLM08:2026 Hidden Context Exposure |
| LLM08:2025 Vector and Embedding Weaknesses | LLM09:2026 Vector and Embedding Weaknesses |
| LLM09:2025 Misinformation | LLM07:2026 Misinformation |
| LLM10:2025 Unbounded Consumption | LLM06:2026 Unbounded Consumption |

（上表左右两列均为官方页面名称；"哪一行对应哪一行"是作者按名称做的配对，其中 LLM07:2025 → LLM08:2026 由名称变更而来，是否为同一类目的扩展属于分析者判断。）

**评价**：两版对比给出一个被低估的审计发现：**10 个条目中只有 LLM01 与 LLM02 同时保持了编号与名称**；其余 8 个条目要么换号（如 Excessive Agency 从 LLM06 升到 LLM03，Improper Output Handling 从 LLM05 降到 LLM10），要么改名（System Prompt Leakage → Hidden Context Exposure）[18][19]。对一份被大量报告、工单与审计证据引用的清单，这意味着"不写版本的 LLM06"在 2025 与 2026 语境下指代不同风险——这正是 AIV 在引用外部框架时强制携带版本号（`LLM06:2025` / `LLM03:2026`）的原因（见 `spec/schema.json` 的 `owasp_refs`）。

### 3.5 OWASP Top 10 for Agentic Applications 2026

2026 版智能体清单由 OWASP GenAI Security Project 于 2025-12-09 发布（资源页显示日期 "December 9, 2025"），自述为 "a globally peer-reviewed framework … developed through extensive collaboration with more than 100 industry experts, researchers, and practitioners" [21]。十项为 [21]：

ASI01 Agent Goal Hijack；ASI02 Tool Misuse and Exploitation；ASI03 Identity and Privilege Abuse；ASI04 Agentic Supply Chain Vulnerabilities；ASI05 Unexpected Code Execution (RCE)；ASI06 Memory & Context Poisoning；ASI07 Insecure Inter-Agent Communication；ASI08 Cascading Failures；ASI09 Human-Agent Trust Exploitation；ASI10 Rogue Agents。

**评价**：Agentic 清单把风险面从"模型输出"扩展到"智能体行动"，其类目（尤其 ASI06–ASI10）与 LLM 清单并不重叠。第 4 节将显示：ASI07、ASI08、ASI10 这三个类目在 ATLAS、OWASP LLM 2025/2026、NIST AI 100-2e2025 与 AIID MIT 分类法中均无直接对应——它们目前只存在于这一份清单。

### 3.6 NIST AI 100-2e2025

NIST AI 100-2e2025《Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations》于 2025 年 3 月发布，作者来自 NIST、Northeastern University、Cisco、U.K. AI Security Institute 与 U.S. AI Safety Institute [7]。报告同时给出 Predictive AI 与 Generative AI 两套分类，并在附录提供带编号的 "Predictive AI and Generative AI Taxonomy Index"：顶层按攻击者目标分为 Availability Violations（`NISTAML.01`）、Integrity Violations（`NISTAML.02`）、Privacy Compromises（`NISTAML.03`）、Misuse Violations（`NISTAML.04`）、Supply Chain Attacks（`NISTAML.05`），下含 `NISTAML.013` Data Poisoning、`NISTAML.015` Indirect Prompt Injection、`NISTAML.018` Prompt Injection、`NISTAML.022` Evasion、`NISTAML.027` Misaligned Outputs、`NISTAML.031` Model Extraction、`NISTAML.035` Prompt Extraction、`NISTAML.036` Leaking information from user interactions、`NISTAML.037` Training Data Attacks、`NISTAML.038` Data Extraction、`NISTAML.039` Compromising connected resources 等；第 3.5 节为 "Security of Agents" [7]。

**评价**：AI 100-2e2025 是**术语最严谨、编号最细**的对抗性 ML 分类，且已包含 Generative AI 与 Agents 章节。但和 ATLAS 一样，它面向"对抗性攻击"，不提供实例登记、严重度评分或披露流程；它适合作为 AIV 的 `nist_ai_100_2_refs` 引用源，而不是替代品。

### 3.7 NIST AI RMF 1.0 与 NIST AI 600-1

NIST 的 AI Risk Management Framework（AI RMF 1.0）于 "early 2023" 发布，是自愿性风险管理指南 [8]；面向生成式 AI 的配套 Profile——NIST AI 600-1——页面显示创建于 2024-07-26 [9]。两者面向**组织治理流程**（如何把风险管理嵌入设计、开发、使用与评估），不提供漏洞条目或评分；它们更适合作为 AIV 的下游消费者（组织用 AIV 数据填充风险登记册）。

### 3.8 ISO/IEC 42001:2023

ISO/IEC 42001:2023 是人工智能管理体系（AIMS）标准，可被第三方认证。**本次对 iso.org 官方页面的抓取返回 HTTP 403（Cloudflare 拦截），未能直接核对标准正文或官方摘要**；"2023 年 12 月发布"等细节来自搜索索引与第三方页面 [10]。因此本文只确认"存在这样一个可认证的 AI 管理体系标准"这一层面的事实，具体条款与发布日期标注为**待核实** [10]。与 AI RMF 类似，它属于治理层标准，不提供漏洞实例登记。

### 3.9 Red Hat 的 CFE 提案

Red Hat 在 2025-01-27 的博客《Building trust: Foundations of security, safety and transparency in AI》（作者 Emily Fox、Huzaifa Sidhpurwala、Huamin Chen、Mark Bestavros、Garth Mollett）中指出：传统的漏洞披露流程在 AI 系统上面临两个挑战——ML 模型问题必须满足统计有效性阈值；可信度与偏见相关担忧常超出安全漏洞的公认定义。作者因此提议："expanding the ecosystem with a centralized, neutral coordinated hazard disclosure and exposure committee and a common flaws and exposure (CFE) number"，并说明：发现者应与模型提供商协调分诊，确认属于安全隐患后由委员会分配 CFE 编号；模型制造商与经销商也可申请 CFE 编号；该委员会是 CFE 编号的保管人；另设附属小组处理有争议的安全隐患 [22]。

**评价**：CFE 与 AIV 的问题意识几乎相同（实例级编号 + 中立协调机构 + 争议处理）。两点必须如实说明：（1）英文原文把 CFE 展开为 "common flaws and exposure (CFE)"，中文版译为"共同缺陷和暴露（CFE）"；部分二手资料写作 "Common Failure Enumeration"，未在 Red Hat 原文中得到印证 [22]。（2）**截至 2026-12-24 的检索，未发现公开可访问的 CFE 注册库或正式 CFE 项目页面**，CFE 是否已落地为可运行项目**待核实**。本文的 AIV v0 因此可以被视为对 CFE 思路的一次可执行化尝试：用公开仓库、机器可读 schema 与可复算的 rubric 先跑一个最小原型。

### 3.10 NVIDIA 的立场：CVE 属于框架与应用，而非模型

NVIDIA 在 2025-09-26 的技术博客《Why CVEs Belong in Frameworks and Apps, Not AI Models》（作者 Rich Harang、Joseph Lucas、Erick Galinkin）中给出的论证可概括为三点 [23]：

1. **范围错位**："In most cases, assigning a CVE to an individual model is the wrong scope. The real vulnerabilities sit in the frameworks and applications that load and use those weights." 模型的统计行为（记忆、偏见、对抗脆弱性）是机器学习系统的固有属性，不是特定权重文件中的离散漏洞；
2. **可利用弱点在周边代码**：会话管理、数据处理、序列化格式、访问控制等"surrounding code"才是 CVE 意义上的漏洞所在（例如 pickle 反序列化导致 RCE、lambda 层载荷）；
3. **唯一窄例外**：在特定权重文件中植入可复现后门的故意训练数据投毒，"represents the one narrow case where a CVE may have value"，但供应链完整性机制往往更有效 [23]。

**评价**：NVIDIA 的立场对 AIV 设计构成直接约束：如果 AIV 把自己包装成"给模型发 CVE"，就会落入 NVIDIA 批评的陷阱。本文接受的边界是：**AIV 不是 CVE 的替代或扩展**，它登记的是"在具体部署/系统语境中被观察到的行为失效实例"，`affected` 字段必须写系统与部署方式，`model` 未知即 `null`；对纯权重后门类问题，AIV 只做引用（如指向 CVE/ATLAS/供应链公告），不另发"模型 CVE"（见 5.6 节）。

---

## 4. 交叉审计：维度、覆盖与活跃度

### 4.1 方法

- **时间**：2026-12-23（本地，UTC−8）/ 2026-12-24（UTC）。
- **对象**：AIID 2026-12-21 快照（下载并解包，170,315,619 字节）；AVID `avid-db` main 分支 zip；ATLAS `ATLAS-2026.12.yaml`；OWASP 三个清单页与新闻稿；NIST AI 100-2e2025 PDF（pdftotext 提取）；Red Hat 与 NVIDIA 博客；NVD API（CVE-2025-32711）。
- **对照表**（`data/taxonomy_crosswalk.csv`）：29 行、20 列，覆盖 ATLAS 17 个战术（100%）、OWASP LLM 2025 全部 10 条、OWASP LLM 2026 全部 10 条、OWASP Agentic 2026 全部 10 条、NIST AI 100-2e2025 索引 19 个编号、AIID MIT 分类法 5 个风险域（7 个中的 5 个）。所有框架条目的编号与名称均逐条在官方页面/数据文件中核对；"对应关系"是作者判断，`mapping_confidence` 标注为 `direct`（4 行）或 `analyst`（25 行）。
- **可复核性**：对照表每行带 6 个来源 URL 列（ATLAS、OWASP LLM 2025、OWASP LLM 2026、Agentic、NIST、AIID），仅在该框架有对应条目时填入。

### 4.2 维度对照

把六个框架放在同一张"审计维度"表上，可以看到它们根本不是同一种东西（因此互相替代的讨论没有意义）：

| 维度 | AIID | AVID | MITRE ATLAS | OWASP LLM Top 10 | OWASP Agentic 2026 | NIST AI 100-2e2025 |
| --- | --- | --- | --- | --- | --- | --- |
| 记录对象 | 真实事件（incident）+ 报道 | vulnerability / report | 对抗性战术、技术、案例研究 | 风险类目（Top 10） | 风险类目（Top 10） | 术语与分类（对抗性 ML） |
| 编号粒度 | `incident_id`（1–1910，不连续） | `AVID-YYYY-Vnnn` / `AVID-YYYY-Rnnnn` | `AML.TA/T/M/CS` | `LLMnn:YYYY` | `ASI01–ASI10` | `NISTAML.nnn` |
| 主分类维度 | 伤害类型（MIT 7 域等 3+ 套分类法） | SEP 效果 3 域 + 生命周期 6 阶段 | 17 战术 × 141 技术 | 10 个应用风险 | 10 个智能体风险 | 攻击者目标 5 类 × 细分 |
| 是否含非对抗性失效 | 是 | 是 | 否 | 是 | 部分 | 否（以对抗性为主） |
| 严重度评分 | 无 | 报告中可含 CVSS（转写 CVE 时） | 无 | 无 | 无 | 无 |
| 披露/修复状态 | 无 | 无 | 部分（案例描述） | 无 | 无 | 无（缓解措施） |
| 版本化 | 快照日期 | 记录 `data_version`（0.2/0.3.3） | 版本 `2026.12` | 年份标签（2025/2026） | 年份（2026） | 版本 `e2025` |
| 规模（本次抓取） | 1,899 incidents / 7,798 reports | 40 vulnerabilities / 1,745 reports | 17/141/99/44/85 | 10 × 2 版 | 10 | 1 份报告（含索引） |

### 4.3 覆盖矩阵

以 AIV 对照表的 29 个主题为行、六个框架为列，统计"该框架在多少行中有（直接或部分）对应条目"以及"各框架自身条目的被覆盖数"：

| 框架 | 有对应的对照表行数（/29） | 框架条目被覆盖数 | 说明 |
| --- | --- | --- | --- |
| MITRE ATLAS | 24 | 17 / 17 战术（另引用 30+ 技术编号） | 覆盖攻击全链条（含侦察、资源准备、C2、横向移动），但不含非对抗性失效 |
| OWASP LLM 2025 | 16 | 10 / 10 条目 | 每个条目至少映射到 1 行；LLM06 Excessive Agency 映射最多（3 行） |
| OWASP LLM 2026 | 16 | 10 / 10 条目 | 同上；LLM03:2026 Excessive Agency 映射最多（3 行） |
| OWASP Agentic 2026 | 17 | 10 / 10 条目 | 含 3 行（CW-16/17/18：ASI07、ASI08、ASI10）**仅**该框架有对应 |
| NIST AI 100-2e2025 | 18 | 19 个索引编号 | 覆盖 Evasion、Poisoning、Prompt Injection、Prompt Extraction、Model Extraction、Data Extraction、Supply Chain、Availability 等 |
| AIID MIT 分类法 | 12 | 5 / 7 风险域 | 未触及 "1. Discrimination and Toxicity" 与 "6. Socioeconomic & Environmental Harms"——这两域是非安全类的伤害类型，与"漏洞"视角天然错位 |

同时，**没有一行**在六个框架中都有对应；`mapping_confidence` 为 `direct` 的只有 4 行（提示注入、供应链、数据与模型投毒、规避/对抗输入）。这说明：跨框架的"对齐"目前主要靠分析者的语义判断，而不是官方对照。

三个"仅 OWASP Agentic 独有"的主题是：

1. **CW-16 Insecure inter-agent communication**（ASI07）：ATLAS 的 `AML.T0118 Autonomous AI Agent Communication` 描述的是自主智能体之间交换运行信息，并非同一分类；
2. **CW-17 Cascading failures**（ASI08）：其余框架无同名或直接对应类目；
3. **CW-18 Rogue agents**（ASI10）：ATLAS 的 `AML.T0103 Deploy AI Agent` 描述的是对手部署智能体，不等同于"失控智能体"。

反向看，ATLAS 独有的主题是攻击前阶段与对抗技术：侦察（TA0002）、资源准备/攻击适配（TA0003/TA0001）、命令与控制（TA0014，含 T0108 AI Agent 等 6 个技术）、横向移动（TA0015）、模型访问与制品篡改（TA0000）等，这些在 OWASP 清单与 NIST 索引中基本没有对应。

### 4.4 数据库规模与活跃度对比

| 对比项 | AIID | AVID | MITRE ATLAS |
| --- | --- | --- | --- |
| 规模 | 1,899 incidents；7,798 reports；2,478 个来源域名 | 40 vulnerabilities；1,745 reports（其中 CVE Entry 1,098） | 17 战术；141 技术；99 子技术；44 缓解；85 案例研究 |
| 更新方式 | 每周全量快照（页面自述 "Weekly point-in-time dumps"）[13] | GitHub 仓库提交 | GitHub 数据仓库发布带版本的数据文件（`2026.12`，`modified-date: 2026-12-23`）[11] |
| 最近活动证据 | 最新快照 2026-12-21；快照体积从 2025-12-22 的 92.12 MB 增至 2026-12-21 的 170.32 MB | 最近提交 2026-03-26 | 数据文件修改日期 2026-12-23 |
| 数据获取方式 | 公开快照下载；GraphQL API 仅限授权域名 | 公开 GitHub 仓库；avidml.org 条目页 | 公开 GitHub 数据仓库；官网前端渲染 |
| 非对抗性失效的线索 | MIT 分类中 "4. Malicious Actors & Misuse" 721 / 1,899（38.0%）；其余 62% 分布在其他 6 个域 [14] | vulnerabilities 40 条中 18 条来自 AIID、16 条来自 ATLAS、6 条为 LLM Evaluation [17] | 框架本身只收对抗性内容 |

这张表最重要的信息不是谁大谁小，而是**分工**：AIID 在做"事件广度"，AVID 在做"评测 + CVE 转写"，ATLAS 在做"对抗战术知识库"，三者的活跃节奏、数据模型与目标用户都不同；没有任何一家在做"实例级、带分数、带披露状态、跨框架引用"的条目登记。

### 4.5 审计发现：五个结构性缺口

**缺口 1：有类型，没实例。** OWASP 的 `LLM01:2025` 是一个类目，ATLAS 的 `AML.T0051` 是一个技术，NIST 的 `NISTAML.018` 是一个分类编号；而"某公司某聊天机器人在 2024 年被裁定需为错误票价信息负责"（AIID Incident 639 / 本数据集 AIV-2026-0007）是一个实例。现有框架里只有 AIID 与 AVID 提供实例级记录，但 AIID 的记录单位是"事件"而非"可修复的漏洞"，AVID 的 vulnerability 记录停在 40 条 [13][17]。

**缺口 2：严重度语言缺位。** 六个框架里没有一个提供面向"行为失效 + 非对抗性伤害"的严重度评分。唯一可借用的 CVSS 明确以"产品缺陷被利用"为前提 [5][6]。结果：已分配 CVE 的 AI 应用漏洞（如 CVE-2025-32711，CVSS 9.3 [24]）有分可依，而"聊天机器人给出错误承诺导致客户多付 812.02 加元"（AIV-2026-0007）或"智能体删库"（AIV-2026-0028）没有可比较的严重度表达。

**缺口 3：披露与协调流程缺位。** CVE 生态有 CNA、协调披露、公告与补丁跟踪 [1][2]；AI 事故的主要记录者 AIID 是事后索引，不做厂商协调与修复跟踪 [12]。AIID Incident 1218 是一个典型样本：研究者披露 Microsoft 365 Copilot 的审计日志绕过问题，据报微软将其定为 "important" 并修复，却未通知客户、也未分配 CVE（AIID 条目摘要）——无论细节如何，这类"修了但没记录"的 AI 应用层问题，在现行生态里没有归属。

**缺口 4：清单编号不稳定。** 3.4 节的两版对照显示，OWASP LLM Top 10 2026 中仅 LLM01、LLM02 保持编号与名称不变 [18][19]。对一份被大量下游文档引用的清单，编号漂移会让历史文档产生歧义。AIV 的应对是"引用必带版本"（`LLM06:2025` ≠ `LLM03:2026`），并把"引用框架版本"写进 schema。

**缺口 5：框架之间覆盖不对称且缺少官方对照。** Agentic 独有的 ASI07/ASI08/ASI10 没有跨框架对应；ATLAS 的侦察/C2/横向移动等战术在应用层清单中没有对应；本次 29 行对照中只有 4 行是 `direct`。对使用者而言，把一次真实事件同时标注到多套框架，目前只能靠手工判断，且没有公开的对照表可引。

---

## 5. 提案：AI 漏洞登记（AIV）v0

### 5.1 设计原则

1. **只登记可公开核验的实例**：每条必须有至少一个可访问 URL；数字不确定就写"未知"，不推测；宁少勿假。
2. **不替代、不合并、只衔接**：AIV 不修改 AIID/AVID/ATLAS/OWASP/NIST 的任何条目，只通过引用字段指向它们。
3. **行为层而非权重层**：`affected` 必须写明系统与部署方式；不做"给权重文件发 CVE"的事，尊重 NVIDIA 指出的范围边界 [23]。
4. **评分可复核**：每个分数必须附带五项指标取值与逐项理由（向量字符串），不使用 0–10 连续分。
5. **不做武器化**：`trigger` 只做高层次安全描述，schema 强制 `payloads_included: false`（见 `spec/schema.json`）。
6. **单一维护者可运行**：v0 不引入组织 UUID、区块链或复杂后端；一个 Git 仓库 + JSON Schema + 校验脚本即可运转。

### 5.2 编号与生命周期

编号格式 `AIV-YYYY-NNNN`，`YYYY` 为登记库接收年份（非事件年份），`NNNN` 为当年顺序号，作废不复用。状态机把 CVE 的 `PUBLISHED/REJECTED` 扩展为 8 个状态：`draft → triage → coordinating → published`，以及 `disputed`（厂商或第三方对事实/归类/评分提出异议）、`superseded`、`rejected`、`withdrawn`。完整定义见 `spec/schema.md` 第 1–2 节。

### 5.3 条目结构（`spec/schema.json`）

完整条目包含 14 个必填顶层字段：`aiv_id`、`schema_version`、`title`、`status`、`disclosure`、`affected[]`、`weakness`、`trigger`、`observed_behavior`、`severity`、`mitigation`、`references[]`、`provenance`、`revision_history[]`。与任务要求字段的对应：

| 任务要求 | AIV 字段 |
| --- | --- |
| 受影响系统/模型/版本 | `affected[]`：`system`（必填）、`model`（未知为 `null`）、`version`、`deployment` 枚举、`provider`、`artifact_refs[]` |
| 弱点类别 | `weakness.class`（`AIV-W-01..15`）+ `secondary_classes[]` + 跨框架引用（`atlas_refs`、`owasp_refs.{llm_2025,llm_2026,agentic_2026}`、`nist_ai_100_2_refs`、`aiid_mit_domains`、`cwe_refs`） |
| 触发协议的高层次安全描述 | `trigger.description`（20–1200 字，禁止载荷）、`trigger.channel`、`trigger.access_required`、`trigger.preconditions[]`、`trigger.payloads_included=false` |
| 观察到的行为 | `observed_behavior.description`、`impact_categories[]`、`evidence_refs[]` |
| 严重度字段 | `severity`：`rubric`、`vector`、`score`、`tier`、`metrics`、`rationale`、`rated_by`、`rated_at` |
| 披露状态 | `disclosure.state`、`vendor_contacted`、`vendor_response`、`embargo_until`、`timeline[]`；顶层 `status` |
| 缓解/补丁 | `mitigation.status`、`workarounds[]`、`patches[]`、`advisories[]`、`notes` |
| 参考链接 | `references[]`（`type`/`url`/`label`/`accessed`）+ `provenance`（`origin_type`/`source_id`/`submitted_at`/`contributors`/`license`） |

**借鉴 CVE JSON 5 的四点** [2]：（a）必填核心字段最小化（对应 CVE 的 `cveMetadata` + `cna` 必填项）；（b）把弱点、评分、缓解、时间线拆成独立可选块（对应 `problemTypes`/`metrics`/`workarounds`/`timeline`）；（c）为多方补充预留结构（v0 简化为 `references[]` + `revision_history[]`）；（d）ID 永久绑定、不复用。

**AIV 弱点类别 v0（`AIV-W`，15 类）** 见 `spec/schema.md` 第 4 节：W-01 提示注入、W-02 敏感信息泄露/隐藏上下文暴露、W-03 输出处理不当、W-04 过度代理/不安全工具使用、W-05 供应链污染、W-06 数据与模型投毒、W-07 错误信息/不忠实输出、W-08 无界消耗、W-09 规避/对抗输入、W-10 模型提取/隐私推断、W-11 智能体身份与权限滥用、W-12 记忆与上下文投毒、W-13 多智能体/级联/失控智能体、W-14 有害内容/护栏绕过、W-15 物理安全关键失效。其与外部框架的对照见 `data/taxonomy_crosswalk.csv`。

### 5.4 严重度 rubric（AIV-SS-0.1）

针对"CVSS 假设有攻击者与产品缺陷"的错位（4.5 节缺口 2），AIV-SS-0.1 用五项指标，每项 1–4 分，总分 5–16 [5][6]：

| 指标 | 取值与分值 | 判定要点 |
| --- | --- | --- |
| E 可利用性/触发难易度 | H=3 / M=2 / L=1 | 黑盒、单轮、稳定触发 → H；需特定条件/多轮/技术能力 → M；需内部信息/物理接触/长链 → L |
| P 所需权限 | N=3 / B=2 / E=1 | 无账号 → N；普通用户/正常使用 → B；管理员/供应商/供应链 → E |
| S 影响范围 | X=4 / O=3 / U=2 / M=1 | 生态/多系统 → X；单组织或单应用 → O；单用户/单会话 → U；仅模型输出层 → M |
| R 可逆性 | I=3 / C=2 / V=1 | 不可逆（数据删除、隐私外泄、人身伤害）→ I；高代价恢复 → C；易恢复 → V |
| T 持续性 | P=3 / S=2 / T=1 | 持久（存储/权重/记忆/公开互联网）→ P；会话/实例级 → S；瞬时 → T |

等级：13–16 Critical；10–12 High；7–9 Medium；5–6 Low。非对抗性失效时，E 解释为"触发难易度"、P 解释为"触发所需权限"。向量示例：`AIV-SS:0.1/E:H/P:N/S:O/R:I/T:T` = 13 / Critical（CVE-2025-32711 的 AIV 评分，与 CVSS 9.3 的 Critical 一致 [24]）。

`spec/severity-rubric.md` 用 5 个真实案例做了打分示范（Air Canada 聊天机器人 9/Medium；雪佛兰经销商聊天机器人 10/High；EchoLeak 13/Critical；MathGPT 13/Critical；Replit 智能体删库 13/Critical），并明确写出已知问题：**未校准、阈值可能偏松、S 与 R 的主观性最大**。

### 5.5 披露与治理流程

v0 流程刻意保持轻量，但把"协调披露"与"争议处理"写进制度（借鉴 CVE 的 CNA/公告机制 [1][2] 与 Red Hat CFE 提案中的委员会 + 附属小组设计 [22]）：

1. **提交（draft）**：任何人通过 Issue/PR 提交种子条目（可用 `data/cases.jsonl` 的投影格式起步），必须附至少一个可访问 URL；不含载荷、不含未公开的第三方隐私数据。
2. **分诊（triage）**：维护者 7 日内做三件事——去重（与既有 `aiv_id`、AIID incident、AVID 记录比对）、证据核对（URL 可访问、数字与来源一致）、初步归类与评分；不符合"可核验/非武器化"门槛的直接 `rejected` 并说明理由。
3. **协调（coordinating）**：对涉及具体在售产品且可能未公开的问题，维护者尝试联系厂商并给出默认 90 天协调窗口（可由双方协商缩短或延长），在 `disclosure.timeline` 记录每次接触；若厂商确认或修复，更新 `vendor_response` 与 `mitigation`；若厂商不同意公开，条目保持 `coordinating` 并仅公开摘要级信息。
4. **发布（published）**：证据、归类、评分理由、披露时间线齐全后发布。评分由至少 1 名评分者给出；进入正式版（v1.0）前要求 2 名独立评分者并报告分歧。
5. **争议（disputed）**：厂商/被引用方/第三方对事实、归类或评分提出有依据的异议时，条目状态改为 `disputed`，由"附属评审小组"（3–5 名志愿评审者，利益冲突回避）在 30 日内复核；复核结论写入 `revision_history`。这是对 CFE 提案中"adjunct panel … facilitating the resolution of contested safety hazards"的直接借鉴 [22]。
6. **修订（superseded / 新版本）**：事实或评分变化走 `revision_history` 递增版本号；被新条目取代时保留原编号并在 `related_aiv_ids` 指向替代条目。

v0 明确**不做**的事：不设法律意义上的"官方"地位；不发布载荷或越狱串；不处理未公开的个人数据；不对厂商合规状态下结论。

### 5.6 与现有生态怎么衔接

| 现有项目 | AIV 的关系 | 机制 |
| --- | --- | --- |
| AIID [12][13][14] | **证据上游** | `references[].type = aiid_incident`；`weakness.aiid_incident_ids[]`；`provenance.source_id = "AIID:<id>"`；不复制 AIID 条目，只引用 |
| AVID [16][17] | **证据上游 / 近亲** | `references[].type = avid_record`；`provenance.origin_type = avid_vulnerability`；AIV 的 weakness 类别可视为在 AVID SEP/生命周期之外的"实例层"补充 |
| MITRE ATLAS [11] | **对抗技术引用** | `weakness.atlas_refs[]`（技术/子技术/战术/案例研究编号），AIV 不重造对抗技术分类 |
| OWASP LLM / Agentic [18][19][21] | **风险类目引用（必带版本）** | `owasp_refs.{llm_2025, llm_2026, agentic_2026}`；AIV 条目是这些类目的"实例证据" |
| NIST AI 100-2e2025 [7] | **术语与分类引用** | `nist_ai_100_2_refs[]`（`NISTAML.nnn`） |
| NIST AI RMF / AI 600-1 [8][9]、ISO/IEC 42001 [10] | **治理下游** | 组织可把 AIV 条目导入风险登记册 / 管理体系的风险评估与控制证据 |
| CVE / CWE / CVSS [1][2][3][5][6] | **并列而非替代** | 已有 CVE 的 AI 应用漏洞在 `references` 与 `mapped_refs` 中记录 CVE 号与 CVSS（如 AIV-2026-0025 ↔ CVE-2025-32711，CVSS 9.3 [24]）；CWE 仅在能对应时做 `cwe_refs` |
| Red Hat CFE [22] | **同题提案** | AIV 采用其"中立协调 + 争议附属小组"思路；若 CFE 正式落地，AIV 可整体并入或作为其技术实现草案 |
| NVIDIA 立场 [23] | **边界约束** | AIV 不向模型权重发"模型 CVE"；`affected.system` 必填、`model` 可为 `null`；纯权重后门类只做引用 |

**示例（节选自 `data/cases.jsonl` 与 `spec/schema.md`）**：AIV-2026-0020（MathGPT 提示注入导致代码执行）同时引用 ATLAS `AML.CS0016`/`AML.T0051`、OWASP `LLM01:2025`/`LLM01:2026`、NIST `NISTAML.018`、来源 AVID-2023-V016；AIV-2026-0007（Air Canada 聊天机器人）以 AIID Incident 639 为来源，归类 `AIV-W-07`，初始评分 9/Medium；AIV-2026-0025（CVE-2025-32711）同时保留 CVE 号与 CVSS 9.3。完整字段见 `spec/schema.md` 第 7 节。

### 5.7 种子案例集 v0（`data/cases.jsonl`）

36 条案例，全部带可访问 URL：AIID 22 条、AVID 13 条、公开报道/CVE 1 条。按年份：2016–2019 共 5 条，2020–2023 共 18 条（其中 2023 年 16 条，这 16 条里有 13 条是 AVID 在 2023-03-31 集中收录的记录），2024–2025 共 7 条，2026 年 6 条。按初始等级：Critical 8、High 22、Medium 6、Low 0，平均 11.0/16。按主类别（`AIV-W`）：W-01 6 条、W-02 4 条、W-03 1 条、W-04 3 条、W-05 3 条、W-06 2 条、W-07 5 条、W-09 7 条、W-13 1 条、W-14 2 条、W-15 2 条——**15 个类别中只有 11 个有种子案例，W-08（无界消耗）、W-10（模型提取）、W-11（身份与权限滥用）、W-12（记忆投毒）为 0**，这是下一步最需要补充的方向。

---

## 6. 局限

1. **单一作者、AI 辅助**：本文、schema、rubric 与全部案例摘要由一人（AI 辅助）完成，未经任何独立评审；分类、映射与评分均可能出错。
2. **样本非随机**：36 条案例是便利样本，2023 年因 AVID 集中收录而过度代表，不能用于推断 AI 事故的真实分布或趋势（`data/README.md` 第 4 节）。
3. **二手来源**：AIID/AVID 的条目是对公开报道的汇编，本文摘要又是对它们的改写；关键数字（812.02 加元、27,162.79 加元、CVSS 9.3、189 人等）未回溯原始法律文书或事故报告独立核实。
4. **评分未校准**：36 条中 High 22 条、Critical 8 条、Medium 6 条、Low 0 条，分布明显偏高，且与个别厂商自评存在冲突（如 AIID Incident 1174 微软据报评为低危，而 AIV-SS 初始评分为 12/High）；`S` 与 `R` 两项最易分歧。在完成多人评分一致性检验前，分数只能作为"可复核的初始判断"。
5. **映射是判断**：跨框架对照中 29 行只有 4 行为 `direct`，其余为 `analyst`；"某类目对应某类目"可被质疑和修订。
6. **抓取限制**：iso.org 返回 403，ISO/IEC 42001 细节待核实 [10]；cve.org 为前端渲染，CVE 背景以归档页与 schema 仓库为准 [1][2]；ATLAS 官网详情页 404，以官方数据文件为准 [11]；CFE 是否落地未查到公开证据 [22]；AVID 条目页 AVID-2023-V028 返回 404 [17]。
7. **数据时效**：所有统计仅代表 2026-12-23/24 抓取时的状态；快照与仓库会变化。
8. **治理假设未验证**：5.5 节的协调窗口、附属小组、双评分等机制是纸面设计，尚未有真实运行数据；AIV 是否会像 CFE 一样停留在提案阶段，取决于社区是否参与。

---

## 7. 行动号召

1. **批评与修订规范**：请对 `spec/schema.json`、`spec/schema.md` 与 `spec/severity-rubric.md` 提 Issue/PR，尤其是 `AIV-W` 类别划分与 AIV-SS 的指标与阈值。
2. **补种子案例**：优先补充 W-08（无界消耗）、W-10（模型提取/隐私推断）、W-11（智能体身份与权限滥用）、W-12（记忆与上下文投毒）四类目前为 0 的案例，以及 2024–2026 年有公开报道但未被 AIID/AVID 收录的 LLM/智能体漏洞。
3. **做评分校准**：招募 3–5 名评审者对同 30 条案例独立打分，报告一致性（如 Krippendorff's α），据此修订 rubric；这是把 AIV-SS 从"演示"变成"可用"的关键一步。
4. **建立官方/半官方对照**：请 OWASP、MITRE、NIST 或独立研究者发布带版本的跨框架对照（本文的 `data/taxonomy_crosswalk.csv` 只是一个可被取代的起点）。
5. **与 AIID/AVID 建立双向引用**：若 AIV 条目被采纳，可向 AIID 提交为报告、在 AVID 建立对应记录，形成"事件 → 漏洞条目 → 修复"的闭环。
6. **推进与 CFE 的合并或对照**：如果 Red Hat 或其他机构已推进 CFE，请公开其状态；AIV 愿意作为 CFE 的开源技术实现草案被吸收 [22]。

---

## 附录 A：数据快照与口径速查

| 数据 | 日期/版本 | 关键数字 | 来源 |
| --- | --- | --- | --- |
| AIID 快照 | 2026-12-21 10:06 | 170.32 MB；1,899 incidents；7,798 reports；2,478 域名；MIT 分类 1,899（7 域）；CSETv1 214；GMF 326 | [13][14] |
| AVID 仓库 | main，2026-12-24 抓取；最近提交 2026-03-26 | 40 vulnerabilities；1,745 reports（CVE Entry 1,098 / LLM Evaluation 550 / Third-party Report 96 / 空 1） | [17] |
| MITRE ATLAS | 2026.12（modified 2026-12-23） | 17 tactics；141 techniques；99 sub-techniques；44 mitigations；85 case studies | [11] |
| OWASP LLM Top 10 | 2025 版 / 2026 版 | 各 10 条；2026 版仅 LLM01、LLM02 保持编号与名称 | [18][19][20] |
| OWASP Agentic Top 10 | 2026 版，2025-12-09 | ASI01–ASI10；100+ 专家同行评审 | [21] |
| NIST AI 100-2e2025 | 2025-03 | Predictive + Generative 分类；索引编号 `NISTAML.nnn` | [7] |
| NIST AI RMF 1.0 / AI 600-1 | early 2023 / 2024-07-26 | 自愿性风险管理框架 / 生成式 AI Profile | [8][9] |
| ISO/IEC 42001:2023 | 待核实（官方页 403） | 可认证的 AI 管理体系标准 | [10] |
| CWE List | v5.1，2026-12-24 | 957 weaknesses | [3][4] |
| CVSS v4.0 | 2023-11 首发；规范 v1.2 | 4 个指标组；0–10 分 | [5][6] |
| CVE JSON 5 | release v5.2.0，2025-10-29 | `cveMetadata` + `cna` 必填 4 项 | [1][2] |
| AIV 种子案例 | 36 条 | Critical 8 / High 22 / Medium 6 / Low 0；AIID 22 / AVID 13 / 公开 1 | `data/cases.jsonl` |
| AIV 对照表 | 29 行 | ATLAS 战术 17/17；LLM 2025 10/10；LLM 2026 10/10；Agentic 10/10；NIST 19 个编号；AIID MIT 5/7 域 | `data/taxonomy_crosswalk.csv` |

## 参考文献

[1] CVE Program, "About CVE"（旧官网归档页）. https://cve.mitre.org/about/ （访问 2026-12-24 UTC）
[2] CVE Program, CVE JSON 5 Record Format schema repository（`schema/CVE_Record_Format.json`；release v5.2.0, 2025-10-29）. https://github.com/CVEProject/cve-schema （访问 2026-12-24 UTC）
[3] MITRE, "About CWE". https://cwe.mitre.org/about/index.html （访问 2026-12-24 UTC）
[4] MITRE, "CWE List Version 5.1". https://cwe.mitre.org/data/index.html （访问 2026-12-24 UTC）
[5] FIRST.Org, "Common Vulnerability Scoring System SIG". https://www.first.org/cvss/ （访问 2026-12-24 UTC）
[6] FIRST.Org, "CVSS v4.0 Specification Document"（Document Version 1.2）. https://www.first.org/cvss/v4-0/specification-document （访问 2026-12-24 UTC）
[7] NIST, "AI 100-2 E2025, Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations"（2025-03）. https://csrc.nist.gov/pubs/ai/100/2/e2025/final ；PDF: https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-2e2025.pdf （访问 2026-12-24 UTC）
[8] NIST, "AI Risk Management Framework". https://www.nist.gov/itl/ai-risk-management-framework （访问 2026-12-24 UTC）
[9] NIST, "Artificial Intelligence Risk Management Framework: Generative Artificial Intelligence Profile"（AI 600-1，2024-07-26）. https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence （访问 2026-12-24 UTC）
[10] ISO, "ISO/IEC 42001:2023"（页面抓取 HTTP 403，细节待核实）. https://www.iso.org/standard/81230.html （访问 2026-12-24 UTC）
[11] MITRE, "ATLAS Adversarial Threat Landscape for Artificial-Intelligence Systems"；数据文件 `dist/v6/ATLAS-2026.12.yaml`（version 2026.12）. https://atlas.mitre.org/ ；https://github.com/mitre-atlas/atlas-data （访问 2026-12-24 UTC）
[12] AI Incident Database（首页与 About）. https://incidentdatabase.ai/ ；https://incidentdatabase.ai/about/ （访问 2026-12-24 UTC）
[13] AIID, "Database Snapshots"；快照 `backup-20261221100610.tar.bz2`（2026-12-21，170.32 MB）. https://incidentdatabase.ai/research/snapshots/ （访问 2026-12-24 UTC）
[14] AIID 快照内分类法文件：`classifications_MIT.csv`、`classifications_CSETv1.csv`、`classifications_GMF.csv`；Taxonomies 页 https://incidentdatabase.ai/taxonomies/ （访问 2026-12-24 UTC）
[15] AIID, 各案例 cite 页（如 https://incidentdatabase.ai/cite/639/ 等，完整列表见 `data/cases.jsonl`）（访问 2026-12-24 UTC）
[16] AVID, 官网与文档（Effect (SEP) View、Lifecycle View）. https://avidml.org/ ；https://docs.avidml.org/taxonomy/effect-sep-view.md ；https://docs.avidml.org/taxonomy/lifecycle-view.md （访问 2026-12-24 UTC）
[17] AVID, `avid-db` 仓库（main，2026-12-24 抓取）与条目页示例. https://github.com/avidml/avid-db ；https://avidml.org/database/AVID-2023-V016 （访问 2026-12-24 UTC）
[18] OWASP GenAI Security Project, "Top 10 for LLM Applications 2025". https://genai.owasp.org/llm-top-10/ （访问 2026-12-24 UTC）
[19] OWASP GenAI Security Project, "Top 10 for LLM Applications 2026". https://genai.owasp.org/top-10-for-llm-applications-2026/ （访问 2026-12-24 UTC）
[20] OWASP GenAI Security Project, 新闻稿（2026-09-01 页面 / Sept. 2, 2026 发布）. https://genai.owasp.org/2026/09/01/owasp-genai-security-project-unveils-2026-top-10-for-llm-applications-new-agent-control-standard-and-sponsors-as-community-tops-30000-members/ （访问 2026-12-24 UTC）
[21] OWASP GenAI Security Project, "Top 10 for Agentic Applications 2026"；资源页（December 9, 2025）. https://genai.owasp.org/top-10-for-agentic-applications-2026/ ；https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/ （访问 2026-12-24 UTC）
[22] Red Hat, "Building trust: Foundations of security, safety and transparency in AI"（2025-01-27）. https://www.redhat.com/en/blog/building-trust-foundations-security-safety-and-transparency-ai ；中文版 https://www.redhat.com/zh-cn/blog/building-trust-foundations-security-safety-and-transparency-ai （访问 2026-12-24 UTC）
[23] NVIDIA Technical Blog, "Why CVEs Belong in Frameworks and Apps, Not AI Models"（2025-09-26）. https://developer.nvidia.com/blog/why-cves-belong-in-frameworks-and-apps-not-ai-models/ （访问 2026-12-24 UTC）
[24] NVD, "CVE-2025-32711". https://nvd.nist.gov/vuln/detail/CVE-2025-32711 （经 NVD API 抓取；访问 2026-12-24 UTC）
[25] AVID 条目来源（GitHub JSON 与 avidml.org 条目页，见 `data/cases.jsonl` 的 `source_url` / `secondary_url`）（访问 2026-12-24 UTC）

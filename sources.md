# 来源清单（Sources）

本文件登记本项目正文、规范与数据中引用的所有网页来源。正文使用 `[n]` 编号引用此处的条目。

- **抓取/访问日期**：2026-12-23（本地，UTC−8）/ 2026-12-24（UTC）。所有网页均在该时间窗口内由自动化脚本实际抓取；无法抓取或与预期不符的情况在各条目中明确标注。
- **原则**：凡未抓取成功或与公开描述不一致的事实，一律标注"待核实"，不作为论据使用。
- 带 `[数据]` 标记的条目为实际下载并以脚本统计过的原始数据（快照、仓库、数据文件）。

---

## 一、传统漏洞与弱点生态（CVE / CWE / CVSS）

**[1]** CVE Program — "About CVE"（旧官网归档页，页面自述为历史归档，现行官网为 cve.org）
- URL: https://cve.mitre.org/about/
- 抓取结果：HTTP 200。页面写明 CVE Program 的使命为 "identify, define, and catalog publicly disclosed cybersecurity vulnerabilities"。
- 备注：现行官网 https://www.cve.org/ 为前端渲染应用，脚本抓取仅得到页面标题，未取得正文，故以旧站归档页为准并注明其归档状态。
- 访问日期：2026-12-24 UTC

**[2]** CVE Program — CVE JSON 5 Record Format（官方 schema 仓库）
- URL: https://github.com/CVEProject/cve-schema （文件：`schema/CVE_Record_Format.json`）
- 抓取结果：HTTP 200。通过 GitHub API 读取到最新 release 为 `v5.2.0`（published_at 2025-10-29T13:44:08Z；上一个 `v5.1.1` 为 2024-12-04）。schema 顶层结构含 `cveMetadata`（必填 `cveId`、`assignerOrgId`、`state`）与 `containers`（`cna` 必填 `providerMetadata`、`descriptions`、`affected`、`references`；可选 `problemTypes`、`metrics`、`references`、`workarounds`、`solutions`、`exploits`、`timeline`、`credits`、`tags`、`taxonomyMappings` 等）。
- 访问日期：2026-12-24 UTC

**[3]** MITRE CWE — "About CWE"
- URL: https://cwe.mitre.org/about/index.html
- 抓取结果：HTTP 200。CWE 定义为 "a community-developed list of common software and hardware weaknesses"；CWE List 每年更新 3–4 次。
- 访问日期：2026-12-24 UTC

**[4]** MITRE CWE — CWE List 数据索引（Version 5.1）
- URL: https://cwe.mitre.org/data/index.html
- 抓取结果：HTTP 200。页面显示 "CWE List Version 5.1"、"Total Weaknesses: 957"；视图列表中包含 "Weaknesses Related to AI/ML Products"、"CWE Top 25 (2026)"、"CWE Top 25 (2025)" 等。
- 访问日期：2026-12-24 UTC

**[5]** FIRST — CVSS SIG 主页
- URL: https://www.first.org/cvss/
- 抓取结果：HTTP 200。CVSS 用于"capture the principal characteristics of a vulnerability and produce a numerical score reflecting its severity"；CVSS v4.0 文档 "initial release in November 2023"。
- 访问日期：2026-12-24 UTC

**[6]** FIRST — CVSS v4.0 Specification Document（Document Version 1.2）
- URL: https://www.first.org/cvss/v4-0/specification-document
- 抓取结果：HTTP 200。文档包含四个指标组：Base、Threat、Environmental、Supplemental；Base 分数范围 0–10；由 FIRST.Org, Inc. 拥有和管理。
- 访问日期：2026-12-24 UTC

---

## 二、AI 安全标准与框架

**[7]** NIST — AI 100-2 E2025《Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations》
- 页面 URL: https://csrc.nist.gov/pubs/ai/100/2/e2025/final
- PDF URL: https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-2e2025.pdf （已下载并以 pdftotext 提取全文）
- 抓取结果：HTTP 200。Date Published: March 2025；作者 Vassilev (NIST)、Oprea (Northeastern)、Fordyce、Anderson (Cisco)、Davies (U.K. AI Security Institute)、Hamin (U.S. AI Safety Institute)。PDF 内含 "Predictive AI and Generative AI Taxonomy Index"，编号形如 `NISTAML.01`（Availability Violations）、`NISTAML.02`（Integrity Violations）、`NISTAML.03`（Privacy Compromises）、`NISTAML.04`（Misuse Violations）、`NISTAML.05`（Supply Chain Attacks），以及 `NISTAML.015` Indirect Prompt Injection、`NISTAML.018` Prompt Injection、`NISTAML.022` Evasion、`NISTAML.027` Misaligned Outputs、`NISTAML.031` Model Extraction、`NISTAML.035` Prompt Extraction、`NISTAML.036` Leaking information from user interactions、`NISTAML.037` Training Data Attacks、`NISTAML.038` Data Extraction、`NISTAML.039` Compromising connected resources 等；第 3.5 节为 "Security of Agents"。
- 访问日期：2026-12-24 UTC

**[8]** NIST — AI Risk Management Framework（AI RMF 1.0）
- URL: https://www.nist.gov/itl/ai-risk-management-framework
- 抓取结果：HTTP 200。页面说明 NIST ITL 于 "early 2023" 发布自愿性 AI RMF 1.0，用于管理 AI 相关风险；并链接到生成式 AI 的 NIST Profile（AI 600-1）。
- 访问日期：2026-12-24 UTC

**[9]** NIST — AI 600-1《Artificial Intelligence Risk Management Framework: Generative Artificial Intelligence Profile》
- URL: https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence
- 抓取结果：HTTP 200。页面显示发布日期 2024-07-26（"Created July 26, 2024"）。
- 访问日期：2026-12-24 UTC

**[10]** ISO/IEC 42001:2023 — 人工智能管理体系标准（**未直接抓取到官方页面，待核实**）
- URL: https://www.iso.org/standard/81230.html
- 抓取结果：HTTP 403（Cloudflare 拦截），WebFetch 亦返回 403；无法直接核对官方页面内容。
- 旁证：搜索索引及第三方页面（如 Intertek 中文页、RocketDocs 等）称 ISO/IEC 42001:2023 于 2023 年 12 月发布、是首个 AI 管理体系标准，可被第三方认证。**上述细节未经官方页面核实，正文仅作"存在该标准"层面的提及并标注待核实。**
- 访问日期：2026-12-24 UTC

**[11]** MITRE ATLAS（Adversarial Threat Landscape for Artificial-Intelligence Systems） `[数据]`
- 官网 URL: https://atlas.mitre.org/
- 数据仓库 URL: https://github.com/mitre-atlas/atlas-data
- 数据文件 URL: https://github.com/mitre-atlas/atlas-data/blob/main/dist/v6/ATLAS-2026.12.yaml （已下载，1,316,611 字节）
- 抓取结果：官网 HTTP 200（前端渲染）；数据文件 HTTP 200。文件头：`version: '2026.12'`、`modified-date: '2026-12-23'`、`created-date: '2020-10-23'`、`format-version: 6.2.0`。脚本统计：17 个战术（AML.TA0000–AML.TA0016）、141 个技术（AML.Txxxx）、99 个子技术、44 个缓解措施（AML.Mxxxx）、85 个案例研究（AML.CSxxxx）。
- 备注：ATLAS 官网页面的案例研究路径（如 `/studies/AML.CS0016`、`/case-studies/AML.CS0016`）在 2026-12-24 抓取时返回 HTTP 404，故 ATLAS 条目一律以官方数据仓库文件为引用来源。
- 访问日期：2026-12-24 UTC

---

## 三、AI 漏洞/事故数据库与分类法

**[12]** AI Incident Database（AIID）— 首页与 About
- URL: https://incidentdatabase.ai/ ；https://incidentdatabase.ai/about/
- 抓取结果：HTTP 200。AIID 是 Responsible AI Collaborative 的项目，用于索引真实世界 AI 系统部署造成或几乎造成的伤害；首页列出最新事件（如 Incident 1909、1910、1908、1907、1903 等）。
- 访问日期：2026-12-24 UTC

**[13]** AIID — 数据库快照下载页与 2026-12-21 快照 `[数据]`
- 页面 URL: https://incidentdatabase.ai/research/snapshots/
- 快照文件 URL: https://pub-72b2b2fc36ec423189843747af98f80e.r2.dev/backup-20261221100610.tar.bz2
- 抓取结果：页面 HTTP 200，显示每周一次全量快照（JSON / MongoDB archive / CSV），最新一条为 "2026-12-21 10:06 AM · 170.32 MB · backup-20261221100610.tar.bz2"；列表中 2025-12-22 快照为 92.12 MB。快照文件已下载（170,315,619 字节）并解包统计：
  - `aiidprod/incidents.bson`：1,899 条 incident 文档，`incident_id` 范围 1–1910（缺 11 个编号，ID 不连续）。
  - `reports.csv`：7,798 行报道记录；最大 `report_number` 为 8,768；去重 `source_domain` 2,478 个；`date_published` 范围 2003-08-28 至 2026-12-16；发表年份分布 2023:1033、2024:1135、2025:1565、2026:1591（2022:451）。
- 访问日期：2026-12-24 UTC（快照日期 2026-12-21）

**[14]** AIID — 分类法数据（快照内 CSV）与 Taxonomies 页 `[数据]`
- URL: https://incidentdatabase.ai/taxonomies/ （HTTP 200）；CSV 位于 [13] 快照内：`classifications_MIT.csv`、`classifications_CSETv1.csv`、`classifications_GMF.csv`
- 统计结果（脚本解析）：
  - MIT 分类法：1,899 条记录（1,899 个事件），7 个顶层风险域及计数——"4. Malicious Actors & Misuse" 721、"7. AI system safety, failures, and limitations" 424、"1. Discrimination and Toxicity" 295、"3. Misinformation" 183、"2. Privacy & Security" 129、"5. Human-Computer Interaction" 79、"6. Socioeconomic & Environmental Harms" 68。
  - CSETv1：214 条记录（214 个事件）；GMF：326 条记录（326 个事件）。
- 访问日期：2026-12-24 UTC

**[15]** AIID — 案例条目页（cite 页面）
- URL 形式: https://incidentdatabase.ai/cite/&lt;incident_id&gt;/
- 抓取结果：本数据集用到的 22 个 ID（6, 72, 3, 4, 223, 352, 473, 768, 622, 639, 1174, 1158, 1152, 1218, 1238, 1310, 1680, 1497, 1772, 1828, 1852, 1910）逐一用 curl 检查，均返回 HTTP 200；并已抽样解析 cite/72 页面以确认页面结构（标题、Description、Incident Date 等）。每个案例的 cite URL 与首条报道 URL 见 `data/cases.jsonl`。
- 访问日期：2026-12-24 UTC

**[16]** AVID（AI Vulnerability Database）— 官网与文档
- URL: https://avidml.org/ ；https://docs.avidml.org/ ；https://docs.avidml.org/taxonomy/effect-sep-view.md ；https://docs.avidml.org/taxonomy/lifecycle-view.md ；https://docs.avidml.org/taxonomy/introduction.md
- 抓取结果：HTTP 200。官网自述为 "Open database of failures in general-purpose AI systems"；AVID Taxonomy 含两个视图：Effect (SEP) View（三个顶层域：Security、Ethics、Performance）与 Lifecycle View（六个阶段 L01 Business Understanding、L02 Data Understanding、L03 Data Preparation、L04 Model Development、L05 Evaluation、L06 Deployment）。
- 备注：旧文档地址 avidml.gitbook.io 仍可访问并跳转/镜像至 docs.avidml.org。
- 访问日期：2026-12-24 UTC

**[17]** AVID — 数据库仓库 `[数据]`
- URL: https://github.com/avidml/avid-db （main 分支 zip 于 2026-12-24 下载，3,699,916 字节；条目页示例 https://avidml.org/database/AVID-2023-V016 ，HTTP 200）
- 统计结果（脚本解析仓库内 JSON）：
  - `vulnerabilities/`：40 条 vulnerability 记录（2022 年 13 条、2023 年 27 条）；按 `problemtype.classof`：AIID Incident 18、ATLAS Case Study 16、LLM Evaluation 6。
  - `reports/`（不含 `reports/review/`）：1,745 条 report 记录，按年份 2022:5、2023:3、2025:25、2026:1,712；按 `classof`：CVE Entry 1,098、LLM Evaluation 550、Third-party Report 96、(空) 1。
  - GitHub API 查询仓库最近提交时间为 2026-03-26T16:07:05Z（提交信息 "version of litellm cve"）。
  - 条目页 `https://avidml.org/database/AVID-<年份>-V<编号>/`（小写）对本次用到的 12 条记录均返回 HTTP 200；`AVID-2023-V028` 在 avidml.org 条目页返回 404，故其来源改用 GitHub JSON 文件 URL（HTTP 200）。
- 访问日期：2026-12-24 UTC

---

## 四、OWASP 清单

**[18]** OWASP GenAI Security Project — Top 10 for LLM Applications 2025
- URL: https://genai.owasp.org/llm-top-10/
- 抓取结果：HTTP 200。页面列出 2025 版十项（LLM01:2025 Prompt Injection … LLM10:2025 Unbounded Consumption）。
- 访问日期：2026-12-24 UTC

**[19]** OWASP GenAI Security Project — Top 10 for LLM Applications 2026
- URL: https://genai.owasp.org/top-10-for-llm-applications-2026/
- 抓取结果：HTTP 200。页面标题 "2026 Top 10 Critical Security Risks for LLM Applications"，列出 LLM01:2026 Prompt Injection、LLM02:2026 Sensitive Information Disclosure、LLM03:2026 Excessive Agency、LLM04:2026 Supply Chain、LLM05:2026 Data and Model Poisoning、LLM06:2026 Unbounded Consumption、LLM07:2026 Misinformation、LLM08:2026 Hidden Context Exposure、LLM09:2026 Vector and Embedding Weaknesses、LLM10:2026 Improper Output Handling。
- 访问日期：2026-12-24 UTC

**[20]** OWASP GenAI Security Project — 新闻稿（2026 版 LLM Top 10 发布）
- URL: https://genai.owasp.org/2026/09/01/owasp-genai-security-project-unveils-2026-top-10-for-llm-applications-new-agent-control-standard-and-sponsors-as-community-tops-30000-members/
- 抓取结果：HTTP 200。页面日期 2026-09-01，稿件标注 "WILMINGTON, Del. — Sept. 2, 2026"；宣布发布 2026 Top 10 for LLM Applications、Agent Control Standard，社区成员超过 30,000；文中称 2026 版 "surpassed 10,000 downloads within its first 48 hours"。
- 访问日期：2026-12-24 UTC

**[21]** OWASP GenAI Security Project — Top 10 for Agentic Applications 2026
- URL: https://genai.owasp.org/top-10-for-agentic-applications-2026/ ；资源页 https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
- 抓取结果：HTTP 200。清单页列出 ASI01: Agent Goal Hijack、ASI02: Tool Misuse and Exploitation、ASI03: Identity and Privilege Abuse、ASI04: Agentic Supply Chain Vulnerabilities、ASI05: Unexpected Code Execution (RCE)、ASI06: Memory & Context Poisoning、ASI07: Insecure Inter-Agent Communication、ASI08: Cascading Failures、ASI09: Human-Agent Trust Exploitation、ASI10: Rogue Agents。资源页显示日期 "December 9, 2025"，并称该框架为 "globally peer-reviewed"，由 "more than 100 industry experts, researchers, and practitioners" 协作开发。
- 访问日期：2026-12-24 UTC

---

## 五、行业提案与立场

**[22]** Red Hat — "Building trust: Foundations of security, safety and transparency in AI"（2025-01-27）
- 英文 URL: https://www.redhat.com/en/blog/building-trust-foundations-security-safety-and-transparency-ai
- 中文 URL: https://www.redhat.com/zh-cn/blog/building-trust-foundations-security-safety-and-transparency-ai
- 抓取结果：HTTP 200。作者 Emily Fox、Huzaifa Sidhpurwala、Huamin Chen、Mark Bestavros、Garth Mollett；页面日期 January 27, 2025。原文："We believe that expanding the ecosystem with a centralized, neutral coordinated hazard disclosure and exposure committee and a common flaws and exposure (CFE) number could satisfy these concerns." 文中称发现者应与模型提供商协调分诊，确认属于安全隐患后由委员会分配 CFE 编号；委员会为 CFE 编号的保管人；另设附属小组处理有争议的安全隐患。
- 备注：英文原文缩写展开为 "common flaws and exposure (CFE)"；中文版译为"共同缺陷和暴露（CFE）编号"。网络上部分二手资料称其为 "Common Failure Enumeration"，**未在 Red Hat 原文中得到印证**。截至 2026-12-24 的检索未发现公开可访问的 CFE 编号注册库或正式 CFE 项目页面（待核实）。
- 访问日期：2026-12-24 UTC

**[23]** NVIDIA Technical Blog — "Why CVEs Belong in Frameworks and Apps, Not AI Models"（2025-09-26）
- URL: https://developer.nvidia.com/blog/why-cves-belong-in-frameworks-and-apps-not-ai-models/
- 抓取结果：HTTP 200。作者 Rich Harang、Joseph Lucas、Erick Galinkin；页面日期 Sep 26, 2025。原文要点："In most cases, assigning a CVE to an individual model is the wrong scope. The real vulnerabilities sit in the frameworks and applications that load and use those weights."；"Deliberate training data poisoning that implants reproducible backdoors in specific weight files represents the one narrow case where a CVE may have value"；并称按 CVE 政策，vulnerability 必须是产品中违反机密性、完整性或可用性保证的弱点。
- 访问日期：2026-12-24 UTC

---

## 六、案例条目来源

**[24]** NVD — CVE-2025-32711（Microsoft 365 Copilot，EchoLeak）
- 页面 URL: https://nvd.nist.gov/vuln/detail/CVE-2025-32711 （数据经 NVD API 2.0 抓取：`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-32711`）
- 抓取结果：HTTP 200。CVE 描述："Ai command injection in M365 Copilot allows an unauthorized attacker to disclose information over a network."；published 2025-06-11；CVSS v3.1 baseScore 9.3，vector `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N`；参考链接含 MSRC 公告页与 Aim Security 的 "EchoLeak" 研究页。
- 访问日期：2026-12-24 UTC

**[25]** AVID 条目来源（GitHub JSON 与 avidml.org 条目页）
- 用于 `data/cases.jsonl` 的 AVID 记录共 13 条，均以 `https://github.com/avidml/avid-db/blob/main/vulnerabilities/<年>/<AVID-ID>.json` 作为 `source_url`（逐一 curl 检查 HTTP 200）；同时在 `secondary_url` 给出可访问的 `https://avidml.org/database/<AVID-ID>/` 条目页（AVID-2023-V028 除外，其站点页 404）。
- 访问日期：2026-12-24 UTC

---

## 未获取到 / 存疑事项（汇总）

| 事项 | 状态 |
| --- | --- |
| cve.org 现行官网页正文 | 前端渲染，脚本仅取到标题；以旧站归档页 [1] 与 schema 仓库 [2] 代替 |
| ISO/IEC 42001:2023 官方页面 [10] | HTTP 403（Cloudflare），未能直接核对；发布月份等细节依赖第三方页面，**待核实** |
| CFE 是否已有落地项目/注册库 | 未检索到公开可访问的 CFE 注册库或项目页；仅确认 Red Hat 博客提出该概念 [22]，**待核实** |
| ATLAS 官网案例/技术详情页 | 直接 curl 返回 404（疑为前端路由），改用官方数据仓库文件 [11] |
| OWASP LLM Top 10 2025 的具体发布日期 | 官方页面未直接显示发布日期；仅从 2026 新闻稿 [20] 与页面版本标签确认存在 2025/2026 两版 |
| AVID 官网数据库前端页的实时总数 | 站点为前端应用；总数以 GitHub 仓库 [17] 脚本统计为准 |
| AIID GraphQL API | 返回 "Forbidden - Invalid origin"（仅限授权域名），未使用；改用官方公开快照 [13] |

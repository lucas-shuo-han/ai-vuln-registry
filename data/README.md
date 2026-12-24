# 数据说明（data/）

本目录包含两类数据：

| 文件 | 内容 | 许可 |
| --- | --- | --- |
| `cases.jsonl` | 种子案例集：36 条真实、公开可查的 AI 漏洞/事故记录（每条一个 JSON 对象，一行一条） | CC-BY-4.0 |
| `taxonomy_crosswalk.csv` | 分类法对照表：29 行，覆盖 MITRE ATLAS 17 个顶层战术、OWASP LLM Top 10 2025/2026 全部 20 条、OWASP Agentic Top 10 2026 全部 10 条、NIST AI 100-2e2025 分类索引 19 个编号、AIID MIT 分类法 5 个风险域 | CC-BY-4.0 |

- **采集日期**：2026-12-23（本地，UTC−8）/ 2026-12-24（UTC）
- **采集者**：lucas-shuo-han（AI 辅助起草）
- **状态**：v0 草稿，未经同行评审

---

## 1. 采集方法

### 1.1 `cases.jsonl`

1. **AIID 来源（22 条，`origin_type = aiid_incident`）**
   - 从 AIID 官方快照页面（https://incidentdatabase.ai/research/snapshots/ ，页面显示最新快照为 `2026-12-21 10:06 AM · 170.32 MB · backup-20261221100610.tar.bz2`）下载该快照并解包。
   - 用脚本读取 `mongodump_full_snapshot/aiidprod/incidents.bson`（1,899 条 incident）与 `reports.csv`（7,798 行）；按关键词（chatbot、prompt injection、agent、Copilot、Grok、DeepSeek、jailbreak 等）筛选候选，再人工挑选与"AI 行为漏洞/事故"主题相关、公开影响较大的条目。
   - `title` 取自 AIID snapshot 的 incident `title`（仅对个别特殊字符做了 ASCII 化处理）；`date` 取 incident 的 `date` 字段（`date_basis = aiid_incident_date`）；`source_url` 为 `https://incidentdatabase.ai/cite/<incident_id>/`；`report_url` 为该事件在快照中的首条报道 URL。
   - 22 个 `cite` 页面在 2026-12-24 均以 `curl` 检查返回 HTTP 200。
2. **AVID 来源（13 条，`origin_type = avid_vulnerability`）**
   - 下载 `avidml/avid-db` 仓库 main 分支（zip，3,699,916 字节），读取 `vulnerabilities/2023/*.json`。
   - 选取 11 条 `classof = ATLAS Case Study` 记录（AML.CS0000、CS0001、CS0002、CS0003、CS0004、CS0006、CS0012、CS0013、CS0014、CS0015、CS0016）与 2 条 `LLM Evaluation` 记录（AVID-2023-V027、AVID-2023-V028），共 13 条。
   - `source_url` 为 GitHub 上该记录 JSON 的 blob URL（13 条均以 `curl` 检查返回 HTTP 200）；`secondary_url` 为 `https://avidml.org/database/<AVID-ID>/`（除 `AVID-2023-V028` 返回 404 外，其余 12 条均 200）；`date` 取记录中的 `published_date`（13 条均为 2023-03-31，`date_basis = avid_published_date`）。
3. **公开报道/CVE 来源（1 条，`origin_type = public_report`）**
   - `CVE-2025-32711`（Microsoft 365 Copilot "EchoLeak"）：经 NVD API 2.0（`services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-32711`）抓取，记录描述、CVSS v3.1 向量与分数、发布日期、参考链接。
4. **人工撰写字段（全部 36 条）**
   - `summary`（中文摘要）、`system`、`weakness_class`、`severity_*`、`mapped_refs`、`notes` 由本项目作者（AI 辅助）根据上述来源内容撰写与评分；`summary` 为改写而非逐字复制。
   - 严重度按 `spec/severity-rubric.md` 的 AIV-SS-0.1 规则计算：五项指标各取字母级别 → 分数 = 五项分值之和（5–16）→ 等级（13–16 Critical、10–12 High、7–9 Medium、5–6 Low）。每条均给出 `severity_rationale`。

### 1.2 `taxonomy_crosswalk.csv`

- **框架条目名称与编号**逐条对照官方来源核对：
  - MITRE ATLAS：官方数据仓库 `mitre-atlas/atlas-data` 的 `dist/v6/ATLAS-2026.12.yaml`（`version: 2026.12`，`modified-date: 2026-12-23`）。脚本解析战术 17 个、技术 141 个、子技术 99 个、缓解 44 个、案例研究 85 个；技术→战术关系取自文件 `relationships` 段（`achieves` 关系）。
  - OWASP LLM Top 10 2025 / 2026：`genai.owasp.org/llm-top-10/` 与 `genai.owasp.org/top-10-for-llm-applications-2026/`。
  - OWASP Top 10 for Agentic Applications 2026：`genai.owasp.org/top-10-for-agentic-applications-2026/`。
  - NIST AI 100-2e2025：`nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-2e2025.pdf` 中的 "Predictive AI and Generative AI Taxonomy Index"（编号如 `NISTAML.018`）。
  - AIID MIT 分类法：快照内 `classifications_MIT.csv` 的 7 个顶层 `Risk Domain` 字符串。
- **映射关系**（即"哪个条目对应哪个条目"）是作者（AI 辅助）的判断，不是任何官方发布的对照。`mapping_confidence` 列区分：
  - `direct`：官方名称/定义高度一致（如 LLM01 Prompt Injection ↔ ATLAS AML.T0051 LLM Prompt Injection ↔ NISTAML.018 Prompt Injection）。
  - `analyst`：作者判断的近似映射，或仅在部分维度对应（单元格内标注 `(partial)`）。
  - 留空：在本次核对中未找到对应条目（这本身是审计发现，例如 OWASP Agentic 的 ASI07/ASI08/ASI10 在另外四个框架中无直接对应）。

## 2. 每条数据如何验证

对 `cases.jsonl` 的任意一条，验证步骤如下（以 `AIV-2026-0007` 为例）：

```bash
# 1) 找到该条记录
grep '"aiv_id":"AIV-2026-0007"' data/cases.jsonl

# 2) 打开 source_url（AIID cite 页），核对标题、Incident Date、Description 与 report 数
curl -sI https://incidentdatabase.ai/cite/639/

# 3) 打开 report_url（首条报道），核对关键事实（判赔金额、日期等）
# 4) 在 sources.md 中查看该来源的抓取日期与说明
# 5) 核对 severity_vector 与 rubric：E:H=3, P:B=2, S:U=2, R:V=1, T:T=1 → 9 → Medium
```

- AVID 条目：打开 `source_url`（GitHub JSON）核对 `metadata.vuln_id`、`problemtype`、`description`、`references`；或在 `secondary_url`（avidml.org 条目页）查看渲染后的记录。
- CVE 条目：打开 `source_url`（NVD 页面）或调用 NVD API 核对描述与 CVSS。
- 交叉审计表：打开对应框架的 URL，搜索单元格中的编号/名称字符串即可核对；ATLAS 编号可在 `ATLAS-2026.12.yaml` 中直接 grep。

## 3. 字段说明（`cases.jsonl`）

必需字段（与任务约定一致）：

| 字段 | 说明 |
| --- | --- |
| `aiv_id` | `AIV-2026-NNNN`，按 `date` 升序分配（登记年份 2026，非事件年份） |
| `title` | 标题（AIID/AVID 来源的标题保留原英文） |
| `date` | 事件日期/公开日期，口径见 `date_basis` |
| `source_url` | 可访问的主来源 URL |
| `system` | 受影响系统/模型 |
| `weakness_class` | `AIV-W-xx` + 英文名（见 `spec/schema.md` 第 4 节） |
| `severity_initial` | 向量 + 分数 + 等级字符串 |
| `summary` | 中文摘要（本项目撰写） |
| `origin_type` | `aiid_incident` / `avid_vulnerability` / `public_report` |

附加字段：`date_basis`、`date_source`、`source_id`、`report_url`、`secondary_url`、`secondary_weakness_class`（如有）、`severity_vector`、`severity_breakdown`（五项字母 + score + tier）、`severity_rationale`、`mapped_refs`（atlas / owasp_llm_2025 / owasp_llm_2026 / owasp_agentic_2026 / nist_ai_100_2 / aiid_incident_ids / cve 等）、`verification`、`notes`。

## 4. 局限（务必阅读）

1. **不是随机样本**：案例为"有公开报道 + 可访问 URL + 与主题相关"的便利样本（convenience sample），2020–2023 年段因 AVID 的 13 条记录集中在 2023-03-31 而被人为放大，**不能**用于推断 AI 事故的真实分布或年际趋势。
2. **二手摘要**：AIID/AVID 的条目本身是对公开报道的汇编，原始报道可能有误；本数据集的 `summary` 又是对 AIID/AVID 摘要的中文改写，存在二次失真风险。关键数字（如 812.02 加元、27,162.79 加元、9.3 分）均取自来源摘要或 NVD，未独立核实原始法律文书。
3. **评分是单评分者、AI 辅助的初始评分**，未做多人一致性与校准；`spec/severity-rubric.md` 第 5 节已说明阈值可能偏松（36 条中 Critical 8 条、High 22 条、Medium 6 条、Low 0 条）。
4. **AVID 条目的 `date` 是收录日期（2023-03-31），不是事件发生日期**；AVID-2023-V028 的 avidml.org 条目页 404，仅有 GitHub JSON 与原始博客链接。
5. **AIID API 未使用**：AIID GraphQL 端点返回 `Forbidden - Invalid origin`，本数据集完全基于官方公开快照（2026-12-21）与 cite 页面。
6. **ATLAS 官网详情页不可直接抓取**（curl 返回 404，疑为前端路由），ATLAS 引用以官方数据仓库文件为准。
7. **不含可操作内容**：所有摘要与触发描述均为高层次描述，不含越狱串、绕过字符串或危险合成路径（AVID-2023-V004 的绕过字符串、AIID:1238 的越狱提示均未复现）。
8. **分类与映射是判断**：`weakness_class` 与 `mapped_refs` 是作者按 `data/taxonomy_crosswalk.csv` 的主题对照做的判断；跨框架名称/编号已核对，但"对应关系"可被质疑与修订。

## 5. 复现与校验

```bash
# 校验 JSON / JSONL / CSV 格式、行数、必需字段、枚举、本地链接
node scripts/validate.mjs
```

数据快照与仓库均会变化；本目录记录的是 2026-12-23/24 抓取时的状态。如需复现，请重新下载：
- AIID 快照：https://incidentdatabase.ai/research/snapshots/ （快照按周更新，文件名含时间戳）
- AVID 仓库：https://github.com/avidml/avid-db （main 分支）
- ATLAS 数据：https://github.com/mitre-atlas/atlas-data/blob/main/dist/v6/ATLAS-latest.yaml （当前指向 `ATLAS-2026.12.yaml`）
- NVD API：https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-32711

# AI Vulnerability Registry（AIV）— v0 公开研究草稿

> **一句话**：AI 安全有事故库、有分类法、有 Top 10，但缺少一个"模型行为漏洞"的实例级条目体系——本项目做一个诚实的 v0：交叉审计 + 条目规范提案 + 严重度 rubric + 种子案例集 + working paper 草稿。

**状态**：v0 工作草稿（2026-12-23），**未经同行评审**，由 AI 辅助起草，**不是**任何机构的标准或官方项目。
**主页**：[docs/index.html](docs/index.html)（启用 GitHub Pages 后为 https://lucas-shuo-han.github.io/ai-vuln-registry/ ）
**仓库**：https://github.com/lucas-shuo-han/ai-vuln-registry

---

## 1. 项目是什么

网络安全有 CVE（给每个漏洞一个唯一编号）、CWE（给弱点类型一个分类）、CVSS（给严重度一个分数），三者构成漏洞管理的共同语言。AI 安全这边有碎片：AI Incident Database（AIID）、AI Vulnerability Database（AVID）、MITRE ATLAS、OWASP LLM Top 10（2025/2026）、OWASP Top 10 for Agentic Applications 2026、NIST AI 100-2e2025、NIST AI RMF / AI 600-1、ISO/IEC 42001、Red Hat 的 CFE 提案、NVIDIA"反对给模型发 CVE"的立场——但没有统一、可复现、可打分、可持续的"模型行为漏洞"条目体系。

本项目做四件事（全部有可核验来源，见 [sources.md](sources.md)）：

1. **交叉审计**：基于 2026-12-23/24 实际抓取的公开数据（AIID 快照、AVID 仓库、ATLAS 2026.12 数据文件、OWASP 与 NIST 官方页面），做维度对照、覆盖矩阵、规模与活跃度对比，归纳五个结构性缺口。
2. **AIV 条目规范提案**：拟 `AIV-YYYY-NNNN` 编号、字段 schema（JSON Schema 2020-12）、8 状态生命周期、披露与治理流程。
3. **严重度 rubric（AIV-SS-0.1）**：五项指标（可利用性 / 所需权限 / 影响范围 / 可逆性 / 持续性），向量字符串 + 逐项理由，并用 5 个真实案例示范打分。
4. **种子数据**：36 条真实、公开可查、逐条带 URL 的案例（`data/cases.jsonl`）；29 行分类法对照表（`data/taxonomy_crosswalk.csv`）。

## 2. 为什么

- **有类型，没实例**：OWASP/ATLAS/NIST 给的是类目与技术；AIID 的记录单位是"事件"；AVID 的 vulnerability 记录 40 条、停在 2023 年。没有人给"某聊天机器人错误承诺 / 某智能体删库 / 某提示注入导致代码执行"这类**具体行为失效实例**一个跨生态可引用的编号与严重度。
- **严重度语言缺位**：CVSS 假设"有攻击者、有产品缺陷"，无法表达非对抗性失效（幻觉、错误建议）或"不可逆性/持续性"。
- **披露流程缺位**：AIID 是事后索引，不做厂商协调；AI 应用层修复常常"修了但没记录"（如 AIID Incident 1218 所述案例）。
- **清单编号漂移**：OWASP LLM Top 10 2026 版中只有 LLM01、LLM02 同时保持编号与名称——引用必须带版本。
- **立场分歧需要边界**：Red Hat 提议 CFE 编号（但其是否落地未查到公开证据）；NVIDIA 主张 CVE 属于框架与应用而非模型权重。AIV 选择"行为层实例登记、不向权重发 CVE"的中间路线。

## 3. 当前状态（2026-12-23）

| 交付物 | 状态 |
| --- | --- |
| working paper 草稿（中文正文，约 7,900 汉字 + 多张数据表，全文约 3.3 万字符） | 完成 v0，未经同行评审 |
| `spec/schema.json` / `spec/schema.md` | 完成 v0.1；JSON Schema 合法（由校验脚本检查） |
| `spec/severity-rubric.md` | 完成 v0.1；5 个真实案例示范；**未做多人校准** |
| `data/cases.jsonl` | 36 条（AIID 22 / AVID 13 / 公开报道-CVE 1）；每条带可访问 URL |
| `data/taxonomy_crosswalk.csv` | 29 行；覆盖 ATLAS 17/17 战术、OWASP LLM 2025 10/10、LLM 2026 10/10、Agentic 10/10、NIST 19 个索引编号、AIID MIT 5/7 域 |
| `docs/index.html` | 单文件主页（内联 CSS，无外部 CDN） |
| `sources.md` | 25 组来源 + 未获取到/存疑事项清单 |

**明确未获取到 / 待核实**：
- ISO/IEC 42001:2023 官方页面（iso.org）返回 HTTP 403，细节待核实。
- CFE 是否已有可运行项目/注册库：未检索到公开证据，仅有 Red Hat 2025-01-27 博客提案。
- cve.org 现行官网为前端渲染，CVE 背景以归档页与官方 schema 仓库为准。
- ATLAS 官网详情页对脚本抓取返回 404，ATLAS 引用以官方数据仓库 `ATLAS-2026.12.yaml` 为准。
- AVID 条目页 `AVID-2023-V028` 返回 404，该条来源改用 GitHub JSON。

## 4. 目录导航

```
ai-vuln-registry/
├── README.md                     ← 本文件
├── DISCLAIMER.md                 ← 免责声明（非官方、可能含错、AI 协助起草）
├── CONTRIBUTING.md               ← 如何贡献
├── CITATION.cff                  ← 引用信息（作者 lucas-shuo-han，AI-assisted draft）
├── LICENSE                       ← 文稿与数据：CC-BY-4.0；脚本：MIT
├── sources.md                    ← 所有引用 URL + 访问日期 + 存疑事项
├── paper/
│   └── working-paper.md          ← working paper 草稿（中文，含 [n] 引用）
├── spec/
│   ├── schema.json               ← AIV 条目 JSON Schema（2020-12）
│   ├── schema.md                 ← 字段说明、AIV-W 类别、与 CVE JSON 5 的对照、示例
│   └── severity-rubric.md        ← AIV-SS-0.1 严重度 rubric + 5 个真实案例打分
├── data/
│   ├── cases.jsonl               ← 36 条种子案例（每行一条 JSON）
│   ├── taxonomy_crosswalk.csv    ← 29 行跨框架对照表
│   └── README.md                 ← 采集方法、验证方式、局限
├── docs/
│   └── index.html                ← 单文件项目主页（GitHub Pages）
└── scripts/
    └── validate.mjs              ← 格式与本地链接自检脚本（MIT）
```

## 5. 关键数字（速览）

- **AIID**（2026-12-21 快照）：1,899 incidents；7,798 reports；2,478 个来源域名；周级快照 170.32 MB。
- **AVID**（2026-12-24 抓取 main）：40 vulnerabilities（AIID Incident 18、ATLAS Case Study 16、LLM Evaluation 6）；1,745 reports（CVE Entry 1,098、LLM Evaluation 550、Third-party Report 96、空 1）；最近提交 2026-03-26。
- **MITRE ATLAS**（2026.12）：17 tactics；141 techniques；99 sub-techniques；44 mitigations；85 case studies。
- **OWASP LLM Top 10**：2025 与 2026 两版各 10 条；2026 版仅 LLM01、LLM02 保持编号与名称。
- **OWASP Agentic Top 10 2026**：10 条（ASI01–ASI10），2025-12-09 发布，100+ 专家同行评审。
- **AIV 种子案例**：36 条；Critical 8 / High 22 / Medium 6 / Low 0；从 2016 到 2026；15 个 AIV-W 类别中覆盖 11 个（W-08、W-10、W-11、W-12 为 0）。

## 6. 如何贡献

见 [CONTRIBUTING.md](CONTRIBUTING.md)。最需要的贡献：

1. 对 `spec/schema.json`、`spec/schema.md`、`spec/severity-rubric.md` 提 Issue / PR；
2. 补充种子案例（尤其 W-08 无界消耗、W-10 模型提取、W-11 身份与权限滥用、W-12 记忆投毒），每条必须带可访问 URL，**宁少勿假**；
3. 参与评分校准（多人独立打分）；
4. 修正任何事实错误——请附来源 URL。

## 7. 许可

- 文稿与数据（`paper/`、`spec/`、`data/`、`docs/`、根目录 Markdown）：**CC-BY-4.0**（见 [LICENSE](LICENSE)）。
- 脚本（`scripts/`）：**MIT**。
- 第三方来源（AIID、AVID、ATLAS、OWASP、NIST、Red Hat、NVIDIA 等）的内容仍归各自权利人；本项目仅引用与改写事实，不复制其受版权保护的全文。

## 8. 免责声明（摘要）

本项目为非官方研究草稿：不代表任何机构、未被同行评审、可能包含错误（含 AI 生成内容引入的错误）；数据与评分仅为研究用途，不得作为合规、采购、保险或法律依据。完整声明见 [DISCLAIMER.md](DISCLAIMER.md)。

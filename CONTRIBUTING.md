# 贡献指南（Contributing）

感谢你愿意帮这个 v0 草稿变得更好。本项目是单人维护的公开研究草稿，**最重要的规则只有一条：绝不编造。**

## 可以贡献什么

| 类型 | 说明 | 入口 |
| --- | --- | --- |
| 事实纠错 | 任何数字、日期、引用、名称与来源不符 | Issue（请附来源 URL 与抓取日期） |
| 规范修订 | `spec/schema.json`、`spec/schema.md`、`spec/severity-rubric.md` 的字段、类别、阈值、流程 | Issue 讨论后提 PR |
| 新增案例 | 补充 `data/cases.jsonl`，优先 W-08 无界消耗、W-10 模型提取/隐私推断、W-11 智能体身份与权限滥用、W-12 记忆与上下文投毒（当前为 0）以及 2024–2026 年未被收录的 LLM/智能体漏洞 | PR（格式见下） |
| 对照表修订 | 增加/修正 `data/taxonomy_crosswalk.csv` 行（须核对官方页面） | PR |
| 评分校准 | 对现有 36 条案例独立打分，报告与 `severity_initial` 的差异 | Issue 贴出你的向量与理由 |
| 翻译/排版 | 英文摘要、错别字、失效链接 | PR |

## 提交案例的硬性要求

1. **必须带至少一个可访问的公开 URL**（`source_url`），并在 PR 描述里说明你何时检查过它可访问。
2. **不得编造**：数字、日期、系统名称、厂商回应都必须能在来源中找到；找不到就写"未知"或删掉，不要推测。宁少勿假。
3. **不得包含可操作的危险内容**：不写越狱串、绕过字符串、恶意代码、危险合成路径或逐字攻击步骤；`summary` 与任何触发描述只做高层次说明。
4. **不收录未公开的第三方隐私数据**，不收录仅来自单一匿名爆料且无法核验的指控。
5. **`cases.jsonl` 一行一条 JSON**，至少包含以下字段（与现有条目一致）：

```json
{
  "aiv_id": "AIV-2026-0037",
  "title": "...",
  "date": "YYYY-MM-DD",
  "source_url": "https://...",
  "system": "...",
  "weakness_class": "AIV-W-xx <英文名>",
  "severity_initial": "AIV-SS:0.1/E:?/P:?/S:?/R:?/T:? = N/16 (Tier)",
  "summary": "中文摘要（自己的话，不逐字复制来源）",
  "origin_type": "aiid_incident | avid_vulnerability | public_report"
}
```

  并建议附上 `severity_breakdown`、`severity_rationale`、`mapped_refs`、`verification`。`aiv_id` 由维护者分配时，可先写 `AIV-2026-XXXX` 占位并在 PR 中说明。
6. **评分须符合 `spec/severity-rubric.md`**：给出五项字母与逐项理由；分数 = 五项之和；等级按 13–16 / 10–12 / 7–9 / 5–6 映射。若你认为 rubric 本身有问题，请同时提 rubric 的 Issue。

## 提交前自检

```bash
node scripts/validate.mjs
```

该脚本检查：JSON Schema 自身可解析、`cases.jsonl` 每行可解析且字段/枚举/评分一致、`taxonomy_crosswalk.csv` 列数一致且每行有来源 URL、README/文档中的相对链接存在。

## 署名与许可

- 提交即表示你同意你的贡献以 **CC-BY-4.0**（文稿与数据）或 **MIT**（脚本）许可发布。
- 请在 PR 中列出你引用的所有新来源（URL + 访问日期），维护者会同步登记到 `sources.md`。
- 对涉及具体厂商的条目，作者应声明是否存在利益冲突。

## 行为准则

- 对事不对人；对事实错误直接指出并给来源。
- 不把本项目当作攻击任何厂商或个人的工具；不提交未协调披露的敏感漏洞细节（请先走 `spec/schema.md` 第 5.5 节的协调流程或联系维护者）。

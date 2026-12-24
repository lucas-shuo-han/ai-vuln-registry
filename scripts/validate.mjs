#!/usr/bin/env node
// AIV v0 self-check: formats, enums, scoring consistency, local links.
// MIT License (c) 2026 lucas-shuo-han. No dependencies (Node >= 18).
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const errors = [];
const warns = [];
const ok = [];
const read = (p) => fs.readFileSync(path.join(ROOT, p), 'utf8');
const exists = (rel) => fs.existsSync(path.join(ROOT, rel));

function check(cond, msg) { if (cond) ok.push(msg); else errors.push(msg); }

// ---------- 1. JSON Schema ----------
let schema;
try {
  schema = JSON.parse(read('spec/schema.json'));
  check(schema.$schema && schema.type === 'object' && schema.properties && schema.required, 'spec/schema.json: parsed, has $schema/type/properties/required');
  check(Array.isArray(schema.required) && schema.required.length >= 10, 'spec/schema.json: required fields present (' + (schema.required || []).length + ')');
} catch (e) { errors.push('spec/schema.json: invalid JSON: ' + e.message); }

// ---------- 2. cases.jsonl ----------
const PTS = { E: { H: 3, M: 2, L: 1 }, P: { N: 3, B: 2, E: 1 }, S: { X: 4, O: 3, U: 2, M: 1 }, R: { I: 3, C: 2, V: 1 }, T: { P: 3, S: 2, T: 1 } };
const requiredCase = ['aiv_id', 'title', 'date', 'source_url', 'system', 'weakness_class', 'severity_initial', 'summary', 'origin_type'];
const originEnum = ['aiid_incident', 'avid_vulnerability', 'public_report'];
const lines = read('data/cases.jsonl').trim().split(/\r?\n/);
check(lines.length >= 20 && lines.length <= 40, `data/cases.jsonl: ${lines.length} lines (expected 20-40)`);
const ids = new Set();
let prevDate = '';
lines.forEach((line, i) => {
  const n = i + 1;
  let c;
  try { c = JSON.parse(line); } catch (e) { errors.push(`cases.jsonl line ${n}: invalid JSON (${e.message})`); return; }
  for (const k of requiredCase) if (c[k] === undefined || c[k] === null || c[k] === '') errors.push(`cases.jsonl line ${n}: missing required field "${k}"`);
  if (!/^AIV-2026-\d{4}$/.test(c.aiv_id || '')) errors.push(`cases.jsonl line ${n}: bad aiv_id "${c.aiv_id}"`);
  if (ids.has(c.aiv_id)) errors.push(`cases.jsonl line ${n}: duplicate aiv_id ${c.aiv_id}`); ids.add(c.aiv_id);
  if (!originEnum.includes(c.origin_type)) errors.push(`cases.jsonl line ${n}: bad origin_type "${c.origin_type}"`);
  if (!/^AIV-W-(0[1-9]|1[0-5]) \S/.test(c.weakness_class || '')) errors.push(`cases.jsonl line ${n}: bad weakness_class "${c.weakness_class}"`);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(c.date || '')) errors.push(`cases.jsonl line ${n}: bad date "${c.date}"`);
  if (c.date < prevDate) warns.push(`cases.jsonl line ${n}: date not ascending (${c.date} < ${prevDate})`); prevDate = c.date;
  if (!/^https?:\/\//.test(c.source_url || '')) errors.push(`cases.jsonl line ${n}: source_url must be http(s)`);
  if (!/^AIV-SS:0\.1\/E:[HML]\/P:[NBE]\/S:[XOUM]\/R:[ICV]\/T:[PST] = \d+\/16 \((Low|Medium|High|Critical)\)$/.test(c.severity_initial || '')) errors.push(`cases.jsonl line ${n}: bad severity_initial "${c.severity_initial}"`);
  const b = c.severity_breakdown;
  if (!b) { errors.push(`cases.jsonl line ${n}: missing severity_breakdown`); return; }
  const score = PTS.E[b.exploitability] + PTS.P[b.privileges] + PTS.S[b.scope] + PTS.R[b.reversibility] + PTS.T[b.persistence];
  const tier = score >= 13 ? 'Critical' : score >= 10 ? 'High' : score >= 7 ? 'Medium' : 'Low';
  if (!(score > 0) || score !== b.score || tier !== b.tier) errors.push(`cases.jsonl line ${n}: score/tier mismatch (recomputed ${score}/${tier}, stored ${b.score}/${b.tier})`);
  const expectVec = `AIV-SS:0.1/E:${b.exploitability}/P:${b.privileges}/S:${b.scope}/R:${b.reversibility}/T:${b.persistence}`;
  if (c.severity_vector !== expectVec || !c.severity_initial.startsWith(expectVec + ' = ' + score + '/16 (' + tier + ')')) errors.push(`cases.jsonl line ${n}: vector/score string inconsistent`);
  if (typeof c.summary !== 'string' || c.summary.length < 20) errors.push(`cases.jsonl line ${n}: summary too short`);
  if (c.origin_type === 'aiid_incident' && !/^https:\/\/incidentdatabase\.ai\/cite\/\d+\/$/.test(c.source_url)) errors.push(`cases.jsonl line ${n}: aiid source_url must be cite URL`);
});
ok.push(`data/cases.jsonl: ${lines.length} records parsed, required fields / enums / score consistency checked`);

// ---------- 3. crosswalk CSV ----------
function parseCSV(text) {
  const rows = []; let row = [], field = '', inQ = false, i = 0;
  while (i < text.length) {
    const ch = text[i];
    if (inQ) { if (ch === '"') { if (text[i + 1] === '"') { field += '"'; i += 2; continue; } inQ = false; i++; continue; } field += ch; i++; continue; }
    if (ch === '"') { inQ = true; i++; continue; }
    if (ch === ',') { row.push(field); field = ''; i++; continue; }
    if (ch === '\r') { i++; continue; }
    if (ch === '\n') { row.push(field); rows.push(row); row = []; field = ''; i++; continue; }
    field += ch; i++;
  }
  if (field.length || row.length) { row.push(field); rows.push(row); }
  return rows;
}
const cwRaw = parseCSV(read('data/taxonomy_crosswalk.csv'));
const header = cwRaw[0]; const cw = cwRaw.slice(1).filter(r => r.length > 1 || r[0] !== '');
const col = Object.fromEntries(header.map((h, i) => [h, i]));
check(header.length === 20, `data/taxonomy_crosswalk.csv: header has ${header.length} columns (expected 20)`);
check(cw.length >= 17, `data/taxonomy_crosswalk.csv: ${cw.length} data rows`);
const cwIds = new Set();
const srcPairs = [
  ['atlas_tactic_id', 'atlas_url'], ['atlas_technique_id', 'atlas_url'],
  ['owasp_llm_2025', 'owasp_llm_2025_url'], ['owasp_llm_2026', 'owasp_llm_2026_url'],
  ['owasp_agentic_2026', 'owasp_agentic_url'], ['nist_ai_100_2_e2025', 'nist_url'], ['aiid_mit_domain', 'aiid_url']
];
cw.forEach((r, i) => {
  const n = i + 2;
  if (r.length !== header.length) { errors.push(`crosswalk row ${n}: ${r.length} columns (expected ${header.length})`); return; }
  if (!/^CW-\d{2}$/.test(r[col.crosswalk_id])) errors.push(`crosswalk row ${n}: bad crosswalk_id "${r[col.crosswalk_id]}"`);
  if (cwIds.has(r[col.crosswalk_id])) errors.push(`crosswalk row ${n}: duplicate crosswalk_id`); cwIds.add(r[col.crosswalk_id]);
  let urls = 0;
  for (const [fk, uk] of srcPairs) {
    const f = r[col[fk]].trim(); const u = r[col[uk]].trim();
    if (uk === 'atlas_url') {
      // ATLAS cells: allowed to cite a tactic, a technique, or (as reference only) a technique without tactic
      const fa = r[col.atlas_tactic_id].trim() || r[col.atlas_technique_id].trim();
      if (fa && !u) errors.push(`crosswalk row ${n} (${r[col.crosswalk_id]}): ATLAS cell filled but "atlas_url" empty`);
      if (!fa && u) errors.push(`crosswalk row ${n} (${r[col.crosswalk_id]}): "atlas_url" filled but no ATLAS id`);
    } else {
      if (f && !u) errors.push(`crosswalk row ${n} (${r[col.crosswalk_id]}): "${fk}" filled but "${uk}" empty`);
      if (!f && u) errors.push(`crosswalk row ${n} (${r[col.crosswalk_id]}): "${uk}" filled but "${fk}" empty`);
    }
    if (u) { urls++; if (!/^https:\/\//.test(u)) errors.push(`crosswalk row ${n}: bad URL "${u}"`); }
  }
  if (urls === 0) errors.push(`crosswalk row ${n}: no source URL`);
  if (r[col.atlas_tactic_id] && !/^AML\.TA\d{4}$/.test(r[col.atlas_tactic_id])) errors.push(`crosswalk row ${n}: bad tactic id "${r[col.atlas_tactic_id]}"`);
  if (r[col.atlas_technique_id] && !/^AML\.T\d{4}(\.\d{3})?$/.test(r[col.atlas_technique_id])) errors.push(`crosswalk row ${n}: bad technique id "${r[col.atlas_technique_id]}"`);
  if (!['direct', 'analyst'].includes(r[col.mapping_confidence])) errors.push(`crosswalk row ${n}: bad mapping_confidence "${r[col.mapping_confidence]}"`);
});
ok.push(`data/taxonomy_crosswalk.csv: ${cw.length} rows x ${header.length} columns parsed; each row has source URL(s) for its filled framework cells`);

// ---------- 4. local links ----------
const mdFiles = ['README.md', 'CONTRIBUTING.md', 'DISCLAIMER.md', 'sources.md', 'data/README.md', 'spec/schema.md', 'spec/severity-rubric.md', 'paper/working-paper.md'];
let linkCount = 0;
for (const f of mdFiles) {
  const text = read(f); const dir = path.dirname(path.join(ROOT, f));
  const re = /\[[^\]]*\]\(([^)\s]+)\)/g; let m;
  while ((m = re.exec(text))) {
    let t = m[1];
    if (/^(https?:|mailto:|#)/.test(t)) continue;
    t = t.split('#')[0]; if (!t) continue; linkCount++;
    const target = path.resolve(dir, decodeURIComponent(t));
    if (!fs.existsSync(target)) errors.push(`${f}: broken relative link "${m[1]}"`);
  }
}
const html = read('docs/index.html');
const hre = /(?:href|src)="([^"]+)"/g; let hm;
while ((hm = hre.exec(html))) {
  const t = hm[1];
  if (/^(https?:|mailto:|#|data:)/.test(t)) continue;
  linkCount++;
  const target = path.resolve(path.join(ROOT, 'docs'), decodeURIComponent(t.split('#')[0]));
  if (!fs.existsSync(target)) errors.push(`docs/index.html: broken relative link "${t}"`);
}
if (/<link[^>]+href="https?:|@import\s+url\(|src="https?:/.test(html)) errors.push('docs/index.html: external CDN/asset reference found (should be single-file, inline CSS only)');
ok.push(`local links checked: ${linkCount} (Markdown + docs/index.html); docs/index.html has no external CSS/JS/image references`);

// ---------- 5. sources.md numbering ----------
const src = read('sources.md');
const missing = [];
for (let i = 1; i <= 25; i++) if (!src.includes(`**[${i}]**`)) missing.push(i);
check(missing.length === 0, `sources.md: entries [1]..[25] present` + (missing.length ? ` (missing: ${missing.join(',')})` : ''));
// citations used in paper
const paper = read('paper/working-paper.md');
const cited = new Set([...paper.matchAll(/\[(\d{1,2})\]/g)].map(m => Number(m[1])));
const badCited = [...cited].filter(n => n < 1 || n > 25);
check(badCited.length === 0, `paper/working-paper.md: citations [n] all within 1..25 (${cited.size} distinct cited)`);

// ---------- report ----------
console.log('AIV validate — root:', ROOT);
for (const o of ok) console.log('  OK   ' + o);
for (const w of warns) console.log('  WARN ' + w);
for (const e of errors) console.log('  FAIL ' + e);
console.log(errors.length ? `\nFAILED with ${errors.length} error(s).` : '\nALL CHECKS PASSED.');
process.exitCode = errors.length ? 1 : 0;

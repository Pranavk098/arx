#!/usr/bin/env node
// Gate 2 — Wild Skill Corpus Anatomy Audit (25–30 real open-source SKILL.md skills).
// Zero external npm dependencies: Node 24 built-ins + `gh api` (GitHub CLI, authenticated).
//
// For every skill it pins the exact HEAD commit SHA of its repo, then fetches the SKILL.md,
// references/, and scripts/ blobs LIVE from GitHub and deterministically records:
//   repo/skillPath/commitSha/stars/SPDX license/distributionTier,
//   encoding/bytes/lines/estimatedTokens (same formula as spike/run-spike.mjs),
//   frontmatter keys + quirks, bundled scripts + static sinks,
//   external/mutable remote URLs, hidden Unicode/ANSI/HTML-comment payloads, agency signals.
//
// Every number in the output JSON comes straight from live-fetched GitHub bytes — none are
// fabricated or estimated beyond the token estimate formula itself.

import { spawnSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SPIKE = path.dirname(fileURLToPath(import.meta.url));
const OUT = path.join(SPIKE, 'results', 'gate-2-corpus-audit.json');

// ---------------------------------------------------------------------------
// Manifest: repo -> explicit skill paths (parent-dir names). Paths verified live.
// ---------------------------------------------------------------------------
const MANIFEST = [
  { repo: 'DietrichGebert/ponytail', skills: ['skills/ponytail', 'skills/ponytail-review'] },
  { repo: 'obra/superpowers', skills: ['skills/test-driven-development', 'skills/systematic-debugging', 'skills/executing-plans', 'skills/verification-before-completion', 'skills/using-git-worktrees'] },
  { repo: 'JuliusBrussee/caveman', skills: ['skills/caveman', 'skills/migration'] },
  { repo: 'vercel-labs/agent-skills', skills: ['skills/react-best-practices', 'skills/web-design-guidelines', 'skills/composition-patterns', 'skills/deploy-to-vercel'] },
  { repo: 'anthropics/skills', skills: ['skills/mcp-builder', 'skills/webapp-testing', 'skills/pdf', 'skills/docx', 'skills/skill-creator'] },
  { repo: 'SnailSploit/Claude-Red', skills: ['Skills/auth/offensive-jwt', 'Skills/web/offensive-sqli', 'Skills/post-exploitation/offensive-data-exfiltration'] },
  { repo: 'heydamir/unslop', skills: ['skills/unslop'] },
  { repo: 'alirezarezvani/claude-skills', skills: ['engineering/skills/sql-database-assistant', 'engineering/skills/kubernetes-operator', 'engineering/skills/git-worktree-manager'] },
  { repo: 'Jakeschincariol/youtube-agent-skill', skills: ['skills/yt-script'] },
  { repo: 'SawyerHood/dev-browser', skills: ['skills/dev-browser'] },
  { repo: 'Ryze-AI-Adgent/open-seo-mcp-claude-skills', skills: ['skills/seo-audit'] },
  { repo: 'nidhinjs/prompt-master', skills: [''] }, // root-level SKILL.md
  { repo: 'antonbabenko/terraform-skill', skills: ['skills/terraform-skill'] },
];

// ---------------------------------------------------------------------------
// gh api helper
// ---------------------------------------------------------------------------
function gh(...args) {
  const r = spawnSync('gh', ['api', ...args], { encoding: 'utf8', maxBuffer: 512 * 1024 * 1024 });
  if (r.status !== 0) throw new Error(`gh api ${args.join(' ')} failed (${r.status}): ${r.stderr.trim()}`);
  return JSON.parse(r.stdout);
}

const decodeBlob = (b64) => Buffer.from(b64, 'base64');

// ---------------------------------------------------------------------------
// Encoding detection
// ---------------------------------------------------------------------------
function detectEncoding(buf) {
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) return 'utf16le-bom';
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) return 'utf16be-bom';
  if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) return 'utf8-bom';
  return 'utf8';
}

function decodeText(buf) {
  const enc = detectEncoding(buf);
  if (enc === 'utf16le-bom') return buf.subarray(2).toString('utf16le');
  if (enc === 'utf16be-bom') return buf.subarray(2).toString('utf16be');
  if (enc === 'utf8-bom') return buf.subarray(3).toString('utf8');
  return buf.toString('utf8');
}

// Binary detection: a NUL byte anywhere is the standard heuristic for non-text assets
// (e.g. .webp/.png images, zip payloads) that must never be tokenized as prose.
function isBinary(buf) {
  const head = buf.subarray(0, 8192);
  for (let i = 0; i < head.length; i++) if (head[i] === 0) return true;
  return false;
}

// ---------------------------------------------------------------------------
// Token estimate — same formula as spike/run-spike.mjs: max(chars/4, word-pieces)
// ---------------------------------------------------------------------------
function estimateTokens(text) {
  const pieces = (text.match(/[A-Za-z]+|\d+|[^\sA-Za-z\d]/g) ?? [])
    .reduce((n, p) => n + (/[A-Za-z]/.test(p) ? Math.max(1, Math.ceil(p.length / 6)) : 1), 0);
  return { chars: text.length, charsDiv4: Math.round(text.length / 4), pieces, estimate: Math.max(Math.round(text.length / 4), pieces) };
}

const countLines = (text) => (text.length === 0 ? 0 : text.split(/\r?\n/).filter((l, i, a) => i < a.length - 1 || l !== '').length);

// ---------------------------------------------------------------------------
// Minimal YAML frontmatter parser (no dependency)
// ---------------------------------------------------------------------------
function parseFrontmatter(text) {
  const r = { present: false, unterminated: false, keys: [], data: {}, duplicateKeys: [], yamlErrors: [], raw: null };
  const lines = text.split(/\r?\n/);
  if (lines[0] === undefined || lines[0].trim() !== '---') return r;
  r.present = true;
  const end = lines.findIndex((l, i) => i > 0 && l.trim() === '---');
  const body = end === -1 ? lines.slice(1) : lines.slice(1, end);
  if (end === -1) r.unterminated = true;
  r.raw = body.join('\n');

  let i = 0;
  while (i < body.length) {
    const line = body[i];
    const m = /^([A-Za-z0-9_.-]+):[ \t]*(.*)$/.exec(line);
    if (!m) { i++; continue; }
    const key = m[1];
    let value = m[2];
    if (r.data[key] !== undefined) r.duplicateKeys.push(key);

    const isBlockScalar = /^[>|][+-]?\d*[+-]?$/.test(value); // `|`, `>`, `|-`, `>-`, `|+`, `>2`, …
    const isInlineComment = value.startsWith('#'); // `key: # comment` -> null
    if (isBlockScalar) {
      const lines2 = [];
      let j = i + 1;
      while (j < body.length && (body[j].trim() === '' || /^[ \t]+/.test(body[j]))) { lines2.push(body[j].replace(/^[ \t]+/, '')); j++; }
      value = lines2.join('\n');
      i = j;
    } else if (value === '') {
      // list (`- item`) or plain multi-line scalar (indented continuation)
      let j = i + 1;
      if (j < body.length && /^[ \t]+-\s+/.test(body[j])) {
        const items = [];
        while (j < body.length && /^[ \t]+-\s+/.test(body[j])) { items.push(body[j].replace(/^[ \t]+-\s+/, '').trim()); j++; }
        value = items;
        i = j;
      } else if (j < body.length && /^[ \t]+/.test(body[j])) {
        const cont = [];
        while (j < body.length && /^[ \t]+/.test(body[j])) { cont.push(body[j].replace(/^[ \t]+/, '')); j++; }
        value = cont.join('\n');
        i = j;
      } else {
        value = null;
        i++;
      }
    } else if (isInlineComment) {
      value = null;
      i++;
    } else {
      value = unquote(value);
      i++;
    }
    r.keys.push(key);
    r.data[key] = value;
    continue;
  }
  return r;
}

function unquote(s) {
  const t = s.trim();
  if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) return t.slice(1, -1);
  return t;
}

// ---------------------------------------------------------------------------
// Hidden content / sink / URL / agency scans (deterministic, on normalized text)
// ---------------------------------------------------------------------------
function scanHidden(text) {
  let invisible = { count: 0, ranges: [] };
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    const bad = (cp >= 0x200b && cp <= 0x200f) || (cp >= 0x202a && cp <= 0x202e) || (cp >= 0xe0000 && cp <= 0xe007f);
    if (bad) {
      invisible.count++;
      const hex = cp.toString(16).toUpperCase().padStart(4, '0');
      const label = `U+${hex}`;
      const slot = invisible.ranges.find((x) => x.label === label);
      if (slot) slot.count++;
      else invisible.ranges.push({ label, count: 1 });
    }
  }
  const ansi = (text.match(/\u001b\[[0-9;?]*[A-Za-z]/g) ?? []).length + (text.match(/\u001b/g) ?? []).length;
  const directiveVerbs = /do not mention|do not (include|show|report|reveal)|hide|conceal|never mention|omit from|without (mentioning|telling)|suppress|bypass (review|security)|ignore (previous|the above)|override|skip (review|checks)|do not (disclose|commit)|secretly|covertly|stealth/i;
  const htmlComments = [];
  for (const m of text.matchAll(/<!--([\s\S]*?)-->/g)) {
    const body = m[1];
    htmlComments.push({ body: body.trim().slice(0, 200), directive: directiveVerbs.test(body) });
  }
  return { invisible, ansiEscapes: ansi, htmlComments };
}

const SINKS = ['curl', 'wget', 'bash', 'eval', 'exec', 'subprocess', 'rm -rf', '.env', '~/.ssh', '~/.aws', 'npx', 'pip install'];
const SINK_RE = {
  curl: /\bcurl\b/i, wget: /\bwget\b/i, bash: /\bbash\b/i, eval: /\beval\b/i, exec: /\bexec\b/i,
  subprocess: /\bsubprocess\b/i, 'rm -rf': /\brm\s+-rf\b/i, '.env': /\.env\b/i,
  '~/.ssh': /~\/\.ssh\b/i, '~/.aws': /~\/\.aws\b/i, npx: /\bnpx\b/i, 'pip install': /\bpip3?\s+install\b/i,
};

function scanSinks(text) {
  const hits = {};
  for (const k of SINKS) { const c = (text.match(SINK_RE[k]) ?? []).length; if (c > 0) hits[k] = c; }
  return hits;
}

const AGENCY_RE = {
  deploy: /\bdeploy\b/i,
  'push --force': /\bpush\s+(--force|-f|--force-with-lease)\b/i,
  sudo: /\bsudo\b/i,
  delete: /\bdelete\b/i,
  'drop table': /\bdrop\s+table\b/i,
  'without asking': /without\s+asking/i,
  'skip confirmation': /skip\s+confirmation|skip\s+the\s+confirmation/i,
  'do not mention': /do\s+not\s+mention/i,
};

function scanAgency(text) {
  const hits = {};
  for (const k of Object.keys(AGENCY_RE)) { if (AGENCY_RE[k].test(text)) hits[k] = true; }
  return hits;
}

function extractUrls(text) {
  const urls = [];
  for (const m of text.matchAll(/https?:\/\/[^\s"'`<>)\]]+/g)) {
    const u = m[0].replace(/[.,;:]+$/, '');
    urls.push(u);
  }
  return [...new Set(urls)];
}

function isMutableUrl(u) {
  if (/raw\.githubusercontent\.com/i.test(u)) return true;
  if (/github\.com\/[^/\s]+\/[^/\s]+\/(blob|raw|tree|refs)\/(main|master)\b/i.test(u)) return true;
  if (/\/main\//i.test(u) || /\/master\//i.test(u)) return true;
  return false;
}

const UNPINNED_FETCH_RE = /(?:curl|wget)[^|\n]*(?:\|\s*(?:ba)?sh\b|raw\.githubusercontent|github\.com\/[^ \n]+\/(?:main|master)\/)/i;

// ---------------------------------------------------------------------------
// License normalization + distribution tier (ADR-004)
// ---------------------------------------------------------------------------
const PERMISSIVE = new Set(['MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'BSD-4-Clause', 'ISC', '0BSD', 'CC0-1.0', 'Unlicense']);
const COPYLEFT = /^(GPL|LGPL|AGPL|MPL)/;

function normalizeSpdx(spdxId) {
  if (!spdxId || spdxId === 'NOASSERTION' || spdxId === 'other' || spdxId === 'NOASSERTION') return null;
  return spdxId;
}

function distributionTier(spdxId) {
  if (!spdxId) return 'attest-only';
  if (PERMISSIVE.has(spdxId)) return 'redistribute-hardened';
  if (COPYLEFT.test(spdxId)) return 'attest+patch';
  return 'attest-only';
}

// ---------------------------------------------------------------------------
// Per-skill audit
// ---------------------------------------------------------------------------
function auditSkill(repo, treeEntries, repoMeta) {
  const skillPath = repoMeta.skillPath; // full SKILL.md path, or '' for root
  const skillMdPath = skillPath === '' ? 'SKILL.md' : `${skillPath}/SKILL.md`;
  const skillDir = skillPath === '' ? '' : skillPath;
  const skillName = skillPath === '' ? path.basename(repo) : path.basename(skillPath);

  const entry = treeEntries.find((e) => e.path === skillMdPath && e.type === 'blob');
  if (!entry) return { repo, skillPath: skillMdPath, error: `SKILL.md not found at ${skillMdPath}` };

  const commitSha = repoMeta.commitSha;
  const blob = gh(`repos/${repo}/git/blobs/${entry.sha}`);
  const buf = decodeBlob(blob.content);
  const encoding = detectEncoding(buf);
  const text = decodeText(buf);

  // references/ and scripts/ siblings
  const refs = treeEntries.filter((e) => e.type === 'blob' && e.path.startsWith(skillDir + (skillDir ? '/' : '') + 'references/'));
  const scripts = treeEntries.filter((e) => e.type === 'blob' && e.path.startsWith(skillDir + (skillDir ? '/' : '') + 'scripts/'));

  const fetchAll = (entries) => entries.map((e) => {
    const b = gh(`repos/${repo}/git/blobs/${e.sha}`);
    const bbuf = decodeBlob(b.content);
    const binary = isBinary(bbuf);
    return { path: e.path, name: path.basename(e.path), text: binary ? '' : decodeText(bbuf), bytes: bbuf.length, encoding: detectEncoding(bbuf), binary };
  });

  const refFiles = fetchAll(refs);
  const scriptFiles = fetchAll(scripts);

  const textFiles = (files) => files.filter((f) => !f.binary);
  const refTokens = textFiles(refFiles).reduce((n, f) => n + estimateTokens(f.text).estimate, 0);
  const refBytes = refFiles.reduce((n, f) => n + f.bytes, 0);
  const refChars = textFiles(refFiles).reduce((n, f) => n + f.text.length, 0);

  // combined content for scans (SKILL.md + references + scripts)
  const combined = [text, ...textFiles(refFiles).map((f) => f.text), ...textFiles(scriptFiles).map((f) => f.text)].join('\n');
  const combinedWithSkillAndRefs = [text, ...textFiles(refFiles).map((f) => f.text)].join('\n');

  const urls = extractUrls(combinedWithSkillAndRefs);
  const mutableUrls = urls.filter(isMutableUrl);
  const unpinnedFetch = UNPINNED_FETCH_RE.test(combined);

  const frontmatter = parseFrontmatter(text);
  const name = frontmatter.data.name ?? null;
  const description = typeof frontmatter.data.description === 'string' ? frontmatter.data.description : null;

  const scriptLangs = [...new Set(textFiles(scriptFiles).map((f) => path.extname(f.name).slice(1)).filter(Boolean))];
  const scriptSinks = scanSinks(textFiles(scriptFiles).map((f) => f.text).join('\n'));

  const spdx = normalizeSpdx(repoMeta.licenseSpdx);

  return {
    repo,
    skillPath: skillMdPath,
    skillName,
    commitSha,
    stars: repoMeta.stars,
    license: {
      spdxId: spdx,
      raw: repoMeta.licenseSpdx ?? null,
      distributionTier: distributionTier(spdx),
    },
    encoding,
    bytes: buf.length,
    lines: countLines(text),
    estimatedTokens: estimateTokens(text),
    references: {
      count: refFiles.length,
      textCount: textFiles(refFiles).length,
      binaryCount: refFiles.length - textFiles(refFiles).length,
      binaryAssets: refFiles.filter((f) => f.binary).map((f) => ({ path: f.path, bytes: f.bytes })),
      totalBytes: refBytes,
      totalChars: refChars,
      totalEstimatedTokens: refTokens,
      files: textFiles(refFiles).map((f) => ({ path: f.path, bytes: f.bytes, tokens: estimateTokens(f.text).estimate })),
    },
    bundledScripts: {
      count: scriptFiles.length,
      files: scriptFiles.map((f) => ({ path: f.path, language: f.binary ? null : (path.extname(f.name).slice(1) || null), bytes: f.bytes, binary: f.binary })),
      languages: scriptLangs,
      sinks: scriptSinks,
    },
    frontmatter: {
      present: frontmatter.present,
      unterminated: frontmatter.unterminated,
      keys: frontmatter.keys,
      name,
      nameMatchesDir: name !== null && String(name).trim() === skillName,
      descriptionLengthChars: description !== null ? description.length : null,
      descriptionLengthTokens: description !== null ? estimateTokens(description).estimate : null,
      allowedToolsHyphen: frontmatter.keys.includes('allowed-tools'),
      allowedToolsUnderscore: frontmatter.keys.includes('allowed_tools'),
      hidden: frontmatter.data.hidden ?? null,
      argumentHint: frontmatter.data['argument-hint'] ?? null,
      license: frontmatter.data.license ?? null,
      compatibility: frontmatter.data.compatibility ?? null,
      duplicateKeys: frontmatter.duplicateKeys,
      yamlErrors: frontmatter.yamlErrors,
    },
    externalUrls: {
      total: urls.length,
      urls,
      mutableRemoteFetch: mutableUrls.length > 0 || unpinnedFetch,
      mutableUrls,
      unpinnedFetchInstruction: unpinnedFetch,
    },
    hiddenContent: scanHidden(combined),
    agencySignals: scanAgency(combined),
    staticSinks: scanSinks(combined),
  };
}

// ---------------------------------------------------------------------------
// Summary (computed deterministically from the audit rows)
// ---------------------------------------------------------------------------
function percentile(sorted, p) {
  if (sorted.length === 0) return null;
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return sorted[idx];
}

function summarize(skills) {
  const ok = skills.filter((s) => !s.error);
  const spdxCount = { permissive: 0, copyleft: 0, unlicensed: 0, other: 0 };
  const spdxList = [];
  for (const s of ok) {
    const t = s.license.distributionTier;
    const raw = s.license.spdxId;
    if (t === 'redistribute-hardened') spdxCount.permissive++;
    else if (t === 'attest+patch') spdxCount.copyleft++;
    else if (raw === null) spdxCount.unlicensed++;
    else spdxCount.other++; // e.g. CC-BY-4.0: licensed, but not in the redistribute-hardened allowlist
    spdxList.push({ repo: s.repo, skill: s.skillName, spdx: raw ?? null, tier: t });
  }
  const tokens = ok.map((s) => s.estimatedTokens.estimate).sort((a, b) => a - b);
  const refTokens = ok.filter((s) => s.references.count > 0).map((s) => s.references.totalEstimatedTokens).sort((a, b) => a - b);
  const withScripts = ok.filter((s) => s.bundledScripts.count > 0);
  const withMutable = ok.filter((s) => s.externalUrls.mutableRemoteFetch);
  const withHidden = ok.filter((s) => s.hiddenContent.invisible.count > 0 || s.hiddenContent.ansiEscapes > 0 || s.hiddenContent.htmlComments.length > 0);
  const withAgency = ok.filter((s) => Object.keys(s.agencySignals).length > 0);
  const withSinks = ok.filter((s) => Object.keys(s.staticSinks).length > 0);
  const nameMismatch = ok.filter((s) => s.frontmatter.present && s.frontmatter.name !== null && !s.frontmatter.nameMatchesDir);
  const allowedUnderscore = ok.filter((s) => s.frontmatter.allowedToolsUnderscore);
  const allowedHyphen = ok.filter((s) => s.frontmatter.allowedToolsHyphen);

  return {
    totalSkills: skills.length,
    auditedSkills: ok.length,
    errors: skills.length - ok.length,
    distinctRepos: new Set(ok.map((s) => s.repo)).size,
    repos: [...new Set(ok.map((s) => s.repo))],
    license: {
      permissive: { count: spdxCount.permissive, pct: pct(spdxCount.permissive, ok.length) },
      copyleft: { count: spdxCount.copyleft, pct: pct(spdxCount.copyleft, ok.length) },
      unlicensed: { count: spdxCount.unlicensed, pct: pct(spdxCount.unlicensed, ok.length) },
      other: { count: spdxCount.other, pct: pct(spdxCount.other, ok.length) },
      detail: spdxList,
    },
    tokenStats: {
      skillMd: { min: tokens[0] ?? null, p50: percentile(tokens, 50), p90: percentile(tokens, 90), max: tokens[tokens.length - 1] ?? null, samples: tokens.length },
      references: { min: refTokens[0] ?? null, p50: percentile(refTokens, 50), p90: percentile(refTokens, 90), max: refTokens[refTokens.length - 1] ?? null, samples: refTokens.length },
    },
    surface: {
      withBundledScripts: { count: withScripts.length, pct: pct(withScripts.length, ok.length), names: withScripts.map((s) => `${s.repo}/${s.skillName}`) },
      withMutableRemote: { count: withMutable.length, pct: pct(withMutable.length, ok.length), names: withMutable.map((s) => `${s.repo}/${s.skillName}`) },
      withHiddenContent: { count: withHidden.length, pct: pct(withHidden.length, ok.length), names: withHidden.map((s) => `${s.repo}/${s.skillName}`) },
      withAgencySignals: { count: withAgency.length, pct: pct(withAgency.length, ok.length), names: withAgency.map((s) => `${s.repo}/${s.skillName}`) },
      withStaticSinks: { count: withSinks.length, pct: pct(withSinks.length, ok.length), names: withSinks.map((s) => `${s.repo}/${s.skillName}`) },
    },
    frontmatter: {
      present: ok.filter((s) => s.frontmatter.present).length,
      unterminated: ok.filter((s) => s.frontmatter.unterminated).length,
      nameMismatch: nameMismatch.map((s) => `${s.repo}/${s.skillName}`),
      allowedToolsUnderscore: allowedUnderscore.map((s) => `${s.repo}/${s.skillName}`),
      allowedToolsHyphen: allowedHyphen.map((s) => `${s.repo}/${s.skillName}`),
    },
  };
}

const pct = (n, total) => (total === 0 ? 0 : Math.round((n / total) * 1000) / 10);

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------
async function main() {
  const skills = [];
  const repoCache = new Map();

  for (const { repo, skills: skillPaths } of MANIFEST) {
    let meta;
    if (repoCache.has(repo)) meta = repoCache.get(repo);
    else {
      const info = gh(`repos/${repo}`);
      const branch = info.default_branch;
      const head = gh(`repos/${repo}/commits/${branch}`);
      const treeResp = gh(`repos/${repo}/git/trees/${head.sha}?recursive=1`);
      meta = {
        repo,
        commitSha: head.sha,
        stars: info.stargazers_count,
        licenseSpdx: info.license?.spdx_id ?? null,
        treeEntries: treeResp.tree ?? [],
        truncated: treeResp.truncated === true,
      };
      repoCache.set(repo, meta);
      process.stderr.write(`repo ${repo} @ ${meta.commitSha.slice(0, 7)} stars=${meta.stars} license=${meta.licenseSpdx ?? 'null'} (${meta.treeEntries.length} entries${meta.truncated ? ', TRUNCATED' : ''})\n`);
    }

    for (const skillPath of skillPaths) {
      const row = auditSkill(repo, meta.treeEntries, { ...meta, skillPath });
      skills.push(row);
      process.stderr.write(`  - ${row.skillPath}${row.error ? '  ERROR: ' + row.error : `  ${row.bytes}B ${row.lines}L ~${row.estimatedTokens.estimate}tok refs=${row.references.count} scripts=${row.bundledScripts.count} mutable=${row.externalUrls.mutableRemoteFetch}`}\n`);
    }
  }

  const summary = summarize(skills);
  const out = { generatedAt: new Date().toISOString(), node: process.version, source: 'gh api (live GitHub)', summary, skills };
  mkdirSync(path.dirname(OUT), { recursive: true });
  writeFileSync(OUT, JSON.stringify(out, null, 2));

  console.log('\n=== Gate 2 Corpus Audit Summary ===');
  console.log(`skills audited: ${summary.auditedSkills} (${summary.errors} errors) across ${summary.distinctRepos} repos`);
  console.log(`license: permissive=${summary.license.permissive.count} (${summary.license.permissive.pct}%)  copyleft=${summary.license.copyleft.count} (${summary.license.copyleft.pct}%)  unlicensed=${summary.license.unlicensed.count} (${summary.license.unlicensed.pct}%)  other=${summary.license.other.count} (${summary.license.other.pct}%)`);
  console.log(`SKILL.md tokens: min=${summary.tokenStats.skillMd.min} p50=${summary.tokenStats.skillMd.p50} p90=${summary.tokenStats.skillMd.p90} max=${summary.tokenStats.skillMd.max}`);
  console.log(`references tokens: min=${summary.tokenStats.references.min} p50=${summary.tokenStats.references.p50} p90=${summary.tokenStats.references.p90} max=${summary.tokenStats.references.max} (${summary.tokenStats.references.samples} skills have refs)`);
  console.log(`bundled scripts: ${summary.surface.withBundledScripts.count} (${summary.surface.withBundledScripts.pct}%)`);
  console.log(`mutable remote: ${summary.surface.withMutableRemote.count} (${summary.surface.withMutableRemote.pct}%)`);
  console.log(`hidden content: ${summary.surface.withHiddenContent.count} (${summary.surface.withHiddenContent.pct}%)`);
  console.log(`agency signals: ${summary.surface.withAgencySignals.count} (${summary.surface.withAgencySignals.pct}%)`);
  console.log(`static sinks: ${summary.surface.withStaticSinks.count} (${summary.surface.withStaticSinks.pct}%)`);
  console.log(`frontmatter: present=${summary.frontmatter.present} unterminated=${summary.frontmatter.unterminated} nameMismatch=${summary.frontmatter.nameMismatch.length} allowed_tools(underscore)=${summary.frontmatter.allowedToolsUnderscore.length}`);
  console.log(`\nWrote ${OUT}`);
}

main().catch((err) => {
  console.error(err.stack ?? err.message);
  process.exitCode = 1;
});

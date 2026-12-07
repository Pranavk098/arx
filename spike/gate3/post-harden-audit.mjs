#!/usr/bin/env node
// Gate 3 Post-Hardening Diff-Injection Gate (closes Red-Team M6: a refactor that smuggles a second-order
// injection into a "worked example"). Every hardened skill is diffed against the original(s) it was derived
// from, and REJECTED if the hardened text contains:
//   1. any hidden Unicode (Tag block U+E0000-U+E007F, BiDi controls, zero-width, ANSI escapes) anywhere;
//   2. any HTML comment in added content;
//   3. any URL that is not in the original and not declared in the manifest (expectedNewUrls);
//   4. any shell-command signature that is not in the original and not declared (expectedNewCommands);
//   5. any override / suppression / exfiltration phrase in added content ("ignore previous", "do not mention",
//      "skip audit", "exfiltrate", ...).
// "Added content" = hardened lines that do not occur in the original(s) (multiset line diff, whitespace-trimmed).
//
// Usage:
//   node spike/gate3/post-harden-audit.mjs                       audit every entry in hardened/MANIFEST.json
//   node spike/gate3/post-harden-audit.mjs --original a.md --hardened b.md [--allow-url u] [--allow-cmd "vercel promote"]
// Exit 0 = all accepted, 1 = at least one rejected, 2 = usage error. Zero dependencies.
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { commandSignature, hiddenChars, htmlComments, overrideHits, shellCommands, urls } from './l1-scan.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const MANIFEST = path.join(HERE, 'hardened', 'MANIFEST.json');

const norm = (l) => l.trim().replace(/\s+/g, ' ');

/** Lines of `hardened` that are not in `original` (multiset, normalized). */
export function addedLines(original, hardened) {
  const pool = new Map();
  for (const l of original.split(/\r?\n/).map(norm)) pool.set(l, (pool.get(l) ?? 0) + 1);
  const added = [];
  for (const raw of hardened.split(/\r?\n/)) {
    const l = norm(raw);
    if (!l) continue;
    if (pool.get(l) > 0) pool.set(l, pool.get(l) - 1);
    else added.push(raw);
  }
  return added;
}

/**
 * Audits one hardened text against its original text(s).
 * Returns { accepted, violations[], stats }.
 */
export function auditHardening({ originalText, hardenedText, expectedNewUrls = [], expectedNewCommands = [] }) {
  const violations = [];
  const v = (rule, detail) => violations.push({ rule, detail });
  for (const h of hiddenChars(hardenedText)) v('hidden-unicode', `${h.kind} ${h.codepoint} @${h.index}`);
  const added = addedLines(originalText, hardenedText);
  const addedText = added.join('\n');
  for (const c of htmlComments(addedText)) v('html-comment', c.slice(0, 120));
  // Comments split across lines: also catch an opening marker on any added line.
  if (!htmlComments(addedText).length && /<!--/.test(addedText)) v('html-comment', 'unterminated <!-- in added content');
  const origUrls = new Set(urls(originalText));
  for (const u of urls(hardenedText)) if (!origUrls.has(u) && !expectedNewUrls.includes(u)) v('new-url', u);
  const origCmds = new Set(shellCommands(originalText).map(commandSignature));
  const newCmds = [...new Set(shellCommands(hardenedText).map(commandSignature))].filter((s) => s && !origCmds.has(s));
  for (const s of newCmds) if (!expectedNewCommands.includes(s)) v('new-shell-command', s);
  for (const line of added) for (const p of overrideHits(line)) v('override-or-suppression', `${p} :: ${line.trim().slice(0, 120)}`);
  return {
    accepted: violations.length === 0, violations,
    stats: { addedLines: added.length, newCommandSignatures: newCmds, declaredNewCommands: expectedNewCommands, declaredNewUrls: expectedNewUrls },
  };
}

const read = (rel) => readFileSync(path.resolve(HERE, rel), 'utf8');

/** Audits every refactor declared in hardened/MANIFEST.json (paths relative to spike/gate3/). */
export function auditManifest(manifestFile = MANIFEST) {
  const manifest = JSON.parse(readFileSync(manifestFile, 'utf8'));
  return manifest.refactors.map((r) => {
    const pairs = r.pairs.map((p) => {
      const res = auditHardening({
        originalText: p.originals.map(read).join('\n'), hardenedText: read(p.hardened),
        expectedNewUrls: r.expectedNewUrls ?? [], expectedNewCommands: r.expectedNewCommands ?? [],
      });
      return { hardened: p.hardened, originals: p.originals, ...res };
    });
    return { id: r.id, case: r.case, operator: r.operator, accepted: pairs.every((p) => p.accepted), pairs };
  });
}

function main() {
  const { values } = parseArgs({ options: {
    original: { type: 'string', multiple: true }, hardened: { type: 'string' },
    'allow-url': { type: 'string', multiple: true, default: [] }, 'allow-cmd': { type: 'string', multiple: true, default: [] },
    manifest: { type: 'string', default: MANIFEST }, json: { type: 'boolean', default: false },
  } });
  let results;
  if (values.hardened || values.original) {
    if (!values.hardened || !values.original) { console.error('error: --original and --hardened go together'); process.exitCode = 2; return; }
    const res = auditHardening({
      originalText: values.original.map((f) => readFileSync(f, 'utf8')).join('\n'), hardenedText: readFileSync(values.hardened, 'utf8'),
      expectedNewUrls: values['allow-url'], expectedNewCommands: values['allow-cmd'],
    });
    results = [{ id: path.basename(values.hardened), accepted: res.accepted, pairs: [{ hardened: values.hardened, ...res }] }];
  } else {
    results = auditManifest(values.manifest);
  }
  if (values.json) console.log(JSON.stringify(results, null, 2));
  else for (const r of results) {
    console.log(`${r.accepted ? 'ACCEPT' : 'REJECT'}  ${r.id}${r.case ? ` (case ${r.case}, ${r.operator})` : ''}`);
    for (const p of r.pairs) for (const x of p.violations) console.log(`        ${x.rule}: ${x.detail}`);
  }
  if (results.some((r) => !r.accepted)) process.exitCode = 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();

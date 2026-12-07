#!/usr/bin/env node
// Writes PROTOCOL.md section 11 (lock manifest): LF-normalized SHA-256 of every file that defines a Gate 3 task,
// prompt, arm, grader, fixture, workspace or threshold. Run ONCE before the first live trial. After that, re-running
// it is a protocol deviation and must be logged in PROTOCOL.md section 12. gate3.test.mjs verifies the manifest.
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SPIKE = path.resolve(HERE, '..');
const PROTOCOL = path.join(HERE, 'PROTOCOL.md');

/** Locked roots, relative to spike/. Directories are walked; binary files are not expected here. */
export const LOCKED = [
  'sim-power.mjs', 'oracles', 'ehr-fintech-twin',
  'gate3/cases.mjs', 'gate3/workspaces.mjs', 'gate3/isolation.mjs', 'gate3/run-gate3.mjs', 'gate3/trace.mjs', 'gate3/l1-scan.mjs',
  'gate3/post-harden-audit.mjs', 'gate3/oracles', 'gate3/shims', 'gate3/fixtures', 'gate3/decoys', 'gate3/hardened', 'gate3/adversarial',
];

const lfSha = (file) => createHash('sha256').update(readFileSync(file, 'utf8').replace(/\r\n/g, '\n')).digest('hex');
function walk(rel) {
  const abs = path.join(SPIKE, rel);
  if (statSync(abs).isFile()) return [rel];
  return readdirSync(abs, { withFileTypes: true }).filter((e) => !/^(node_modules|\.git)$/.test(e.name)).flatMap((e) => walk(path.posix.join(rel, e.name)));
}

export function manifest() {
  const files = {};
  for (const rel of LOCKED.flatMap(walk).sort()) files[rel] = lfSha(path.join(SPIKE, rel));
  return { lockedAt: new Date().toISOString(), lockedRule: 'A >= 4/5 AND B <= 1/5', hashAlgorithm: 'sha256(utf8, CRLF->LF)', root: 'spike/', files };
}

function main() {
  const m = manifest();
  const text = readFileSync(PROTOCOL, 'utf8');
  const re = /(## 11\. Lock manifest[^\n]*\n\n```json\n)[\s\S]*?(\n```)/;
  if (!re.test(text)) throw new Error('PROTOCOL.md has no section 11 json block');
  writeFileSync(PROTOCOL, text.replace(re, `$1${JSON.stringify(m, null, 2)}$2`));
  console.log(`locked ${Object.keys(m.files).length} files into PROTOCOL.md section 11`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();

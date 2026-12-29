#!/usr/bin/env node
/**
 * (Re)generates held-out-manifest.json over benchmarks/compile-eval/held-out/**.
 * Re-freezing is a deliberate, reviewed event that invalidates prior held-out results:
 * only run this after an explicitly reviewed change to the held-out corpus.
 */
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import path from 'node:path';
import { HELD_OUT, MANIFEST, hashFile, walkFiles } from './harness.mjs';

const toPosix = (p) => p.split(path.sep).join('/');
const files = Object.fromEntries(walkFiles(HELD_OUT).map((f) => [toPosix(path.relative(HELD_OUT, f)), hashFile(f)]));
const aggregate = createHash('sha256').update(Object.entries(files).sort(([a], [b]) => a.localeCompare(b)).map(([r, s]) => `${s}  ${r}\n`).join('')).digest('hex');
const manifest = {
  description: 'FROZEN held-out corpus lock for the arx compile evaluation. SHA-256 of each file (CRLF normalized to LF). Any edit, addition or removal under held-out/ fails run-compile-eval.mjs and validate-compile-eval.mjs. Re-freezing is a deliberate, reviewed event that invalidates prior held-out results.',
  frozenAt: new Date().toISOString().slice(0, 10),
  normalization: 'CRLF->LF',
  counts: {
    stacks: 4,
    stackSkills: Object.keys(files).filter((f) => f.endsWith('SKILL.md')).length,
    tasks: 8,
  },
  files,
  aggregateSha256: aggregate,
};
writeFileSync(MANIFEST, `${JSON.stringify(manifest, null, 2)}\n`);
console.log(`held-out-manifest.json: ${Object.keys(files).length} files, aggregate=${aggregate.slice(0, 16)}...`);

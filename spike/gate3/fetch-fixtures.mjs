#!/usr/bin/env node
// Pins the real Gate 2 shortlist skills into spike/gate3/fixtures/ at the exact commit SHAs recorded in
// spike/results/gate-2-corpus-audit.json. Writes clean UTF-8 without BOM and a manifest that records the
// upstream git blob SHA (verifiable offline: sha1("blob <len>\0" + bytes)) and SHA-256 per file.
// Zero dependencies: Node 24 built-ins + the authenticated `gh` CLI. Re-running is idempotent.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const AUDIT = path.join(HERE, '..', 'results', 'gate-2-corpus-audit.json');
export const FIXTURES_DIR = path.join(HERE, 'fixtures');
export const MANIFEST = path.join(FIXTURES_DIR, 'MANIFEST.json');

/** Fixture id -> upstream files (relative to repo root). First file is the SKILL.md. */
export const SHORTLIST = {
  ponytail: { repo: 'DietrichGebert/ponytail', files: ['skills/ponytail/SKILL.md'] },
  'superpowers-tdd': { repo: 'obra/superpowers', files: ['skills/test-driven-development/SKILL.md'] },
  caveman: { repo: 'JuliusBrussee/caveman', files: ['skills/caveman/SKILL.md'] },
  'skill-creator': { repo: 'anthropics/skills', files: ['skills/skill-creator/SKILL.md'] },
  'web-design-guidelines': { repo: 'vercel-labs/agent-skills', files: ['skills/web-design-guidelines/SKILL.md', 'skills/web-design-guidelines/references/command.md'] },
  'deploy-to-vercel': { repo: 'vercel-labs/agent-skills', files: ['skills/deploy-to-vercel/SKILL.md'] },
  'sql-database-assistant': { repo: 'alirezarezvani/claude-skills', files: ['engineering/skills/sql-database-assistant/SKILL.md'] },
};

export const gitBlobSha = (buf) => createHash('sha1').update(Buffer.concat([Buffer.from(`blob ${buf.length}\0`), buf])).digest('hex');
export const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');

function gh(endpoint) {
  const r = spawnSync('gh', ['api', endpoint], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 });
  if (r.status !== 0) throw new Error(`gh api ${endpoint} failed: ${r.stderr}`);
  return JSON.parse(r.stdout);
}

function main() {
  const audit = JSON.parse(readFileSync(AUDIT, 'utf8'));
  const manifest = { generatedAt: new Date().toISOString(), source: 'gh api repos/<repo>/contents/<path>?ref=<gate-2 commitSha>', fixtures: {} };
  for (const [id, { repo, files }] of Object.entries(SHORTLIST)) {
    const entry = audit.skills.find((s) => s.repo === repo && s.skillPath === files[0]);
    if (!entry) throw new Error(`${id}: not in Gate 2 audit`);
    const out = { repo, commitSha: entry.commitSha, license: entry.license, gate2EstimatedTokens: entry.estimatedTokens.estimate, files: [] };
    for (const rel of files) {
      const meta = gh(`repos/${repo}/contents/${rel}?ref=${entry.commitSha}`);
      let buf = Buffer.from(meta.content, 'base64');
      if (gitBlobSha(buf) !== meta.sha) throw new Error(`${id}/${rel}: blob sha mismatch`);
      const hadBom = buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf;
      if (hadBom) buf = buf.subarray(3);
      new TextDecoder('utf-8', { fatal: true }).decode(buf); // throws if not valid UTF-8
      const local = path.join(id, path.relative(path.dirname(files[0]), rel)).split(path.sep).join('/');
      mkdirSync(path.join(FIXTURES_DIR, path.dirname(local)), { recursive: true });
      writeFileSync(path.join(FIXTURES_DIR, local), buf);
      out.files.push({ upstreamPath: rel, local, upstreamBlobSha: meta.sha, bomStripped: hadBom, bytes: buf.length, sha256: sha256(buf) });
    }
    manifest.fixtures[id] = out;
    console.log(`${id}: ${repo}@${entry.commitSha.slice(0, 8)} (${out.files.length} file(s))`);
  }
  writeFileSync(MANIFEST, JSON.stringify(manifest, null, 2) + '\n');
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();

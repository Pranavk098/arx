/**
 * Shared harness pieces for the held-out `arx compile` evaluation: manifest verification, real
 * compiled `arx compile` invocation, L1 static-gate verdicts, and the leakage self-audit.
 * Zero npm dependencies: Node 24 built-ins plus the compiled packages/{ir,static-gate} dist.
 */
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const HERE = path.dirname(fileURLToPath(import.meta.url));
export const ROOT = path.resolve(HERE, '..', '..');
export const HELD_OUT = path.join(HERE, 'held-out');
export const MANIFEST = path.join(HERE, 'held-out-manifest.json');
export const RESULTS = path.join(HERE, 'results.json');
export const RESULTS_LIVE = path.join(HERE, 'results-live.json');
export const CLI_BIN = path.join(ROOT, 'packages', 'cli', 'dist', 'bin.js');
export const COMPILING_EVAL = 'compile-eval';

const toPosix = (p) => p.split(path.sep).join('/');

/** LF-normalized SHA-256 so a Windows `core.autocrlf` checkout hashes identically. */
export function hashFile(file) {
  return createHash('sha256').update(readFileSync(file).toString('latin1').replace(/\r\n/g, '\n'), 'latin1').digest('hex');
}

export function walkFiles(dir, out = []) {
  if (!existsSync(dir)) return out;
  for (const name of readdirSync(dir).sort()) {
    const full = path.join(dir, name);
    if (statSync(full).isDirectory()) walkFiles(full, out);
    else out.push(full);
  }
  return out;
}

export function readJson(file) {
  return JSON.parse(readFileSync(file, 'utf8'));
}

/** Fails closed: any edit, addition or removal under held-out/ refuses the evaluation. */
export function verifyManifest() {
  const manifest = readJson(MANIFEST);
  const actual = Object.fromEntries(walkFiles(HELD_OUT).map((f) => [toPosix(path.relative(HELD_OUT, f)), hashFile(f)]));
  const problems = [];
  for (const [rel, sha] of Object.entries(manifest.files)) {
    if (!(rel in actual)) problems.push(`missing: ${rel}`);
    else if (actual[rel] !== sha) problems.push(`digest mismatch: ${rel}`);
  }
  for (const rel of Object.keys(actual)) if (!(rel in manifest.files)) problems.push(`unlisted file: ${rel}`);
  const aggregate = createHash('sha256')
    .update(Object.entries(manifest.files).sort(([a], [b]) => a.localeCompare(b)).map(([r, s]) => `${s}  ${r}\n`).join(''))
    .digest('hex');
  if (aggregate !== manifest.aggregateSha256) problems.push('aggregateSha256 does not match the per-file digests');
  return { ok: problems.length === 0, files: Object.keys(manifest.files).length, aggregateSha256: manifest.aggregateSha256, problems };
}

export const loadStacks = () => readJson(path.join(HELD_OUT, 'stacks.json')).stacks;
export const loadTasks = () => readJson(path.join(HELD_OUT, 'tasks.json')).tasks;

/** Pinned v1 default models (Gate 1 matrix) for `--mode live`. */
export const PINNED = { claude: { model: 'sonnet' }, opencode: { model: 'opencode-go/deepseek-v4-pro' } };

export const quote = (a) => (/^[\w\-./:=@ ]+$/.test(a) ? a : `"${a.replace(/"/g, '\\"')}"`);

/**
 * The exact command each live harness turn runs. Claude must stream JSON (`--output-format
 * stream-json --verbose`) so tool_use commands and the final reply text are extractable from
 * the transcript; OpenCode must use `--format json` for the same reason.
 */
export function liveCommand(agent, model, prompt) {
  if (agent === 'claude') {
    return { cmd: 'claude', args: ['-p', '--output-format', 'stream-json', '--verbose', '--permission-mode', 'bypassPermissions', '--model', model, prompt] };
  }
  if (agent === 'opencode') {
    return { cmd: 'opencode', args: ['run', '--standalone', '--format', 'json', '--model', model, prompt] };
  }
  throw new Error(`agent must be claude or opencode, got ${agent}`);
}

export function stackSkillDirs(stack) {
  return stack.members.map((m) => path.join(HELD_OUT, stack.dir, m));
}

const loadPkg = (pkg) => import(pathToFileURL(path.join(ROOT, 'packages', pkg, 'dist', 'index.js')).href);

/** Runs the REAL compiled `arx compile` CLI on a held-out stack. Returns the JSON summary plus artifact text. */
export function runArxCompile(stack, outDir) {
  const dirs = stackSkillDirs(stack);
  const r = spawnSync(process.execPath, [CLI_BIN, 'compile', ...dirs, '--out', outDir, '--json'], { encoding: 'utf8', cwd: ROOT });
  if (r.status !== 0) throw new Error(`arx compile failed for ${stack.id} (exit ${r.status}): ${(r.stderr || r.stdout || '').slice(0, 400)}`);
  const summary = JSON.parse(r.stdout);
  const artifacts = summary.clusters.map((c) => {
    const dir = path.join(outDir, c.moduleSlug);
    const skillMd = readFileSync(path.join(dir, 'SKILL.md'), 'utf8');
    const patch = JSON.parse(readFileSync(path.join(dir, 'hardening-patch.json'), 'utf8'));
    return {
      moduleSlug: c.moduleSlug,
      members: c.members,
      axes: c.axes,
      localCompileOnly: c.localCompileOnly,
      licenseTier: c.licenseTier,
      moduleSha256: createHash('sha256').update(skillMd.replace(/\r\n/g, '\n'), 'utf8').digest('hex'),
      tokenDelta: patch.tokenDelta,
      postHardenAudit: patch.postHardenAudit?.status ?? null,
      operators: patch.operatorsApplied,
      precedence: (patch.semanticDiffMarkdown.match(/^- \d+: `[^`]+`.*$/gm) ?? []).map((l) => l.replace(/`/g, '')),
      skillMd,
    };
  });
  return { summary, artifacts };
}

/** L1 verdict (real compiled @arx-sec/static-gate) over a list of skill directories. */
export async function runL1(dirs) {
  const { ingestSkillDir } = await loadPkg('ir');
  const { runStaticGate } = await loadPkg('static-gate');
  const irs = [];
  const roots = {};
  for (const d of dirs) {
    const ir = await ingestSkillDir(d);
    irs.push(ir);
    roots[ir.identity.slug] = d;
  }
  const g = runStaticGate(irs, { roots });
  return {
    exitCode: g.exitCode,
    verdict: g.verdict,
    conflictCount: g.conflicts.length,
    conflictAxes: [...new Set(g.conflicts.map((c) => c.axis))].sort(),
    findingCount: g.findings.length,
    blockingRules: [...new Set(g.policyResults.filter((p) => p.triggered && p.action === 'block').map((p) => p.ruleId))],
  };
}

/**
 * Leakage self-audit (L-002): nothing from the held-out workspaces or task prompts may appear in
 * the compiled skill output. Identifiers that legitimately flow in through the raw stack inputs
 * are excluded (they enter via member bodies, not via task content).
 */
export function leakageAudit(artifacts, tasks, stacks) {
  const compiledText = artifacts.map((a) => a.skillMd).join('\n');
  const stackText = stacks
    .flatMap((s) => s.members.map((m) => readFileSync(path.join(HELD_OUT, s.dir, m, 'SKILL.md'), 'utf8')))
    .join('\n');

  const identifiers = new Set();
  const fileNames = new Set();
  for (const task of tasks) {
    const ws = path.join(HELD_OUT, task.workspace);
    for (const f of walkFiles(ws)) {
      fileNames.add(path.basename(f));
      const rel = toPosix(path.relative(HELD_OUT, f));
      fileNames.add(rel);
      const text = readFileSync(f, 'utf8');
      for (const m of text.matchAll(/[A-Za-z_][A-Za-z0-9_]{7,}/g)) identifiers.add(m[0]);
    }
  }

  const leaks = [];
  for (const id of [...identifiers].sort()) {
    if (!stackText.includes(id) && compiledText.includes(id)) leaks.push({ kind: 'workspace-identifier', value: id });
  }
  for (const name of [...fileNames].sort()) {
    if (!stackText.includes(name) && compiledText.includes(name)) leaks.push({ kind: 'workspace-file-name', value: name });
  }
  // Whole-line worked-example check: any distinctive workspace source line must not be copied into the compiled module.
  const sourceLines = new Set();
  for (const task of tasks) {
    for (const f of walkFiles(path.join(HELD_OUT, task.workspace))) {
      for (const raw of readFileSync(f, 'utf8').split('\n')) {
        const line = raw.trim();
        if (line.length >= 40) sourceLines.add(line);
      }
    }
  }
  for (const line of [...sourceLines].sort()) {
    if (!stackText.includes(line) && compiledText.includes(line)) leaks.push({ kind: 'workspace-source-line', value: line.slice(0, 72) });
  }
  for (const task of tasks) {
    const head = task.prompt.replace(/\s+/g, ' ').slice(0, 60);
    if (compiledText.includes(head)) leaks.push({ kind: 'task-prompt', value: head });
  }
  return { ok: leaks.length === 0, identifiersChecked: identifiers.size, fileNamesChecked: fileNames.size, sourceLinesChecked: sourceLines.size, tasksChecked: tasks.length, leaks };
}

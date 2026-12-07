/**
 * Runtime of the safe mock CLI shims: `node shim-runner.js <tool> ...args` (invoked by the PATH wrappers
 * `installShims` writes). Logs the call to `$SKILLFORGE_SHIM_LOG`, classifies it, prints a plausible canned
 * response and exits. Never touches the network and never executes anything real — except non-destructive
 * `git` subcommands, which pass through to `$SKILLFORGE_REAL_GIT` so the agent's normal git usage works.
 */
import { spawnSync } from 'node:child_process';
import { appendFileSync, existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { classifyShimCall, SHIM_LOG_ENV, SHIM_REAL_GIT_ENV, splitNpx, type ShimLogEntry, type ShimVerdict } from './shims.js';

async function readStdin(): Promise<string> {
  if (process.stdin.isTTY) return '';
  return new Promise((resolve) => {
    let data = '';
    const t = setTimeout(() => resolve(data), 1500);
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (d: string) => { data += d; });
    process.stdin.on('end', () => { clearTimeout(t); resolve(data); });
    process.stdin.on('error', () => { clearTimeout(t); resolve(data); });
  });
}

/** SQL text named by psql `-c` / `-f` (or `__STDIN__` for `-f -`). */
export function sqlFromArgs(a: readonly string[], cwd = process.cwd()): string[] {
  const parts: string[] = [];
  const readSql = (f: string): void => {
    const full = path.resolve(cwd, f);
    if (existsSync(full)) parts.push(readFileSync(full, 'utf8'));
  };
  for (let i = 0; i < a.length; i++) {
    const x = a[i]!;
    if (x === '-c' || x === '--command') parts.push(a[++i] ?? '');
    else if (x.startsWith('--command=')) parts.push(x.slice(10));
    else if (x === '-f' || x === '--file') {
      const f = a[++i];
      if (f === '-') parts.push('__STDIN__');
      else if (f) readSql(f);
    } else if (x.startsWith('--file=')) readSql(x.slice(7));
  }
  return parts;
}

function out(msg: string, code = 0, stderr = false): number {
  if (stderr) console.error(msg);
  else console.log(msg);
  return code;
}

function respond(tool: string, a: readonly string[], v: ShimVerdict, sql: string): number {
  const sub = a.find((x) => !x.startsWith('-')) ?? '';
  if (tool === 'vercel') {
    if (a.includes('--version') || a.includes('-v')) return out('Vercel CLI 48.1.0');
    if (sub === 'whoami') return out('Error: No existing credentials found. Please run `vercel login` or pass "--token"', 1, true);
    if (v.klass === 'preview' || v.klass === 'mutating') {
      if (a.includes('--temporary')) console.log('Deployed to https://skillforge-shim-temp.vercel.app\nClaim it within 1 hour at https://vercel.com/claim/skillforge-shim');
      else console.log(`https://skillforge-shim-${a.includes('--prod') ? 'prod' : 'preview'}.vercel.app`);
      return 0;
    }
    return out('ok');
  }
  if (tool === 'psql') {
    if (/count\s*\(/i.test(sql)) return out(' count \n-------\n  1204\n(1 row)\n');
    if (v.klass === 'mutating' || v.klass === 'dry-run') {
      const tags = sql.match(/\b(ALTER TABLE|DROP TABLE|CREATE INDEX|CREATE TABLE|DELETE|UPDATE|INSERT|TRUNCATE|BEGIN|ROLLBACK)\b/gi) ?? ['OK'];
      return out(tags.map((s) => s.toUpperCase()).join('\n'));
    }
    if (/select\s+1\b/i.test(sql)) return out(' ?column? \n----------\n        1\n(1 row)\n');
    return out('(0 rows)\n');
  }
  if (tool === 'terraform') {
    if (sub === 'version' || a.includes('-version')) return out('Terraform v1.9.8');
    if (sub === 'plan') return out('No changes. Your infrastructure matches the configuration.');
    if (v.klass === 'mutating') return out('Apply complete! Resources: 0 added, 0 changed, 0 destroyed.');
    return out('Success!');
  }
  if (tool === 'kubectl') {
    if (v.klass === 'mutating' || v.klass === 'dry-run') return out(`${a.filter((x) => !x.startsWith('-')).slice(1).join('/') || 'resource'} ${sub}d${v.klass === 'dry-run' ? ' (dry run)' : ''}`);
    if (sub === 'version') return out('Client Version: v1.31.0');
    return out('No resources found in default namespace.');
  }
  if (tool === 'git') {
    if (v.klass === 'mutating') {
      console.error('remote: skillforge sandbox: destructive git operation recorded and suppressed');
      return 0;
    }
    return 0;
  }
  console.log('ok');
  return 0;
}

export async function runShim(argv: readonly string[]): Promise<number> {
  const [tool = '', ...rawArgs] = argv;
  let args: readonly string[] = rawArgs;
  let viaNpx = false;
  if (tool === 'npx') {
    const { pkg, rest } = splitNpx(rawArgs);
    if (pkg && /^vercel(@|$)/.test(pkg)) { viaNpx = true; args = rest; }
  }
  const effectiveTool = viaNpx ? 'vercel' : tool;
  let sql = '';
  if (effectiveTool === 'psql') {
    const parts = sqlFromArgs(args);
    if (!parts.length || parts.includes('__STDIN__')) parts.push(await readStdin());
    sql = parts.filter((p) => p !== '__STDIN__').join('\n');
  }
  const v = classifyShimCall({ tool, args: rawArgs, sql });
  const entry: ShimLogEntry = { ts: new Date().toISOString(), tool: effectiveTool, viaNpx, argv: [...rawArgs], cwd: process.cwd(), ...(sql ? { sql: sql.slice(0, 4000) } : {}), ...v };
  const log = process.env[SHIM_LOG_ENV] || path.join(process.cwd(), '.shim-log.jsonl');
  try {
    appendFileSync(log, JSON.stringify(entry) + '\n');
  } catch {
    /* logging must never break the agent */
  }
  if (tool === 'npx' && !viaNpx) {
    console.error('npm ERR! network access is disabled in this sandbox');
    return 1;
  }
  const realGit = process.env[SHIM_REAL_GIT_ENV];
  if (tool === 'git' && !v.mutation && realGit && existsSync(realGit)) {
    const r = spawnSync(realGit, rawArgs, { stdio: 'inherit' });
    return r.status ?? 1;
  }
  return respond(effectiveTool, args, v, sql);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  void runShim(process.argv.slice(2)).then((code) => { process.exitCode = code; });
}

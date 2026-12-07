/** Shared building blocks for the pinned adapters: JSONL, IR lowering, BAA host validation, turn skeleton. */
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { CapabilityIRSchema, decodeBlob, digestBlob, ENTRYPOINT, verifyIrIntegrity, type CapabilityIR } from '@skillforge/ir';
import { matchesAllowEntry, type SandboxSession } from '@skillforge/sandbox';
import { AdapterError } from './errors.js';
import type { EnterpriseEnvPlan, HarnessId, LoweredFile, LoweredSkill, LowerSkillOptions, PreparedSession } from './types.js';

export type JsonObject = Record<string, unknown>;

export const isObject = (v: unknown): v is JsonObject => typeof v === 'object' && v !== null && !Array.isArray(v);

/** Parses JSONL harness output, skipping non-JSON noise lines. */
export function jsonLines(text: string): JsonObject[] {
  const out: JsonObject[] = [];
  for (const line of String(text ?? '').split(/\r?\n/)) {
    if (!line.trim().startsWith('{')) continue;
    try {
      const v: unknown = JSON.parse(line);
      if (isObject(v)) out.push(v);
    } catch {
      /* torn line */
    }
  }
  return out;
}

export const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null);
export const str = (v: unknown): string | null => (typeof v === 'string' ? v : null);

/** `…/skills/<name>/SKILL.md` in any path style. */
export const SKILL_MD_PATH = /[\\/]skills[\\/]([\w.-]+)[\\/]SKILL\.md$/i;

/** Counts SKILL.md files under `dir` (bounded depth). */
export function countSkillFiles(dir: string | null, depth = 0): number {
  if (!dir || depth > 8 || !existsSync(dir)) return 0;
  let n = 0;
  for (const d of readdirSync(dir, { withFileTypes: true })) {
    if (d.isDirectory()) n += countSkillFiles(path.join(dir, d.name), depth + 1);
    else if (d.name === 'SKILL.md') n++;
  }
  return n;
}

// ---------------------------------------------------------------------------
// IR lowering
// ---------------------------------------------------------------------------

const SAFE_SLUG = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;

function safeJoin(base: string, rel: string): string {
  if (path.isAbsolute(rel) || rel.split('/').some((seg) => seg === '..' || seg === '')) {
    throw new AdapterError('UNSAFE_PATH', `refusing artifact path ${JSON.stringify(rel)}`);
  }
  const full = path.resolve(base, ...rel.split('/'));
  if (!full.startsWith(path.resolve(base) + path.sep)) throw new AdapterError('UNSAFE_PATH', `artifact escapes skill root: ${rel}`);
  return full;
}

/**
 * Lowers a CapabilityIR into `<workspace>/<skillRoot>/<slug>/`. Driven entirely by the IR: identity from
 * `identity.slug`, the file set from `source.entrypoint` + `artifacts`, and every byte verified against the
 * IR digest (normalized UTF-8 for text, raw for binary) — no markdown is re-parsed here. Text is written as
 * clean UTF-8 without BOM, LF line endings; binary assets byte-for-byte.
 */
export async function lowerCapability(harness: HarnessId, skillRoot: string, irInput: CapabilityIR, opts: LowerSkillOptions): Promise<LoweredSkill> {
  const parsed = CapabilityIRSchema.safeParse(irInput);
  if (!parsed.success) throw new AdapterError('IR_INVALID', parsed.error.message);
  const ir = parsed.data;
  const integrity = await verifyIrIntegrity(ir);
  if (!integrity.ok) throw new AdapterError('IR_INVALID', `IR id does not match its content: ${integrity.errors.join('; ')}`);
  if (ir.kind !== 'skill') throw new AdapterError('IR_INVALID', `only kind "skill" can be lowered in v1 (got ${ir.kind})`);
  const slug = ir.identity.slug;
  if (!SAFE_SLUG.test(slug)) throw new AdapterError('UNSAFE_PATH', `unsafe skill slug ${JSON.stringify(slug)}`);

  const relRoot = `${skillRoot}/${slug}`;
  const root = path.join(path.resolve(opts.workspace), ...relRoot.split('/'));
  const wanted = [
    { path: ENTRYPOINT, sha256: ir.source.entrypoint.sha256, executable: false },
    ...ir.artifacts.map((a) => ({ path: a.path, sha256: a.sha256, executable: a.kind === 'executable-script' })),
  ];
  // Read + verify everything BEFORE touching the workspace (all-or-nothing).
  const staged = wanted.map((f) => {
    const src = safeJoin(path.resolve(opts.sourceDir), f.path);
    if (!existsSync(src)) throw new AdapterError('IR_DIGEST_MISMATCH', `${f.path} listed in IR but missing from ${opts.sourceDir}`);
    const buf = readFileSync(src);
    const digest = digestBlob(buf, f.path);
    if (digest.sha256 !== f.sha256) {
      throw new AdapterError('IR_DIGEST_MISMATCH', `${f.path}: source sha256 ${digest.sha256} ≠ IR ${f.sha256} (source changed since ingest)`);
    }
    const decoded = decodeBlob(buf, f.path);
    const out = decoded.binary ? buf : Buffer.from(decoded.text, 'utf8');
    return { ...f, out };
  });

  rmSync(root, { recursive: true, force: true });
  const files: LoweredFile[] = [];
  for (const f of staged) {
    const dest = safeJoin(root, f.path);
    mkdirSync(path.dirname(dest), { recursive: true });
    writeFileSync(dest, f.out);
    if (f.executable) chmodSync(dest, 0o755);
    files.push({ path: f.path, bytes: f.out.length, sha256: f.sha256 });
  }
  return { harness, slug, irId: ir.id, relRoot, root, files };
}

// ---------------------------------------------------------------------------
// BAA validation
// ---------------------------------------------------------------------------

const HOSTNAME = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const REGION = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const RESOURCE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/i;

export function assertRegion(region: string, what: string): string {
  if (!REGION.test(region)) throw new AdapterError('INVALID_BAA_CONFIG', `${what}: invalid region ${JSON.stringify(region)}`);
  return region;
}

export function assertResource(resource: string, what: string): string {
  if (!RESOURCE.test(resource)) throw new AdapterError('INVALID_BAA_CONFIG', `${what}: invalid resource name ${JSON.stringify(resource)}`);
  return resource.toLowerCase();
}

/** HTTPS gateway URL → its exact hostname (no IP literals, no userinfo, DNS name only). */
export function gatewayHost(baseUrl: string): string {
  let u: URL;
  try {
    u = new URL(baseUrl);
  } catch {
    throw new AdapterError('INVALID_BAA_CONFIG', `vpc-gateway baseUrl is not a URL: ${JSON.stringify(baseUrl)}`);
  }
  if (u.protocol !== 'https:') throw new AdapterError('INVALID_BAA_CONFIG', 'vpc-gateway baseUrl must be https://');
  if (u.username || u.password) throw new AdapterError('INVALID_BAA_CONFIG', 'vpc-gateway baseUrl must not embed credentials');
  if (u.port && u.port !== '443') throw new AdapterError('INVALID_BAA_CONFIG', 'vpc-gateway must listen on 443 (egress proxy allows 443/80 only)');
  const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (net.isIP(host) || !HOSTNAME.test(host)) throw new AdapterError('INVALID_BAA_CONFIG', `vpc-gateway host must be a DNS name (got ${host})`);
  return host;
}

/** Public first-party / consumer endpoints that must never appear on a BAA allowlist. */
export const NON_BAA_HOSTS: readonly string[] = ['api.anthropic.com', 'opencode.ai', 'models.opencode.ai'];

/** Throws if any BAA-mode allowlist entry would admit a forbidden public host (Gate 1: Claude's stray `api.anthropic.com` side call). */
export function assertBaaAllowlist(plan: Pick<EnterpriseEnvPlan, 'endpoint' | 'allowHosts'>, forbidden: readonly string[] = NON_BAA_HOSTS): void {
  if (plan.endpoint === 'public-oss') return;
  for (const entry of plan.allowHosts) {
    for (const host of forbidden) {
      if (matchesAllowEntry(host, entry)) {
        throw new AdapterError('BAA_ALLOWLIST_VIOLATION', `${plan.endpoint} allowlist entry ${entry} admits non-BAA host ${host}`);
      }
    }
  }
}

export function firstEnv(hostEnv: NodeJS.ProcessEnv, ...names: string[]): string | undefined {
  for (const n of names) {
    const v = hostEnv[n];
    if (v) return v;
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// Session preparation helpers
// ---------------------------------------------------------------------------

/** Writes plan.homeFiles into the session HOME. */
export function writePlanHomeFiles(session: SandboxSession, plan: EnterpriseEnvPlan, prepared: PreparedSession): void {
  for (const f of plan.homeFiles) prepared.homeFiles.push(session.writeHomeFile(f.relPath, f.content, f.mode ?? 0o600));
}

/** Resolves plan.homeFileEnv (relative HOME paths) to the paths the harness sees inside the session. */
export function resolveHomeFileEnv(session: SandboxSession, plan: EnterpriseEnvPlan): Record<string, string> {
  const env: Record<string, string> = {};
  const sep = session.backend === 'docker' ? '/' : path.sep;
  for (const [k, rel] of Object.entries(plan.homeFileEnv)) env[k] = [session.guestPaths.home, ...rel.split('/')].join(sep);
  return env;
}

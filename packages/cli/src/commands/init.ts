/** `arx init` — scaffold a commented `arx.yaml` (and optionally the Capability-PR workflow), or a compliance profile with `--compliance`. */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { sha256Hex } from '@arx-sec/ir';
import {
  ComplianceProfileError,
  RuleTableSchema,
  computeKeyId,
  parseComplianceProfile,
  renderComplianceProfileYaml,
} from '@arx-sec/control-registry';
import type { ComplianceProfile } from '@arx-sec/control-registry';
import type { CliIo, ExitCode } from '../io.js';
import { fail } from './shared.js';

/** I-3: the gate runs only on Capability/Policy PRs, never on application-code PRs. */
export const I3_PATHS = ['.agents/**', '.claude/**', 'AGENTS.md', 'CLAUDE.md', 'mcp.json', 'arx.yaml', 'policies/**'] as const;

export function renderConfig(opts: { policyPack: string; harness: 'claude' | 'opencode' }): string {
  return `# ARX project config. Explicit CLI flags always override these values.
# Supported syntax: JSON, or simple YAML (key: value, string lists, # comments).

# L1 static-gate policy pack: a bundled pack id or a path to a pack file.
policyPack: ${opts.policyPack}

# Extra egress hosts treated as allowlisted (L1 URL checks + eval sandbox proxy).
allowHosts: []

# Extra folders searched for SKILL.md when a command gets no <dir> arguments.
# .agents/skills, .claude/skills and skills are always searched.
discoveryRoots: []

# Harness for \`arx eval\` / \`arx activate\`: claude | opencode
harness: ${opts.harness}

# Model snapshot forwarded to the harness (omit for the harness default).
# model: <model-snapshot>

# Eval isolation backend: isolated-home (text-only skills) | docker (required for skills with scripts)
backend: isolated-home

# SQLite trial cache, so repeated eval runs reuse identical trials.
cachePath: .arx/eval-cache.sqlite

# BYO-BAA inference endpoint: public-oss | vpc-gateway | vertex | bedrock | azure | foundry
# (ARX_BAA_ENDPOINT in the environment takes precedence.)
baaEndpoint: public-oss
`;
}

export function renderWorkflow(opts: { policyPack: string; harness: 'claude' | 'opencode' }): string {
  return `# ARX Capability/Policy PR gate (I-3).
#
# \`paths\` lists agent-capability and policy files ONLY, so application-code PRs never
# trigger this workflow. On a capability/policy PR, the L1 static gate blocks merge
# using the CLI's fixed exit codes.

name: arx-admission

on:
  pull_request:
    paths:
${I3_PATHS.map((p) => `      - '${p}'`).join('\n')}

permissions:
  contents: read

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run ARX verification gate
        id: verify
        uses: Pranavk098/arx/.github/actions/verify-action@v0.4.0
        with:
          paths: '.agents .claude'
          policy-pack: ${opts.policyPack}
          mode: static
          harness: ${opts.harness}
          node-version: '24'
          comment-pr: 'true'
        env:
          # BYO-BAA inference endpoint. Omit for public-oss.
          ARX_BAA_ENDPOINT: public-oss
`;
}

export async function initCommand(args: string[], io: CliIo): Promise<ExitCode> {
  const { values, positionals } = parseArgs({
    args,
    options: {
      policy: { type: 'string' },
      harness: { type: 'string' },
      'github-action': { type: 'boolean' },
      force: { type: 'boolean' },
      compliance: { type: 'boolean' },
      'profile-id': { type: 'string' },
      tenant: { type: 'string' },
      framework: { type: 'string', multiple: true },
      environment: { type: 'string', multiple: true },
      jurisdiction: { type: 'string', multiple: true },
      'data-class': { type: 'string', multiple: true },
      'reviewer-key': { type: 'string' },
      'rule-table': { type: 'string' },
      out: { type: 'string' },
      'non-interactive': { type: 'boolean' },
      json: { type: 'boolean' },
    },
    allowPositionals: true,
  });
  if (positionals.length > 0) return fail(io, 'init takes no positional arguments (it writes into the current directory)');
  if (values.compliance) return initCompliance(values, io);
  if (values.harness !== undefined && values.harness !== 'claude' && values.harness !== 'opencode') {
    return fail(io, '--harness must be claude or opencode');
  }
  const harness: 'claude' | 'opencode' = values.harness === 'claude' ? 'claude' : 'opencode';
  const opts = { policyPack: values.policy ?? 'owasp-agentic-soc2', harness };

  const targets: { file: string; content: string }[] = [{ file: path.join(io.cwd, 'arx.yaml'), content: renderConfig(opts) }];
  if (values['github-action']) {
    targets.push({ file: path.join(io.cwd, '.github', 'workflows', 'arx.yml'), content: renderWorkflow(opts) });
  }

  const existing = targets.filter((t) => existsSync(t.file));
  if (existing.length > 0 && !values.force) {
    return fail(io, `refusing to overwrite ${existing.map((t) => path.relative(io.cwd, t.file)).join(', ')} (pass --force to overwrite)`);
  }

  for (const t of targets) {
    mkdirSync(path.dirname(t.file), { recursive: true });
    writeFileSync(t.file, t.content);
    io.stdout.write(`wrote ${path.relative(io.cwd, t.file).split(path.sep).join('/')}\n`);
  }
  io.stdout.write('next: arx scan   (auto-discovers .agents/skills, .claude/skills, skills)\n');
  return 0;
}

// ---------------------------------------------------------------------------
// `arx init --compliance` — CI-first arx.compliance.yaml scaffolding (I-6:
// never generates private keys or auto-signs waivers/exclusions).
// ---------------------------------------------------------------------------

const COMPLIANCE_DEFAULTS = {
  tenant: 'default-tenant',
  frameworks: ['SOC2'],
  environments: ['production'],
  jurisdictions: ['global'],
  dataClasses: ['internal'],
};

const STARTER_TABLE: Record<string, unknown> = {
  schemaVersion: 'arx.scope.rule-table/1',
  tableId: 'starter-in-scope',
  version: '1.0.0',
  framework: 'SOC2',
  requirementId: 'SOC2-CC6.1',
  defaultOutcome: 'IN_SCOPE',
  rules: [
    {
      ruleId: 'production-assets-in-scope',
      effect: 'APPLICABLE',
      when: { op: 'eq', fact: 'environment', value: 'production' },
    },
  ],
};

/** The profile pins sha256 of the rule-table file's LF-normalized UTF-8 bytes (L-001). */
function pinnedDigest(text: string): string {
  return sha256Hex(text.replace(/\r\n/g, '\n'));
}

export function slugify(value: string): string {
  const s = value.toLowerCase().replace(/[^a-z0-9._-]+/g, '-');
  // Linear O(N) two-pointer trim of leading/trailing dashes: avoids polynomial
  // backtracking on long dash runs (CodeQL js/redos).
  let start = 0;
  let end = s.length;
  while (start < end && s[start] === '-') start += 1;
  while (end > start && s[end - 1] === '-') end -= 1;
  const slug = s.slice(start, end);
  return /^[a-z0-9]/.test(slug) ? slug : '';
}

interface ComplianceValues {
  'profile-id'?: string;
  tenant?: string;
  framework?: string[];
  environment?: string[];
  jurisdiction?: string[];
  'data-class'?: string[];
  'reviewer-key'?: string;
  'rule-table'?: string;
  out?: string;
  'non-interactive'?: boolean;
  force?: boolean;
  json?: boolean;
}

async function initCompliance(values: ComplianceValues, io: CliIo): Promise<ExitCode> {
  const interactive = io.interactive === true && !values['non-interactive'];
  const ask = async (question: string): Promise<string | null> => (interactive ? ((await io.prompt?.(question)) ?? null) : null);

  // I-6: reviewer key is required and must be an Ed25519 public key PEM. No private key generation.
  if (values['reviewer-key'] === undefined) return fail(io, '--compliance requires --reviewer-key <public.pem> (an existing Ed25519 SPKI public key PEM; ARX never generates private keys)');
  const keyPath = path.resolve(io.cwd, values['reviewer-key']);
  let pem: string;
  try {
    pem = readFileSync(keyPath, 'utf8').replace(/\r\n/g, '\n');
  } catch (err) {
    return fail(io, `--reviewer-key is unreadable: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (/PRIVATE KEY/.test(pem)) return fail(io, `--reviewer-key ${path.relative(io.cwd, keyPath).split(path.sep).join('/')} is a private key; pass the public key PEM (ARX never generates private keys)`);
  let keyId: string;
  try {
    keyId = computeKeyId(pem);
  } catch (err) {
    return fail(io, `--reviewer-key is not a valid public key PEM: ${err instanceof Error ? err.message : String(err)}`);
  }

  // Collect declaration values, prompting only in interactive mode.
  const askList = async (label: string, provided: string[] | undefined, fallback: string[]): Promise<string[] | null> => {
    if (provided !== undefined) return provided;
    if (interactive) {
      const answer = await ask(`${label} (comma-separated, empty = ${fallback.join(', ')}): `);
      if (answer === null) return null;
      const items = answer.trim().length === 0 ? fallback : answer.split(',').map((s) => s.trim()).filter((s) => s.length > 0);
      return items;
    }
    return fallback;
  };

  let profileId: string | null | undefined = values['profile-id'];
  if (profileId === undefined && interactive) {
    profileId = await ask('profile id: ');
    if (profileId === null) return fail(io, 'prompt aborted before writing any files');
  }
  if (profileId === undefined) profileId = slugify(path.basename(io.cwd)) || 'default-profile';
  let tenant: string | null | undefined = values.tenant;
  if (tenant === undefined && interactive) {
    tenant = await ask('tenant slug: ');
    if (tenant === null) return fail(io, 'prompt aborted before writing any files');
  }
  if (tenant === undefined) tenant = COMPLIANCE_DEFAULTS.tenant;
  const frameworks = await askList('frameworks', values.framework, COMPLIANCE_DEFAULTS.frameworks);
  if (frameworks === null) return fail(io, 'prompt aborted before writing any files');
  const environments = await askList('environments', values.environment, COMPLIANCE_DEFAULTS.environments);
  if (environments === null) return fail(io, 'prompt aborted before writing any files');
  const jurisdictions = await askList('jurisdictions', values.jurisdiction, COMPLIANCE_DEFAULTS.jurisdictions);
  if (jurisdictions === null) return fail(io, 'prompt aborted before writing any files');
  const dataClasses = await askList('data classes', values['data-class'], COMPLIANCE_DEFAULTS.dataClasses);
  if (dataClasses === null) return fail(io, 'prompt aborted before writing any files');

  // Rule table: reuse an existing file, or scaffold a clean starter at policies/scope-rules.json.
  const outPath = path.resolve(io.cwd, values.out ?? 'arx.compliance.yaml');
  let tableRel: string;
  let tableFile: string;
  let tableText: string | null = null;
  if (values['rule-table'] !== undefined) {
    tableFile = path.resolve(io.cwd, values['rule-table']);
    tableRel = path.relative(io.cwd, tableFile).split(path.sep).join('/');
    let text: string;
    try {
      text = readFileSync(tableFile, 'utf8');
    } catch (err) {
      return fail(io, `--rule-table is unreadable: ${err instanceof Error ? err.message : String(err)}`);
    }
    try {
      RuleTableSchema.parse(JSON.parse(text.replace(/\r\n/g, '\n')));
    } catch (err) {
      return fail(io, `--rule-table is not a valid arx.scope.rule-table/1 JSON file: ${err instanceof Error ? err.message.split('\n')[0] : String(err)}`);
    }
  } else {
    tableFile = path.join(io.cwd, 'policies', 'scope-rules.json');
    tableRel = 'policies/scope-rules.json';
    tableText = `${JSON.stringify(STARTER_TABLE, null, 2)}\n`;
  }

  const existing: string[] = [outPath, ...(tableText !== null ? [tableFile] : [])].filter((f) => existsSync(f));
  if (existing.length > 0 && !values.force) {
    return fail(io, `refusing to overwrite ${existing.map((f) => path.relative(io.cwd, f).split(path.sep).join('/')).join(', ')} (pass --force to overwrite)`);
  }

  const profile: ComplianceProfile = {
    version: 1 as const,
    profileId,
    tenant,
    frameworks: [...frameworks],
    declarations: {
      environments: [...environments],
      jurisdictions: [...jurisdictions],
      dataClasses: [...dataClasses],
    },
    assetSelectors: [
      {
        id: 'default-include',
        sourceType: 'git-repo' as const,
        includePrefixes: ['github.com/'],
      },
    ],
    ruleTables: [{ tableId: 'starter-in-scope', path: tableRel, sha256: tableText !== null ? pinnedDigest(tableText) : pinnedDigest(readFileSync(tableFile, 'utf8')) }],
    trust: { signingKeys: [{ keyId, publicKeyPem: pem, roles: ['reviewer', 'approver'] }] },
    waivers: [],
    limitations: ['Scope decisions are empirical test evidence for human auditors; they make no assurance claims.'],
  };

  // Round-trip gate: render, then re-validate against the strict schema + repo-root path guard
  // BEFORE any file is written (forbidden wording in user flags fails here with exit 2).
  let yamlText: string;
  try {
    yamlText = renderComplianceProfileYaml(profile);
    parseComplianceProfile(yamlText, { repoRoot: io.cwd });
  } catch (err) {
    if (err instanceof ComplianceProfileError) {
      io.stderr.write(`error: invalid compliance profile: ${err.message}\n`);
      return 2;
    }
    io.stderr.write(`error: invalid compliance profile: ${(err as Error).message.split('\n')[0]}\n`);
    return 2;
  }

  const written: string[] = [];
  if (tableText !== null) {
    mkdirSync(path.dirname(tableFile), { recursive: true });
    writeFileSync(tableFile, tableText);
    written.push(tableRel);
  }
  mkdirSync(path.dirname(outPath), { recursive: true });
  writeFileSync(outPath, yamlText);
  written.push(path.relative(io.cwd, outPath).split(path.sep).join('/'));

  for (const rel of written) io.stdout.write(`wrote ${rel}\n`);
  if (values.json) {
    io.stdout.write(`${JSON.stringify({ ok: true, profile: path.relative(io.cwd, outPath).split(path.sep).join('/'), profileId, tenant, ruleTable: tableRel, ruleTableSha256: profile.ruleTables[0]!.sha256 })}\n`);
  } else {
    io.stdout.write('next: arx scope validate   (verifies the profile, rule-table digests and waivers)\n');
  }
  return 0;
}

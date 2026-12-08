/** `skillforge init` — scaffold a commented `skillforge.yaml` (and optionally the Capability-PR workflow). */
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import type { CliIo, ExitCode } from '../io.js';
import { fail } from './shared.js';

/** I-3: the gate runs only on Capability/Policy PRs, never on application-code PRs. */
export const I3_PATHS = ['.agents/**', '.claude/**', 'AGENTS.md', 'CLAUDE.md', 'mcp.json', 'skillforge.yaml', 'policies/**'] as const;

export function renderConfig(opts: { policyPack: string; harness: 'claude' | 'opencode' }): string {
  return `# SkillForge project config. Explicit CLI flags always override these values.
# Supported syntax: JSON, or simple YAML (key: value, string lists, # comments).

# L1 static-gate policy pack: a bundled pack id or a path to a pack file.
policyPack: ${opts.policyPack}

# Extra egress hosts treated as allowlisted (L1 URL checks + eval sandbox proxy).
allowHosts: []

# Extra folders searched for SKILL.md when a command gets no <dir> arguments.
# .agents/skills, .claude/skills and skills are always searched.
discoveryRoots: []

# Harness for \`skillforge eval\` / \`skillforge activate\`: claude | opencode
harness: ${opts.harness}

# Model snapshot forwarded to the harness (omit for the harness default).
# model: <model-snapshot>

# Eval isolation backend: isolated-home (text-only skills) | docker (required for skills with scripts)
backend: isolated-home

# SQLite trial cache, so repeated eval runs reuse identical trials.
cachePath: .skillforge/eval-cache.sqlite

# BYO-BAA inference endpoint: public-oss | vpc-gateway | vertex | bedrock | azure | foundry
# (SKILLFORGE_BAA_ENDPOINT in the environment takes precedence.)
baaEndpoint: public-oss
`;
}

export function renderWorkflow(opts: { policyPack: string; harness: 'claude' | 'opencode' }): string {
  return `# SkillForge Capability/Policy PR gate (I-3).
#
# \`paths\` lists agent-capability and policy files ONLY, so application-code PRs never
# trigger this workflow. On a capability/policy PR, the L1 static gate blocks merge
# using the CLI's fixed exit codes.

name: skillforge-admission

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

      - name: Run SkillForge verification gate
        id: verify
        uses: skillforge/verify-action@v1
        with:
          paths: '.agents .claude'
          policy-pack: ${opts.policyPack}
          mode: static
          harness: ${opts.harness}
          node-version: '24'
          comment-pr: 'true'
        env:
          # BYO-BAA inference endpoint. Omit for public-oss.
          SKILLFORGE_BAA_ENDPOINT: public-oss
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
    },
    allowPositionals: true,
  });
  if (positionals.length > 0) return fail(io, 'init takes no positional arguments (it writes into the current directory)');
  if (values.harness !== undefined && values.harness !== 'claude' && values.harness !== 'opencode') {
    return fail(io, '--harness must be claude or opencode');
  }
  const harness: 'claude' | 'opencode' = values.harness === 'claude' ? 'claude' : 'opencode';
  const opts = { policyPack: values.policy ?? 'owasp-agentic-soc2', harness };

  const targets: { file: string; content: string }[] = [{ file: path.join(io.cwd, 'skillforge.yaml'), content: renderConfig(opts) }];
  if (values['github-action']) {
    targets.push({ file: path.join(io.cwd, '.github', 'workflows', 'skillforge.yml'), content: renderWorkflow(opts) });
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
  io.stdout.write('next: skillforge scan   (auto-discovers .agents/skills, .claude/skills, skills)\n');
  return 0;
}

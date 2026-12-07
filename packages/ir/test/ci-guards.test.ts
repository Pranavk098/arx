import { spawnSync } from 'node:child_process';
import { mkdir, mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { REPO_ROOT } from './helpers.js';

const SCRIPT = path.join(REPO_ROOT, 'scripts', 'ci-guards.mjs');

function run(root?: string) {
  const r = spawnSync(process.execPath, root ? [SCRIPT, '--root', root] : [SCRIPT], { encoding: 'utf8' });
  return { status: r.status, out: `${r.stdout}${r.stderr}` };
}

async function fakeRepo(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(path.join(tmpdir(), 'sf-guards-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(root, ...rel.split('/'));
    await mkdir(path.dirname(full), { recursive: true });
    await writeFile(full, content);
  }
  return root;
}

const CLEAN = {
  'packages/ir/package.json': '{"name":"@skillforge/ir","dependencies":{"zod":"^4"}}',
  'packages/ir/src/index.ts': "export const x = 'verifiable empirical test evidence';\n",
  'packages/static-gate/src/index.ts': "import { CapabilityIRSchema, type CapabilityIR } from '@skillforge/ir';\nexport const s = CapabilityIRSchema;\n",
};

describe('scripts/ci-guards.mjs', () => {
  it('passes on the real repository', () => {
    const r = run();
    expect(r.out).toContain('all invariants hold');
    expect(r.status).toBe(0);
  });

  it('passes on a clean fake repo', async () => {
    expect(run(await fakeRepo(CLEAN)).status).toBe(0);
  });

  it.each([
    ['HIPAA-certified', "export const banner = 'HIPAA-certified skill';\n"],
    ['SOC 2 certified', 'export const t = `SOC 2 certified by SkillForge`;\n'],
    ['SOC2 certified', "export const t = 'soc2 Certified';\n"],
    ['guaranteed compliant', "export const t = 'guaranteed compliant';\n"],
    ['legally certified', "export const t = 'legally  certified';\n"],
  ])('legal-wording: fails on seeded "%s"', async (_phrase, src) => {
    const r = run(await fakeRepo({ ...CLEAN, 'packages/attest/src/report.ts': src }));
    expect(r.status).toBe(1);
    expect(r.out).toMatch(/FAIL legal-wording/);
  });

  it('legal-wording: comment lines explaining the ban and test files are allowed', async () => {
    const r = run(
      await fakeRepo({
        ...CLEAN,
        'packages/attest/src/report.ts': "// Never emit 'HIPAA-certified' (ADR-004)\n/* SOC 2 certified is banned */\nexport const ok = 1;\n",
        'packages/attest/src/report.test.ts': "expect(x).not.toContain('HIPAA-certified');\n",
      }),
    );
    expect(r.status).toBe(0);
  });

  it.each([
    ['static import', 'packages/ir/src/s3.ts', "import { S3Client } from '@aws-sdk/client-s3';\n"],
    ['dynamic import', 'packages/eval-engine/src/x.ts', "const m = await import('@google-cloud/storage');\n"],
    ['require', 'packages/hardener/src/x.cjs', "const d = require('dockerode');\n"],
    ['azure', 'packages/stack-compiler/src/x.ts', "export * from '@azure/identity';\n"],
    ['manifest dependency', 'packages/static-gate/package.json', '{"dependencies":{"@aws-sdk/client-s3":"^3"}}'],
  ])('cloud-sdk-leak: fails on %s', async (_label, file, src) => {
    const r = run(await fakeRepo({ ...CLEAN, [file]: src }));
    expect(r.status).toBe(1);
    expect(r.out).toMatch(/FAIL cloud-sdk-leak/);
  });

  it('cloud-sdk-leak: non-core packages (sandbox) may use dockerode', async () => {
    expect(run(await fakeRepo({ ...CLEAN, 'packages/sandbox/src/docker.ts': "import Docker from 'dockerode';\n" })).status).toBe(0);
  });

  it.each([
    ['deep import', "import { x } from '@skillforge/ir/src/ingest.js';\n"],
    ['relative import', "import { x } from '../../ir/src/index.js';\n"],
    ['redefined schema', "export const CapabilityIRSchema = z.object({});\n"],
    ['redefined type', 'export interface DeltaScorecard { verdict: string }\n'],
  ])('ir-boundary: fails on %s', async (_label, src) => {
    const r = run(await fakeRepo({ ...CLEAN, 'packages/static-gate/src/bad.ts': src }));
    expect(r.status).toBe(1);
    expect(r.out).toMatch(/FAIL ir-boundary/);
  });

  it('ir-boundary: JSON schema subpath import is allowed', async () => {
    const src = "import schema from '@skillforge/ir/schemas/capability-ir.schema.json' with { type: 'json' };\n";
    expect(run(await fakeRepo({ ...CLEAN, 'packages/static-gate/src/ok.ts': src })).status).toBe(0);
  });
});

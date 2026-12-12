import { describe, expect, it } from 'vitest';
import { ownersFor, parseCodeowners, planRemediationCampaign, type CampaignFinding } from '../src/campaign.js';

const CODEOWNERS = [
  '# Default owners',
  '*                     @acme/platform',
  '*.py                  @acme/ml',
  '/docs/*               @acme/docs',
  'apps/                 @acme/apps',
  '/services/payments/   @acme/payments @alice',
  '**/legacy             @acme/legacy',
  '/services/payments/vendored/',
  'config\\#1.yaml        ops@example.com',
].join('\n');

describe('parseCodeowners', () => {
  const rules = parseCodeowners(CODEOWNERS);

  it('parses patterns, owners and line numbers, skipping comments', () => {
    expect(rules.map((r) => [r.pattern, r.owners, r.line])).toEqual([
      ['*', ['@acme/platform'], 2],
      ['*.py', ['@acme/ml'], 3],
      ['/docs/*', ['@acme/docs'], 4],
      ['apps/', ['@acme/apps'], 5],
      ['/services/payments/', ['@acme/payments', '@alice'], 6],
      ['**/legacy', ['@acme/legacy'], 7],
      ['/services/payments/vendored/', [], 8],
      ['config\\#1.yaml', ['ops@example.com'], 9],
    ]);
  });

  it('applies GitHub last-match-wins glob semantics', () => {
    expect(ownersFor('src/index.ts', rules)).toEqual(['@acme/platform']);
    expect(ownersFor('src/model/train.py', rules)).toEqual(['@acme/ml']);
    expect(ownersFor('docs/guide.md', rules)).toEqual(['@acme/docs']);
    // `docs/*` owns direct children only.
    expect(ownersFor('docs/deep/guide.md', rules)).toEqual(['@acme/platform']);
    // Unanchored directory pattern matches at any depth.
    expect(ownersFor('apps/web/main.ts', rules)).toEqual(['@acme/apps']);
    expect(ownersFor('packages/apps/x.ts', rules)).toEqual(['@acme/apps']);
    // Later rule beats the earlier `*.py` rule.
    expect(ownersFor('services/payments/charge.py', rules)).toEqual(['@acme/payments', '@alice']);
    expect(ownersFor('x/legacy/old.ts', rules)).toEqual(['@acme/legacy']);
    // A trailing rule with no owners makes the path explicitly unowned.
    expect(ownersFor('services/payments/vendored/lib.ts', rules)).toEqual([]);
    expect(ownersFor('config#1.yaml', rules)).toEqual(['ops@example.com']);
  });
});

function f(path: string, severity: string, n = 0): CampaignFinding {
  return { ruleId: 'WF-HARDCODED-SECRET', path, severity, startLine: n + 1, findingId: `${path}:${n}` };
}

describe('planRemediationCampaign', () => {
  it('shards by owner and module with zero file collisions across batches', () => {
    const findings = [
      f('services/payments/charge.py', 'critical'),
      f('services/payments/refund.py', 'high'),
      f('apps/web/main.ts', 'medium'),
      f('src/index.ts', 'low'),
      f('lib/util.ts', 'high'),
      f('README.yaml', 'low'),
    ];
    const plan = planRemediationCampaign(findings, { codeownersText: CODEOWNERS });
    const all = [...plan.batches, ...plan.deferredBatches];
    const files = all.flatMap((b) => b.files);
    expect(new Set(files).size).toBe(files.length);
    expect(all.reduce((n, b) => n + b.findingCount, 0)).toBe(findings.length);
    for (const b of all) {
      for (const x of b.findings) expect(b.files).toContain(x.path);
      expect(new Set(b.files.map((p) => (p.includes('/') ? p.split('/')[0] : '(root)')))).toEqual(new Set([b.module]));
    }
    const payments = all.find((b) => b.owner === '@acme/payments @alice')!;
    expect(payments).toMatchObject({ module: 'services', findingCount: 2, maxSeverity: 'critical', week: 1 });
    expect(payments.branchName).toBe(`arx/remediate/${payments.batchId}`);
    // Platform owns src/, lib/ and the root file: three modules -> three batches, two this week (high first).
    const platform = all.filter((b) => b.owner === '@acme/platform');
    expect(platform.map((b) => [b.module, b.week])).toEqual([
      ['lib', 1],
      ['(root)', 1],
      ['src', 2],
    ]);
    expect(plan.batches[0]!.maxSeverity).toBe('critical');
  });

  it('enforces maxFindingsPerPr and maxPrsPerOwnerPerWeek, deferring overflow critical/high first', () => {
    const findings: CampaignFinding[] = [];
    for (let i = 0; i < 6; i++) findings.push(f(`src/low${i}.ts`, 'low'));
    for (let i = 0; i < 6; i++) findings.push(f(`src/crit${i}.ts`, 'critical'));
    for (let i = 0; i < 6; i++) findings.push(f(`src/high${i}.ts`, 'high'));
    const plan = planRemediationCampaign(findings, { maxFindingsPerPr: 3 });
    expect(plan.limits).toEqual({ maxPrsPerOwnerPerWeek: 2, maxFindingsPerPr: 3 });
    expect(plan.totals).toMatchObject({ findings: 18, batches: 6, scheduled: 2, deferred: 4, weeks: 3 });
    expect(plan.batches.map((b) => b.maxSeverity)).toEqual(['critical', 'critical']);
    expect(plan.deferredBatches.map((b) => [b.week, b.maxSeverity])).toEqual([
      [2, 'high'],
      [2, 'high'],
      [3, 'low'],
      [3, 'low'],
    ]);
    for (const b of [...plan.batches, ...plan.deferredBatches]) {
      expect(b.findingCount).toBeLessThanOrEqual(3);
      expect(b.owner).toBe('(unowned)');
    }
    expect(plan.owners).toEqual([{ owner: '(unowned)', totalBatches: 6, scheduledBatches: 2, deferredBatches: 4, totalFindings: 18 }]);
  });

  it('never splits a file across batches, flagging an oversized single-file batch instead', () => {
    const findings = Array.from({ length: 5 }, (_, i) => f('src/big.ts', 'high', i));
    const plan = planRemediationCampaign(findings, { maxFindingsPerPr: 2 });
    expect(plan.batches).toHaveLength(1);
    expect(plan.batches[0]).toMatchObject({ files: ['src/big.ts'], findingCount: 5, oversized: true });
  });

  it('is deterministic regardless of input order', () => {
    const findings = [f('a/x.ts', 'high'), f('b/y.ts', 'low'), f('a/z.ts', 'critical'), f('c.ts', 'medium')];
    const a = planRemediationCampaign(findings, { codeownersText: CODEOWNERS });
    const b = planRemediationCampaign([...findings].reverse(), { codeownersText: CODEOWNERS });
    expect(JSON.stringify(b)).toBe(JSON.stringify(a));
  });
});

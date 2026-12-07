import { beforeAll, describe, expect, it } from 'vitest';
import { HardeningPatchSchema, type CapabilityIR } from '@skillforge/ir';
import { generateActivationConfig } from '../src/index.js';
import { ingest, NOW } from './helpers.js';

describe('deterministic activation config generator (Recall < 0.70)', () => {
  let irs: CapabilityIR[];
  const recall = { 'deploy-to-vercel': 0.4, ponytail: 0.55, 'sql-database-assistant': 0.95 };

  beforeAll(async () => {
    irs = await Promise.all(['deploy-to-vercel', 'ponytail', 'sql-database-assistant'].map((n) => ingest(n)));
  });

  it('claude 2.1.336: emits .claude/CLAUDE.md with a /skill-name routing table and trigger map for low-recall skills only', async () => {
    const cfg = await generateActivationConfig({ irs, harness: 'claude', recall, now: NOW });
    expect(cfg.harnessVersion).toBe('2.1.336');
    expect(cfg.entries.map((e) => e.slug)).toEqual(['deploy-to-vercel', 'ponytail']);
    expect(cfg.files).toHaveLength(1);
    const { path, content } = cfg.files[0]!;
    expect(path).toBe('.claude/CLAUDE.md');
    expect(content).toContain('| deploy-to-vercel | `/deploy-to-vercel` |');
    expect(content).toContain('| ponytail | `/ponytail` |');
    expect(content).toContain('### Trigger map');
    expect(content).toContain('"deploy my app"');
    expect(content).toContain('0.40');
    expect(content).not.toContain('sql-database-assistant');
    expect(cfg.audit!.status).toBe('ACCEPT');
    expect(() => HardeningPatchSchema.parse(cfg.patch)).not.toThrow();
    expect(cfg.patch!.operatorsApplied).toEqual(['ACTIVATION-INDEX']);
  });

  it('opencode 2.4.4: emits an AGENTS.md skill-tool activation index', async () => {
    const cfg = await generateActivationConfig({ irs, harness: 'opencode', recall, now: NOW });
    expect(cfg.harnessVersion).toBe('2.4.4');
    expect(cfg.files[0]!.path).toBe('AGENTS.md');
    expect(cfg.files[0]!.content).toContain('Call the `skill` tool');
    expect(cfg.files[0]!.content).toContain('`skill({ name: "deploy-to-vercel" })`');
    expect(cfg.files[0]!.content).not.toContain('sql-database-assistant');
  });

  it('is byte-for-byte deterministic', async () => {
    const a = await generateActivationConfig({ irs, harness: 'claude', recall, now: NOW });
    const b = await generateActivationConfig({ irs: [...irs].reverse(), harness: 'claude', recall, now: NOW });
    expect(a.files).toEqual(b.files);
    expect(a.patch!.patchDigestSha256).toBe(b.patch!.patchDigestSha256);
  });

  it('emits nothing when every skill routes at or above 0.70', async () => {
    const cfg = await generateActivationConfig({ irs, harness: 'claude', recall: { 'deploy-to-vercel': 0.7, ponytail: 0.9, 'sql-database-assistant': 1 }, now: NOW });
    expect(cfg.files).toEqual([]);
    expect(cfg.patch).toBeNull();
  });
});

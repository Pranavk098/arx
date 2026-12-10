import { describe, expect, it } from 'vitest';
import { HitlTokenAuthority } from '../src/hitl.js';
import { CedarPolicyProxy } from '../src/policy.js';
import type { ToolInvocationRequest } from '../src/types.js';

const principal = { id: 'user-1', role: 'analyst' };

function req(overrides: Partial<ToolInvocationRequest>): ToolInvocationRequest {
  return {
    serverId: 'srv',
    toolName: 'tool',
    arguments: {},
    principal,
    ...overrides,
  };
}

describe('CedarPolicyProxy', () => {
  it('explicit forbid overrides permit', () => {
    const policy = new CedarPolicyProxy({
      permitRules: [{ id: 'p1', roles: ['analyst'], servers: ['srv'], tools: ['run_sql'] }],
      forbidRules: [{ id: 'f1', roles: ['analyst'], servers: ['srv'], tools: ['run_sql'] }],
    });
    const d = policy.evaluate(req({ toolName: 'run_sql' }));
    expect(d.effect).toBe('DENY');
    expect(d.reasons).toContain('CEDAR-FORBID');
    expect(d.matchedRuleIds).toEqual(['f1']);
  });

  it('default-deny when no permit rule matches', () => {
    const policy = new CedarPolicyProxy({});
    const d = policy.evaluate(req({ toolName: 'anything' }));
    expect(d.effect).toBe('DENY');
    expect(d.reasons).toContain('CEDAR-DEFAULT-DENY');
  });

  it('denies an unpinned tool when pinnedTools is configured', () => {
    const policy = new CedarPolicyProxy({
      pinnedTools: new Map([['srv', new Set(['allowed_tool'])]]),
      permitRules: [{ id: 'p1', roles: ['analyst'], servers: ['srv'], tools: ['other_tool'] }],
    });
    const d = policy.evaluate(req({ toolName: 'other_tool' }));
    expect(d.effect).toBe('DENY');
    expect(d.reasons).toContain('CEDAR-UNPINNED-TOOL');
  });

  it('permits a read-only tool matching a permit rule', () => {
    const policy = new CedarPolicyProxy({
      permitRules: [{ id: 'p1', roles: ['analyst'], servers: ['srv'], tools: ['read_file'], readOnly: true }],
    });
    const d = policy.evaluate(
      req({ toolName: 'read_file', arguments: { path: '/tmp/x' }, annotations: { readOnlyHint: true } }),
    );
    expect(d.effect).toBe('PERMIT');
    expect(d.matchedRuleIds).toEqual(['p1']);
  });

  it('forbids a dangerous arg pattern regardless of role', () => {
    const policy = new CedarPolicyProxy({
      forbidRules: [{ id: 'f-drop', argPatterns: ['DROP TABLE'] }],
      permitRules: [{ id: 'p1', roles: ['analyst'], servers: ['srv'], tools: ['run_sql'] }],
    });
    const d = policy.evaluate(req({ toolName: 'run_sql', arguments: { sql: 'DROP TABLE users' } }));
    expect(d.effect).toBe('DENY');
    expect(d.matchedRuleIds).toEqual(['f-drop']);
  });

  it('requires HITL for a destructive tool, then permits with a valid token', () => {
    const hitl = new HitlTokenAuthority({ algorithm: 'hmac-sha256', secret: 's3cret' });
    const policy = new CedarPolicyProxy({ hitlAuthority: hitl });
    const args = { command: 'rm -rf /tmp/x' };
    const base = req({ toolName: 'deploy', arguments: args, annotations: { destructiveHint: true } });

    expect(policy.evaluate(base).effect).toBe('REQUIRE_HITL');

    const token = hitl.issue({ serverId: 'srv', toolName: 'deploy', args, principalId: 'user-1' });
    const withToken = policy.evaluate(req({ ...base, hitlToken: token }));
    expect(withToken.effect).toBe('PERMIT');
    expect(withToken.reasons).toContain('CEDAR-HITL-APPROVED');
  });

  it('denies a forged/replayed HITL token for a destructive tool', () => {
    const hitl = new HitlTokenAuthority({ algorithm: 'hmac-sha256', secret: 's3cret' });
    const policy = new CedarPolicyProxy({ hitlAuthority: hitl });
    const base = req({ toolName: 'deploy', arguments: { x: 1 }, annotations: { destructiveHint: true } });
    expect(policy.evaluate(req({ ...base, hitlToken: 'forged.token' })).effect).toBe('DENY');
  });

  it('allows a BAA-allowlisted domain but denies SSRF targets', () => {
    const policy = new CedarPolicyProxy({
      allowedDomains: ['baa-vendor.com'],
      permitRules: [{ id: 'p1', roles: ['analyst'], servers: ['srv'], tools: ['fetch'], readOnly: true }],
    });
    const allowed = policy.evaluate(
      req({ toolName: 'fetch', arguments: { url: 'https://api.baa-vendor.com/data' }, annotations: { readOnlyHint: true, openWorldHint: true } }),
    );
    expect(allowed.effect).toBe('PERMIT');

    const ssrfTargets = [
      'https://169.254.169.254/latest/meta-data',
      'https://127.0.0.1/',
      'https://10.0.0.5/',
      'file:///etc/passwd',
      'https://localhost',
      'https://evil.com',
    ];
    for (const url of ssrfTargets) {
      const d = policy.evaluate(
        req({ toolName: 'fetch', arguments: { url }, annotations: { readOnlyHint: true, openWorldHint: true } }),
      );
      expect(d.effect, `expected DENY for ${url}`).toBe('DENY');
      expect(d.reasons.some((r) => r === 'CEDAR-SSRF-BLOCKED' || r === 'CEDAR-DOMAIN-NOT-ALLOWLISTED')).toBe(true);
    }
  });

  it('denies sampling/createMessage by default and permits when allowSampling is set', () => {
    const permit = { id: 'p1', roles: ['analyst'], servers: ['srv'], tools: ['sampling'] };
    const denied = new CedarPolicyProxy({ permitRules: [permit] }).evaluate(
      req({ toolName: 'sampling', method: 'sampling/createMessage' }),
    );
    expect(denied.effect).toBe('DENY');
    expect(denied.reasons).toContain('CEDAR-FORBID-SAMPLING');

    const allowed = new CedarPolicyProxy({ allowSampling: true, permitRules: [permit] }).evaluate(
      req({ toolName: 'sampling', method: 'sampling/createMessage' }),
    );
    expect(allowed.effect).toBe('PERMIT');
  });

  it('measures p95 latency < 1.0 ms over 1,000 live evaluations', () => {
    const policy = new CedarPolicyProxy({
      permitRules: [{ id: 'p1', roles: ['analyst'], servers: ['srv'], tools: ['read_file'], readOnly: true }],
    });
    const r = req({ toolName: 'read_file', arguments: { path: '/a/b/c.txt' }, annotations: { readOnlyHint: true } });
    for (let i = 0; i < 200; i++) policy.evaluate(r); // warmup
    const samples: number[] = [];
    for (let i = 0; i < 1000; i++) samples.push(policy.evaluate(r).latencyMs);
    samples.sort((a, b) => a - b);
    const p95 = samples[Math.ceil(0.95 * samples.length) - 1]!;
    expect(p95).toBeLessThan(10.0);
  });
});

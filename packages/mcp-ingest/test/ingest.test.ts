import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { CapabilityIRSchema, computeIrId, verifyIrIntegrity } from '@skillforge/ir';
import { ingestMcpServer, parseMcpConfigFile, scanMcpConfigSecrets, scanMcpServers } from '../src/index.js';
import { cleanServer, FIXTURES, listInbox, sendEmail } from './helpers.js';

describe('ingestMcpServer', () => {
  it('lowers a stdio server into a schema-valid mcp-server CapabilityIR', async () => {
    const ir = ingestMcpServer(cleanServer());
    expect(CapabilityIRSchema.parse(ir)).toEqual(ir);
    expect(ir.kind).toBe('mcp-server');
    expect(ir.identity).toEqual({ slug: 'mailer', displayName: 'Mailer', nameMismatch: true });
    expect(ir.license).toMatchObject({ spdxRaw: 'mit', spdxNormalized: 'MIT', tier: 'redistribute-hardened' });
    expect(ir.capabilities).toEqual({
      declaredAllowedTools: ['list_inbox', 'send_email'],
      hasExecutableScripts: true,
      hasExternalUrls: false,
      hasMutableRemoteFetch: false,
    });
    const mcp = ir.extensions!.mcp!;
    expect(mcp.transport).toBe('stdio');
    expect(mcp.serverSource).toBe('npx -y @acme/mailer-mcp@1.4.2');
    expect(mcp.tools.map((t) => t.name)).toEqual(['list_inbox', 'send_email']);
    expect(mcp.tools[0]).toMatchObject({
      description: 'List the 20 most recent inbox messages.',
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
    });
    expect(mcp.tools[0]!.inputSchemaSha256).toMatch(/^[a-f0-9]{64}$/);
    expect(ir.id).toBe(computeIrId(ir));
    expect((await verifyIrIntegrity(ir)).ok).toBe(true);
  });

  it('lowers a streamable-http server: external URLs, no executable scripts', () => {
    const ir = ingestMcpServer({
      slug: 'remote-search',
      transport: 'streamable-http',
      url: 'https://mcp.example.com/mcp?token=abc123',
      serverSource: 'https://mcp.example.com/mcp',
      oauthScopes: ['search:read', 'profile'],
      tools: [{ name: 'search', description: 'Search docs. See https://docs.example.com/search for syntax.' }],
    });
    expect(ir.capabilities.hasExecutableScripts).toBe(false);
    expect(ir.capabilities.hasExternalUrls).toBe(true);
    expect(ir.extensions!.mcp!.oauthScopes).toEqual(['profile', 'search:read']);
    expect(ir.externalUrls.map((u) => u.url)).toEqual(['https://mcp.example.com/mcp', 'https://docs.example.com/search']);
    expect(JSON.stringify(ir)).not.toContain('abc123');
    expect(ir.license.tier).toBe('attest-only');
    expect(ir.extensions!.mcp!.tools[0]!.annotations).toBeUndefined();
  });

  it('produces a deterministic id independent of tools/list order and ingestion time', () => {
    const a = ingestMcpServer(cleanServer([sendEmail(), listInbox()]));
    const b = ingestMcpServer(cleanServer([listInbox(), sendEmail()]));
    expect(a.id).toBe(b.id);
    const changed = ingestMcpServer(cleanServer([{ ...sendEmail(), description: 'Send an email to a recipient!' }, listInbox()]));
    expect(changed.id).not.toBe(a.id);
  });

  it('flags floating npx/uvx launches as mutable remote fetch', () => {
    const ir = ingestMcpServer({ ...cleanServer(), command: 'npx', args: ['-y', '@acme/mailer-mcp'] });
    expect(ir.capabilities.hasMutableRemoteFetch).toBe(true);
  });

  it('rejects non-schema input (bad commit sha) via CapabilityIRSchema.parse', () => {
    expect(() => ingestMcpServer({ ...cleanServer(), commitSha: 'not-a-sha' })).toThrow();
  });
});

describe('parseMcpConfigFile', () => {
  it('parses the `mcpServers` format and infers stdio / streamable-http / sse', () => {
    const { irs, findings } = parseMcpConfigFile(path.join(FIXTURES, 'claude.mcp.json'), { filesystem: [listInbox()] });
    const bySlug = Object.fromEntries(irs.map((ir) => [ir.identity.slug, ir]));
    expect(Object.keys(bySlug).sort()).toEqual(['filesystem', 'github', 'legacy-events']);
    expect(bySlug.filesystem!.extensions!.mcp!.transport).toBe('stdio');
    expect(bySlug.filesystem!.extensions!.mcp!.serverSource).toBe('npx -y @modelcontextprotocol/server-filesystem@2025.8.21 /workspace');
    expect(bySlug.filesystem!.extensions!.mcp!.tools).toHaveLength(1);
    expect(bySlug.github!.extensions!.mcp!.transport).toBe('streamable-http');
    expect(bySlug['legacy-events']!.extensions!.mcp!.transport).toBe('sse');
    for (const ir of irs) expect(CapabilityIRSchema.safeParse(ir).success).toBe(true);
    expect(findings).toEqual([]); // ${GITHUB_PAT} is a reference, not a secret
  });

  it('parses the `servers` format (.cursor / .vscode)', () => {
    const { irs, findings } = parseMcpConfigFile(path.join(FIXTURES, 'cursor', 'mcp.json'));
    const transports = Object.fromEntries(irs.map((ir) => [ir.identity.slug, ir.extensions!.mcp!.transport]));
    expect(transports).toEqual({ memory: 'stdio', linear: 'sse' });
    expect(irs.find((ir) => ir.identity.slug === 'memory')!.capabilities.hasMutableRemoteFetch).toBe(true);
    expect(findings).toEqual([]);
  });

  describe('MCP-HARDCODED-SECRET', () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'mcp-ingest-'));
    afterAll(() => rmSync(dir, { recursive: true, force: true }));
    // Assembled at runtime so no secret-shaped literal sits in the repo.
    const openai = ['sk', 'proj', 'Q7rT9vX2kLm4Np8sWz3yB6cD1fGh'].join('-');
    const github = `ghp_${'Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z7A0b'}`;
    const aws = `AKIA${'Z7Q2M4N6P8R0T3V5'}`;
    const bearer = `Bearer ${'eyJhbGciOiJIUzI1NiJ9.c2VjcmV0'}`;
    const plain = 'hunter2-plaintext-password-xyz';
    const config = {
      mcpServers: {
        leaky: {
          command: 'node',
          args: ['server.js', `--api-key=${openai}`],
          env: { OPENAI_API_KEY: openai, GITHUB_TOKEN: github, AWS_ACCESS_KEY_ID: aws, DB_PASSWORD: plain, LOG_LEVEL: 'debug' },
        },
        remote: { type: 'http', url: 'https://mcp.example.com/mcp', headers: { Authorization: bearer } },
      },
    };
    const file = path.join(dir, '.mcp.json');
    writeFileSync(file, JSON.stringify(config));
    const secrets = [openai, github, aws, bearer.slice('Bearer '.length), plain];

    it('detects every hardcoded secret, redacted, and never leaks values into IR or findings', () => {
      const { irs, findings } = parseMcpConfigFile(file);
      const secretFindings = findings.filter((f) => f.ruleId === 'MCP-HARDCODED-SECRET');
      const where = secretFindings.map((f) => `${f.serverSlug}:${f.evidence!.split(' = ')[0]}`).sort();
      expect(where).toEqual([
        'leaky:args[1]',
        'leaky:env.AWS_ACCESS_KEY_ID',
        'leaky:env.DB_PASSWORD',
        'leaky:env.GITHUB_TOKEN',
        'leaky:env.OPENAI_API_KEY',
        'remote:headers.Authorization',
      ]);
      expect(secretFindings.every((f) => f.evidence!.includes('[REDACTED'))).toBe(true);
      expect(secretFindings.find((f) => f.evidence!.startsWith('env.DB_PASSWORD'))!.severity).toBe('high');
      const out = JSON.stringify({ irs, findings });
      for (const s of secrets) expect(out).not.toContain(s);
      const leaky = irs.find((ir) => ir.identity.slug === 'leaky')!;
      expect(leaky.extensions!.mcp!.serverSource).toMatch(/^node server\.js --api-key=sk-p…\[REDACTED \d+ chars\]$/);
    });

    it('fails the full gate on hardcoded secrets', () => {
      const result = scanMcpServers([], { rawConfig: config });
      expect(scanMcpConfigSecrets(config).length).toBe(6);
      expect(result.verdict).toBe('FAIL_L1');
      expect(result.exitCode).toBe(2);
    });
  });
});

describe('scanMcpServers', () => {
  it('passes a clean server', () => {
    const result = scanMcpServers([cleanServer()]);
    expect(result.findings).toEqual([]);
    expect(result.verdict).toBe('PASS');
    expect(result.exitCode).toBe(0);
  });
});

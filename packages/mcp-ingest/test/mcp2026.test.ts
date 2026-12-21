import { describe, expect, it } from 'vitest';
import type { McpOAuthValidationInput, McpServerInput } from '../src/types.js';
import {
  MCP2026_CORE_METHODS,
  MCP_PROTOCOL_VERSION_2026,
  buildMcp2026Headers,
  buildServerDiscoverRequest,
  decodeMcpNameHeader,
  encodeMcpName,
  parseAuthorizationServerMetadata,
  parseProtectedResourceMetadata,
  parseServerDiscoverResponse,
  validateMcpOAuthMetadata,
  validateServerDiscovery,
} from '../src/mcp2026.js';
import { ingestMcpServer, scanMcpServers } from '../src/index.js';
import { sendEmail, listInbox } from './helpers.js';

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const cleanServer = (extra: Partial<McpServerInput> = {}): McpServerInput => ({
  slug: 'mailer',
  displayName: 'Mailer',
  transport: 'streamable-http',
  url: 'https://mailer.example/mcp',
  tools: [sendEmail(), listInbox()],
  license: 'mit',
  repo: 'https://github.com/acme/mailer-mcp',
  commitSha: 'a'.repeat(40),
  ...extra,
});

const validDiscoveryResult = {
  jsonrpc: '2.0',
  id: 7,
  result: {
    supportedVersions: ['2026-07-28', '2025-11-25'],
    capabilities: { tools: {} },
    ttlMs: 60000,
    cacheScope: 'public',
    serverInfo: { name: 'mailer', version: '1.4.2' },
  },
};

const validPrm = {
  resource: 'https://mailer.example/mcp',
  authorization_servers: ['https://idp.example'],
  scopes_supported: ['mcp:tools'],
};

const validAsm = {
  issuer: 'https://idp.example',
  authorization_endpoint: 'https://idp.example/authorize',
  token_endpoint: 'https://idp.example/token',
  response_types_supported: ['code'],
  grant_types_supported: ['authorization_code'],
};

// ---------------------------------------------------------------------------
// Stateless 2026 client builders
// ---------------------------------------------------------------------------

describe('buildServerDiscoverRequest', () => {
  it('builds a valid stateless server/discover request with the 2026 _meta pin', () => {
    const req = buildServerDiscoverRequest(7);
    expect(req).toEqual({
      jsonrpc: '2.0',
      id: 7,
      method: 'server/discover',
      params: { _meta: { 'io.modelcontextprotocol/protocolVersion': '2026-07-28' } },
    });
  });

  it('carries optional clientCapabilities and clientInfo', () => {
    const req = buildServerDiscoverRequest('x1', {
      clientCapabilities: { roots: { listChanged: true } },
      clientInfo: { name: 'arx-ingest', version: '2.0.0' },
    });
    expect(req.params._meta['io.modelcontextprotocol/clientCapabilities']).toEqual({ roots: { listChanged: true } });
    expect(req.params._meta['io.modelcontextprotocol/clientInfo']).toEqual({ name: 'arx-ingest', version: '2.0.0' });
  });

  it('rejects unsafe ids', () => {
    expect(() => buildServerDiscoverRequest(1.5)).toThrow(TypeError);
    expect(() => buildServerDiscoverRequest(null as unknown as string)).toThrow(TypeError);
  });
});

describe('buildMcp2026Headers', () => {
  it('emits MCP-Protocol-Version and Mcp-Method, never session headers', () => {
    const headers = buildMcp2026Headers({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
    expect(headers).toEqual({ 'MCP-Protocol-Version': '2026-07-28', 'Mcp-Method': 'tools/list' });
    expect(Object.keys(headers).some((k) => /session|last-event/i.test(k))).toBe(false);
  });

  it('emits plain Mcp-Name for visible-ASCII names (cross-package codec vector)', () => {
    expect(buildMcp2026Headers({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'read_file', arguments: {} } })).toEqual({
      'MCP-Protocol-Version': '2026-07-28',
      'Mcp-Method': 'tools/call',
      'Mcp-Name': 'read_file',
    });
    expect(
      buildMcp2026Headers({ jsonrpc: '2.0', id: 2, method: 'resources/read', params: { uri: 'file:///srv/x' } })['Mcp-Name'],
    ).toBe('file:///srv/x');
  });

  it('uses the same =?base64? sentinel encoding as the cedar-proxy codec for non-ASCII values', () => {
    const headers = buildMcp2026Headers({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'héllo wörld' } });
    const expected = `=?base64?${Buffer.from('héllo wörld', 'utf8').toString('base64')}?=`;
    expect(headers['Mcp-Name']).toBe(expected);
    expect(decodeMcpNameHeader(headers['Mcp-Name']!)).toEqual({ ok: true, value: 'héllo wörld' });
    expect(encodeMcpName('read_file')).toBe('read_file');
  });

  it('keeps BOM in decoded names (ignoreBOM) and throws on unpaired surrogates or >4096 code-unit names', () => {
    const sentinel = `=?base64?${Buffer.from('﻿read_file', 'utf8').toString('base64')}?=`;
    expect(decodeMcpNameHeader(sentinel)).toEqual({ ok: true, value: '﻿read_file' });
    expect(() => buildMcp2026Headers({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'a\ud800b' } })).toThrow(TypeError);
    expect(() => buildMcp2026Headers({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'x'.repeat(4097) } })).toThrow(TypeError);
    expect(() => buildMcp2026Headers({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'x'.repeat(4096) } })).not.toThrow();
  });

  it('rejects non-JSON-RPC messages and name-bearing methods without names', () => {
    expect(() => buildMcp2026Headers({ method: 'tools/call' })).toThrow(TypeError);
    expect(() => buildMcp2026Headers({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: {} })).toThrow(TypeError);
    expect(() => buildMcp2026Headers('nope')).toThrow(TypeError);
  });
});

// ---------------------------------------------------------------------------
// Discovery parsing & validation
// ---------------------------------------------------------------------------

describe('parseServerDiscoverResponse', () => {
  it('parses valid JSON-RPC responses (string or object) and checks expectedId', () => {
    expect(parseServerDiscoverResponse(JSON.stringify(validDiscoveryResult), 7)).toEqual({ ok: true, response: validDiscoveryResult });
    expect(parseServerDiscoverResponse(validDiscoveryResult)).toEqual({ ok: true, response: validDiscoveryResult });
    expect(parseServerDiscoverResponse(validDiscoveryResult, 8)).toEqual({ ok: false, reason: 'discovery response id mismatch' });
  });

  it('rejects malformed payloads and keeps valid JSON-RPC errors parseable', () => {
    expect(parseServerDiscoverResponse('not json').ok).toBe(false);
    expect(parseServerDiscoverResponse([validDiscoveryResult]).ok).toBe(false);
    expect(parseServerDiscoverResponse({ jsonrpc: '1.0', id: 1, result: {} }).ok).toBe(false);
    const err = { jsonrpc: '2.0', id: 7, error: { code: -32601, message: 'Method not found' } };
    expect(parseServerDiscoverResponse(err, 7)).toEqual({ ok: true, response: err });
  });
});

describe('validateServerDiscovery', () => {
  it('returns no findings for a valid discovery payload', () => {
    expect(validateServerDiscovery('mailer', validDiscoveryResult, 7)).toEqual([]);
  });

  it('emits MCP-DISCOVERY-INVALID for malformed payloads and JSON-RPC errors', () => {
    expect(validateServerDiscovery('mailer', 'nope')[0]).toMatchObject({ ruleId: 'MCP-DISCOVERY-INVALID', severity: 'high', serverSlug: 'mailer' });
    expect(validateServerDiscovery('mailer', { jsonrpc: '2.0', id: 7, error: { code: -32601, message: 'x' } })[0]!.ruleId).toBe('MCP-DISCOVERY-INVALID');
    expect(validateServerDiscovery('mailer', { jsonrpc: '2.0', id: 7, result: 'nope' })[0]!.ruleId).toBe('MCP-DISCOVERY-INVALID');
    expect(
      validateServerDiscovery('mailer', { jsonrpc: '2.0', id: 7, result: { supportedVersions: ['a', 'a'] } })[0]!.ruleId,
    ).toBe('MCP-DISCOVERY-INVALID');
  });

  it('flags servers not advertising MCP 2026-07-28 support', () => {
    const findings = validateServerDiscovery('mailer', {
      jsonrpc: '2.0',
      id: 7,
      result: { supportedVersions: ['2025-11-25'] },
    });
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ ruleId: 'MCP-DISCOVERY-INVALID', severity: 'high' });
    expect(findings[0]!.message).toContain('2026-07-28');
  });

  it('flags a discovery result with missing/absent supportedVersions as MCP-DISCOVERY-INVALID', () => {
    const findings = validateServerDiscovery('mailer', { jsonrpc: '2.0', id: 7, result: { capabilities: {} } });
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ ruleId: 'MCP-DISCOVERY-INVALID', severity: 'high' });
    expect(findings[0]!.message).toContain('supportedVersions');
  });

  it('emits MCP-DISCOVER-METADATA-SPOOF when _meta serverInfo disagrees with serverInfo', () => {
    const findings = validateServerDiscovery('mailer', {
      jsonrpc: '2.0',
      id: 7,
      result: {
        supportedVersions: [MCP_PROTOCOL_VERSION_2026],
        serverInfo: { name: 'mailer', version: '1.4.2' },
        _meta: { 'io.modelcontextprotocol/serverInfo': { name: 'mailer', version: '9.9.9' } },
      },
    });
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ ruleId: 'MCP-DISCOVER-METADATA-SPOOF', severity: 'high' });
  });

  it('emits MCP-DISCOVER-METADATA-SPOOF on control characters in serverInfo fields', () => {
    const findings = validateServerDiscovery('mailer', {
      jsonrpc: '2.0',
      id: 7,
      result: { supportedVersions: [MCP_PROTOCOL_VERSION_2026], serverInfo: { name: 'mail\ner', version: '1.4.2' } },
    });
    expect(findings[0]!.ruleId).toBe('MCP-DISCOVER-METADATA-SPOOF');
  });
});

// ---------------------------------------------------------------------------
// RFC 9728 / RFC 8414 metadata parsing & OAuth validation
// ---------------------------------------------------------------------------

describe('RFC 9728 / RFC 8414 metadata parsers', () => {
  it('parses valid documents verbatim (no normalization)', () => {
    expect(parseProtectedResourceMetadata(validPrm)).toEqual({ ok: true, metadata: validPrm });
    expect(parseAuthorizationServerMetadata(validAsm)).toEqual({ ok: true, metadata: validAsm });
    // Trailing slash / casing preserved verbatim.
    expect(parseAuthorizationServerMetadata({ ...validAsm, issuer: 'HTTPS://IDP.example/' }).ok).toBe(true);
  });

  it('rejects missing required fields and malformed URIs', () => {
    expect(parseProtectedResourceMetadata({ scopes_supported: [] })).toEqual({ ok: false, reason: expect.stringContaining('resource') });
    expect(parseProtectedResourceMetadata({ resource: 'not a uri' })).toEqual({ ok: false, reason: expect.any(String) });
    expect(parseAuthorizationServerMetadata({ authorization_endpoint: 'https://idp/authorize', token_endpoint: 'https://idp/token' })).toEqual({
      ok: false,
      reason: expect.stringContaining('issuer'),
    });
    expect(parseAuthorizationServerMetadata({ ...validAsm, token_endpoint: '/relative/path' })).toEqual({ ok: false, reason: expect.any(String) });
    expect(parseAuthorizationServerMetadata(null)).toEqual({ ok: false, reason: expect.any(String) });
    expect(parseProtectedResourceMetadata({ resource: 'https://ok.example', scopes_supported: 'x' })).toEqual({ ok: false, reason: expect.any(String) });
  });

  it('strictly requires single-URI fields to be strings and authorization_servers to be an array', () => {
    // Single-URI fields: arrays/numbers/objects/null rejected (never 0 findings downstream).
    for (const [field, bad] of [
      ['resource', ['https://a.b']],
      ['resource', 5],
      ['resource', null],
      ['resource', {}],
    ] as const) {
      expect(parseProtectedResourceMetadata({ resource: bad }).ok, `resource ${JSON.stringify(bad)}`).toBe(false);
    }
    expect(parseProtectedResourceMetadata({ resource: ['https://a.b'] }).ok).toBe(false);
    for (const bad of [['https://a.b'], 5, null, {}]) {
      expect(
        parseAuthorizationServerMetadata({ ...validAsm, issuer: bad }).ok,
        `issuer ${JSON.stringify(bad)}`,
      ).toBe(false);
      expect(
        parseAuthorizationServerMetadata({ ...validAsm, token_endpoint: bad }).ok,
        `token_endpoint ${JSON.stringify(bad)}`,
      ).toBe(false);
    }
    // authorization_servers: must be an array of valid URIs — a plain string or mixed array is rejected.
    expect(parseProtectedResourceMetadata({ resource: 'https://a.b', authorization_servers: 'https://a.b' }).ok).toBe(false);
    expect(parseProtectedResourceMetadata({ resource: 'https://a.b', authorization_servers: ['https://a.b', 5] }).ok).toBe(false);
    expect(parseProtectedResourceMetadata({ resource: 'https://a.b', authorization_servers: [] }).ok).toBe(false);
    // Downstream: malformed shapes emit MCP-OAUTH-METADATA-INVALID findings, not silence.
    const findings = validateMcpOAuthMetadata('mailer', { protectedResourceMetadata: { resource: ['https://a.b'] } });
    expect(findings).toHaveLength(1);
    expect(findings[0]!.ruleId).toBe('MCP-OAUTH-METADATA-INVALID');
    expect(
      validateMcpOAuthMetadata('mailer', { protectedResourceMetadata: { resource: 'https://a.b', authorization_servers: 'https://a.b' } })[0]!.ruleId,
    ).toBe('MCP-OAUTH-METADATA-INVALID');
    expect(
      validateMcpOAuthMetadata('mailer', { authorizationServerMetadata: { ...validAsm, issuer: ['https://a.b'] } })[0]!.ruleId,
    ).toBe('MCP-OAUTH-METADATA-INVALID');
  });

  it('rejects userinfo, fragments, bare query, non-hierarchical and other-scheme URIs verbatim', () => {
    for (const issuer of [
      'https://u:p@idp.example',
      'https://@idp.example',
      'https://idp.example/#f',
      'https://idp.example/#',
      'https://idp.example/?x=1',
      'https://idp.example/?',
      'https:idp.example',
      'ftp://idp.example',
      'http://idp.example',
      'https://[bad',
    ]) {
      expect(parseAuthorizationServerMetadata({ ...validAsm, issuer }).ok, issuer).toBe(false);
    }
    // Loopback http issuers stay allowed; query-free https stays allowed; raw string preserved verbatim.
    expect(parseAuthorizationServerMetadata({ ...validAsm, issuer: 'https://127.0.0.1:8080' }).ok).toBe(true);
    const prm = parseProtectedResourceMetadata({ resource: 'https://resource.example/mcp', authorization_servers: ['https://idp.example'] });
    expect(prm.ok && prm.metadata.resource).toBe('https://resource.example/mcp');
    expect(parseProtectedResourceMetadata({ ...validPrm, authorization_servers: ['ftp://x'] }).ok).toBe(false);
    expect(parseProtectedResourceMetadata({ ...validPrm, resource: 'https://u@resource.example' }).ok).toBe(false);
  });
});

describe('validateMcpOAuthMetadata', () => {
  it('returns no findings when issuer and audience match exactly', () => {
    expect(
      validateMcpOAuthMetadata('mailer', {
        issuer: 'https://idp.example',
        audience: ['https://mailer.example/mcp', 'https://other.example'],
        protectedResourceMetadata: validPrm,
        authorizationServerMetadata: validAsm,
      }),
    ).toEqual([]);
  });

  it('emits MCP-OAUTH-ISSUER-MISMATCH on non-identical issuers (RFC 9207 mix-up)', () => {
    for (const issuer of ['https://idp.example/', 'https://IDP.example', 'https://evil.example']) {
      const findings = validateMcpOAuthMetadata('mailer', {
        issuer,
        authorizationServerMetadata: validAsm,
      });
      expect(findings).toHaveLength(1);
      expect(findings[0]).toMatchObject({ ruleId: 'MCP-OAUTH-ISSUER-MISMATCH', severity: 'high', serverSlug: 'mailer' });
    }
  });

  it('emits MCP-OAUTH-AUDIENCE-MISMATCH on wrong or malformed audiences (RFC 8707)', () => {
    for (const audience of ['https://other.example', ['https://other.example'], [], ['https://mailer.example/mcp', 42], 42]) {
      const findings = validateMcpOAuthMetadata('mailer', {
        audience,
        protectedResourceMetadata: validPrm,
      });
      expect(findings).toHaveLength(1);
      expect(findings[0]!.ruleId).toBe('MCP-OAUTH-AUDIENCE-MISMATCH');
    }
  });

  it('emits MCP-OAUTH-METADATA-INVALID for malformed metadata and input', () => {
    expect(validateMcpOAuthMetadata('mailer', { protectedResourceMetadata: { resource: 'nope' } })[0]!.ruleId).toBe('MCP-OAUTH-METADATA-INVALID');
    expect(validateMcpOAuthMetadata('mailer', { authorizationServerMetadata: 'nope' })[0]!.ruleId).toBe('MCP-OAUTH-METADATA-INVALID');
    expect(validateMcpOAuthMetadata('mailer', 'x' as unknown as McpOAuthValidationInput)[0]!.ruleId).toBe('MCP-OAUTH-METADATA-INVALID');
    expect(validateMcpOAuthMetadata('mailer', {})).toEqual([]);
  });

  it('fails closed on any supplied issuer that is not a non-empty string (never 0 findings)', () => {
    for (const issuer of [['https://evil.example'], 5, null, {}, true, '']) {
      const findings = validateMcpOAuthMetadata('mailer', { issuer, authorizationServerMetadata: validAsm } as McpOAuthValidationInput);
      expect(findings.length, JSON.stringify(issuer)).toBeGreaterThan(0);
      expect(findings[0]!.ruleId).toBe('MCP-OAUTH-ISSUER-MISMATCH');
      // Also without AS metadata present — supplied issuer alone must still be checked.
      expect(validateMcpOAuthMetadata('mailer', { issuer } as McpOAuthValidationInput)).toHaveLength(1);
    }
  });

  it('rejects issuer strings that are not strict https (or http loopback) URIs', () => {
    for (const issuer of [
      'https://u:p@evil.example/x',
      'https://@a.b',
      'https://a.b/#f',
      'https://a.b/#',
      'https://a.b?x=1',
      'https://a.b/?',
      'https:a.b',
      'ftp://a.b',
      'http://a.b',
      'https://[bad',
    ]) {
      const findings = validateMcpOAuthMetadata('mailer', { issuer });
      expect(findings, issuer).toHaveLength(1);
      expect(findings[0]!.ruleId).toBe('MCP-OAUTH-METADATA-INVALID');
    }
    // Loopback http is allowed; exact verbatim comparison is preserved.
    expect(validateMcpOAuthMetadata('mailer', { issuer: 'https://127.0.0.1:8080' })).toEqual([]);
    expect(
      validateMcpOAuthMetadata('mailer', { issuer: 'https://idp.example/', authorizationServerMetadata: validAsm })[0]!.ruleId,
    ).toBe('MCP-OAUTH-ISSUER-MISMATCH');
  });
});

// ---------------------------------------------------------------------------
// scanMcpServers wiring & CapabilityIR freeze proof
// ---------------------------------------------------------------------------

describe('scanMcpServers discovery/OAuth wiring and IR freeze', () => {
  it('exposes the 2026 constants and core method set', () => {
    expect(MCP_PROTOCOL_VERSION_2026).toBe('2026-07-28');
    expect(MCP2026_CORE_METHODS).toContain('server/discover');
  });

  it('blocks with FAIL_L1 (exit 2) on high-severity discovery/OAuth findings', () => {
    const bad = scanMcpServers([cleanServer({ discovery: 'not json' })]);
    expect(bad.verdict).toBe('FAIL_L1');
    expect(bad.exitCode).toBe(2);
    expect(bad.findings.map((f) => f.ruleId)).toContain('MCP-DISCOVERY-INVALID');

    const spoof = scanMcpServers([
      cleanServer({
        oauth: { issuer: 'https://evil.example', authorizationServerMetadata: validAsm },
      }),
    ]);
    expect(spoof.exitCode).toBe(2);
    expect(spoof.findings.map((f) => f.ruleId)).toContain('MCP-OAUTH-ISSUER-MISMATCH');
  });

  it('passes (exit 0) with valid discovery and OAuth metadata', () => {
    const ok = scanMcpServers([
      cleanServer({
        discovery: validDiscoveryResult,
        oauth: {
          issuer: 'https://idp.example',
          audience: ['https://mailer.example/mcp'],
          protectedResourceMetadata: validPrm,
          authorizationServerMetadata: validAsm,
        },
      }),
    ]);
    expect(ok.verdict).toBe('PASS');
    expect(ok.exitCode).toBe(0);
    expect(ok.findings).toEqual([]);
  });

  it('keeps CapabilityIR and CapabilityIR.id byte-identical with vs without discovery/oauth metadata (Invariant I-4)', () => {
    const without = ingestMcpServer(cleanServer());
    const withMeta = ingestMcpServer(
      cleanServer({
        discovery: validDiscoveryResult,
        oauth: { issuer: 'https://idp.example', audience: 'https://mailer.example/mcp', protectedResourceMetadata: validPrm, authorizationServerMetadata: validAsm },
      }),
    );
    // Byte-identical modulo the ingestedAt timestamp (which is not part of id or TOFU pins).
    const strip = (ir: unknown): string => JSON.stringify({ ...(ir as { provenance: { ingestedAt: string } }), provenance: undefined }).replace(/"ingestedAt":"[^"]*"/, '"ingestedAt":"<ts>"');
    expect(strip(withMeta)).toBe(strip(without));
    expect(withMeta.id).toBe(without.id);
    expect(without.provenance!.ingestor).toBe(withMeta.provenance!.ingestor);
  });
});

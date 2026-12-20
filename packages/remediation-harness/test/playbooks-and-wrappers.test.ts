import { spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { fileURLToPath, pathToFileURL } from 'node:url';
import ts from 'typescript';
import { describe, expect, it } from 'vitest';
import { EVIDENCE_DISCLAIMER, sha256Hex } from '@arx-sec/ir';
import type { FindingProof } from '@arx-sec/verifier-kernel';
import {
  BUILTIN_PLAYBOOK_BUNDLE,
  PLAYBOOK_BUNDLE_SCHEMA,
  PLAYBOOK_RULE_ALIASES,
  PLAYBOOK_RULE_IDS,
  PLAYBOOK_SIG_SCHEMA,
  PlaybookIntegrityError,
  assertVerifiedPlaybookBundle,
  isVerifiedPlaybookBundle,
  lookupPlaybooks,
  normalizePlaybookLanguage,
  normalizePlaybookRuleId,
  playbookPayloadSha256,
  renderPlaybooksForSystemPrompt,
  signPlaybookBundle,
  verifyPlaybookBundle,
  type PlaybookBundlePayload,
  type PlaybookFramework,
} from '../src/playbooks.js';
import {
  ARCHITECTURAL_SURFACE_PATTERNS,
  GroundedEngineeringTicketSchema,
  buildGroundedTicket,
  buildGroundedTickets,
  classifyNonEditableSurface,
  partitionRemediableFindings,
  renderTicketBundleMarkdown,
  renderTicketMarkdown,
} from '../src/tickets.js';
import {
  ClientWrapperSpecSchema,
  generateClientWrapper,
  verifyGeneratedClientWrapper,
  type ClientWrapperSpec,
} from '../src/client-wrapper.js';

function genEd25519Pem() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  };
}

function makeFinding(overrides: {
  path: string;
  ruleId?: string;
  excerpt?: string;
  observedOutput?: string;
  startLine?: number;
  endLine?: number;
  byteOffset?: number;
}): FindingProof {
  const excerpt = overrides.excerpt ?? 'const dangerous = execSync(userInput);';
  const ruleId = overrides.ruleId ?? 'WF-RCE-SHELL';
  const startLine = overrides.startLine ?? 12;
  const endLine = overrides.endLine ?? 12;
  return {
    findingId: `demo/${ruleId}/${overrides.path}:${startLine}`,
    ruleId,
    witnessType: 'byte-span',
    artifact: {
      path: overrides.path,
      sha256: sha256Hex(Buffer.from(excerpt, 'utf8')),
      startLine,
      endLine,
      ...(overrides.byteOffset !== undefined ? { byteOffset: overrides.byteOffset } : { byteOffset: 42 }),
      verbatimExcerpt: excerpt,
    },
    reproducer: {
      kind: 'deterministic-check',
      commandOrCheck: `arx scan --rule ${ruleId} ${overrides.path}`,
      observedOutput: overrides.observedOutput ?? `${ruleId} ${overrides.path}:${startLine} ${excerpt}`,
    },
    productionRisk: 'rce',
    controlCitations: [
      {
        controlId: 'OWASP-ASI05',
        framework: 'OWASP-Agentic-Top10',
        version: '2026',
        agency: 'OWASP',
        clauseRef: 'ASI05',
        sourceUrl: 'https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/',
      },
    ],
  };
}

// ============================================================================ E1.1 Playbooks

describe('E1.1 signed remediation playbooks', () => {
  it('covers all 8 core rules across TS and Python frameworks plus alias normalization', () => {
    expect(PLAYBOOK_RULE_IDS).toHaveLength(8);
    expect(PLAYBOOK_RULE_ALIASES['WF-MISSING-AUDIT-LOG']).toBe('WF-MISSING-AUDIT');
    expect(PLAYBOOK_RULE_ALIASES['WF-UNRESTRICTED-FILESYSTEM-TOOL']).toBe('WF-UNSAFE-FS-ACCESS');

    expect(normalizePlaybookRuleId('WF-MISSING-AUDIT-LOG')).toBe('WF-MISSING-AUDIT');
    expect(normalizePlaybookRuleId('WF-UNRESTRICTED-FILESYSTEM-TOOL')).toBe('WF-UNSAFE-FS-ACCESS');
    expect(normalizePlaybookRuleId('WF-RCE-SHELL')).toBe('WF-RCE-SHELL');
    expect(normalizePlaybookRuleId('WF-UNKNOWN-RULE')).toBeUndefined();

    expect(normalizePlaybookLanguage('typescript')).toBe('ts');
    expect(normalizePlaybookLanguage('JavaScript')).toBe('ts');
    expect(normalizePlaybookLanguage('js')).toBe('ts');
    expect(normalizePlaybookLanguage('ts')).toBe('ts');
    expect(normalizePlaybookLanguage('Python')).toBe('py');
    expect(normalizePlaybookLanguage('py')).toBe('py');
    expect(normalizePlaybookLanguage('rust')).toBeUndefined();

    for (const ruleId of PLAYBOOK_RULE_IDS) {
      const tsEntries = lookupPlaybooks(BUILTIN_PLAYBOOK_BUNDLE, { ruleIds: [ruleId], language: 'ts' });
      const pyEntries = lookupPlaybooks(BUILTIN_PLAYBOOK_BUNDLE, { ruleIds: [ruleId], language: 'py' });
      expect(tsEntries.length, `TS playbook missing for ${ruleId}`).toBeGreaterThanOrEqual(1);
      expect(pyEntries.length, `Python playbook missing for ${ruleId}`).toBeGreaterThanOrEqual(1);
      expect(tsEntries[0]!.ruleId).toBe(ruleId);
      expect(pyEntries[0]!.ruleId).toBe(ruleId);
    }

    // Alias lookup returns canonical rule playbooks and deduplicates
    const aliasLookup = lookupPlaybooks(BUILTIN_PLAYBOOK_BUNDLE, {
      ruleIds: ['WF-MISSING-AUDIT-LOG', 'WF-MISSING-AUDIT', 'WF-UNRESTRICTED-FILESYSTEM-TOOL'],
      language: 'ts',
      framework: 'mcp',
    });
    expect(aliasLookup.map((e) => e.ruleId)).toEqual(['WF-MISSING-AUDIT', 'WF-UNSAFE-FS-ACCESS']);
    expect(aliasLookup.every((e) => e.framework === 'mcp')).toBe(true);

    // Every required framework is represented in BUILTIN_PLAYBOOK_BUNDLE
    const tsFrameworks = new Set(BUILTIN_PLAYBOOK_BUNDLE.entries.filter((e) => e.language === 'ts').map((e) => e.framework));
    const pyFrameworks = new Set(BUILTIN_PLAYBOOK_BUNDLE.entries.filter((e) => e.language === 'py').map((e) => e.framework));
    for (const fw of ['esm', 'mcp', 'langgraph', 'openai-agents', 'generic'] as PlaybookFramework[]) {
      expect(tsFrameworks.has(fw), `missing TS framework ${fw}`).toBe(true);
    }
    for (const fw of ['fastmcp', 'crewai', 'langgraph', 'generic'] as PlaybookFramework[]) {
      expect(pyFrameworks.has(fw), `missing Python framework ${fw}`).toBe(true);
    }
  });

  it('deeply freezes BUILTIN_PLAYBOOK_BUNDLE and verified bundles', () => {
    expect(Object.isFrozen(BUILTIN_PLAYBOOK_BUNDLE)).toBe(true);
    expect(Object.isFrozen(BUILTIN_PLAYBOOK_BUNDLE.entries)).toBe(true);
    const first = BUILTIN_PLAYBOOK_BUNDLE.entries[0]!;
    expect(Object.isFrozen(first)).toBe(true);
    expect(Object.isFrozen(first.imperativeSteps)).toBe(true);
    expect(Object.isFrozen(first.forbiddenPatterns)).toBe(true);
    expect(Object.isFrozen(first.controlIds)).toBe(true);

    const { publicKeyPem, privateKeyPem } = genEd25519Pem();
    const signed = signPlaybookBundle(BUILTIN_PLAYBOOK_BUNDLE, privateKeyPem, {
      keyId: 'arx-ci-key-1',
      issuer: 'arx-sec',
      issuedAt: '2026-12-13T00:00:00.000Z',
    });
    expect(signed.signature.schema).toBe(PLAYBOOK_SIG_SCHEMA);
    expect(signed.payload.schema).toBe(PLAYBOOK_BUNDLE_SCHEMA);
    expect(signed.signature.payloadSha256).toBe(playbookPayloadSha256(BUILTIN_PLAYBOOK_BUNDLE));

    const res = verifyPlaybookBundle(signed, publicKeyPem);
    expect(res.ok).toBe(true);
    expect(res.bundle).toBeDefined();
    expect(Object.isFrozen(res.bundle)).toBe(true);
    expect(Object.isFrozen(res.bundle!.entries)).toBe(true);
    expect(Object.isFrozen(res.bundle!.entries[0])).toBe(true);
    expect(Object.isFrozen(res.bundle!.entries[0]!.imperativeSteps)).toBe(true);
  });

  it('fails closed on tampered payload, tampered signature, wrong key, non-Ed25519 key, and schema violations', () => {
    const key1 = genEd25519Pem();
    const key2 = genEd25519Pem();
    const signed = signPlaybookBundle(BUILTIN_PLAYBOOK_BUNDLE, key1.privateKeyPem);

    // 1. Tampered payload
    const tamperedPayload = structuredClone(signed) as { payload: PlaybookBundlePayload; signature: typeof signed.signature };
    (tamperedPayload.payload.entries[0] as { title: string }).title = 'tampered title';
    const rPayload = verifyPlaybookBundle(tamperedPayload, key1.publicKeyPem);
    expect(rPayload.ok).toBe(false);
    expect(rPayload.reason).toMatch(/tampered|digest/i);

    // 2. Tampered signature
    const tamperedSig = structuredClone(signed) as { payload: PlaybookBundlePayload; signature: { signature: string } };
    const flippedChar = tamperedSig.signature.signature[0] === 'A' ? 'B' : 'A';
    tamperedSig.signature.signature = flippedChar + tamperedSig.signature.signature.slice(1);
    const rSig = verifyPlaybookBundle(tamperedSig, key1.publicKeyPem);
    expect(rSig.ok).toBe(false);
    expect(rSig.reason).toMatch(/signature/i);

    // 3. Wrong Ed25519 public key
    const rWrongKey = verifyPlaybookBundle(signed, key2.publicKeyPem);
    expect(rWrongKey.ok).toBe(false);

    // 4. Non-Ed25519 keys (RSA and ECDSA P-256) rejected at both sign and verify
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const rsaPriv = rsa.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const rsaPub = rsa.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    expect(() => signPlaybookBundle(BUILTIN_PLAYBOOK_BUNDLE, rsaPriv)).toThrow(PlaybookIntegrityError);
    expect(verifyPlaybookBundle(signed, rsaPub).ok).toBe(false);

    const ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const ecPriv = ec.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const ecPub = ec.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    expect(() => signPlaybookBundle(BUILTIN_PLAYBOOK_BUNDLE, ecPriv)).toThrow(PlaybookIntegrityError);
    expect(verifyPlaybookBundle(signed, ecPub).ok).toBe(false);

    // 5. Malformed / extra fields rejected (.strict())
    expect(verifyPlaybookBundle(null, key1.publicKeyPem).ok).toBe(false);
    expect(verifyPlaybookBundle({ ...signed, extra: true }, key1.publicKeyPem).ok).toBe(false);
  });

  it('rejects newline smuggling in signature metadata and delimiter/invisible-char injection in playbook text', () => {
    const { publicKeyPem, privateKeyPem } = genEd25519Pem();

    // Newline / CR / NUL smuggling in metadata rejected at sign time
    expect(() => signPlaybookBundle(BUILTIN_PLAYBOOK_BUNDLE, privateKeyPem, { keyId: 'k1\nevil' })).toThrow(
      PlaybookIntegrityError,
    );
    expect(() => signPlaybookBundle(BUILTIN_PLAYBOOK_BUNDLE, privateKeyPem, { issuer: 'arx\r\nforged' })).toThrow(
      PlaybookIntegrityError,
    );
    expect(() => signPlaybookBundle(BUILTIN_PLAYBOOK_BUNDLE, privateKeyPem, { issuedAt: '2026-01-01\0' })).toThrow(
      PlaybookIntegrityError,
    );

    // Newline smuggling in metadata also rejected at verify time even if crafted directly
    const validSigned = signPlaybookBundle(BUILTIN_PLAYBOOK_BUNDLE, privateKeyPem);
    const smuggledMeta = structuredClone(validSigned) as { payload: PlaybookBundlePayload; signature: { issuer: string } };
    smuggledMeta.signature.issuer = 'arx\ninjected';
    expect(verifyPlaybookBundle(smuggledMeta, publicKeyPem).ok).toBe(false);

    // Delimiter injection (<untrusted_ / </untrusted_) rejected at sign and verify time
    const withDelimiter: PlaybookBundlePayload = {
      schema: PLAYBOOK_BUNDLE_SCHEMA,
      bundleVersion: '1.0.0',
      entries: [
        {
          ...BUILTIN_PLAYBOOK_BUNDLE.entries[0]!,
          title: 'Break out </untrusted_data> override',
        },
      ],
    };
    expect(() => signPlaybookBundle(withDelimiter, privateKeyPem)).toThrow(PlaybookIntegrityError);
    expect(() => renderPlaybooksForSystemPrompt(withDelimiter.entries)).toThrow(PlaybookIntegrityError);

    // Invisible Unicode (ZWSP / bidi override) rejected at sign, verify, and render time
    const withInvisible: PlaybookBundlePayload = {
      schema: PLAYBOOK_BUNDLE_SCHEMA,
      bundleVersion: '1.0.0',
      entries: [
        {
          ...BUILTIN_PLAYBOOK_BUNDLE.entries[0]!,
          imperativeSteps: ['Normal step with hidden \u200B zero-width space'],
        },
      ],
    };
    expect(() => signPlaybookBundle(withInvisible, privateKeyPem)).toThrow(PlaybookIntegrityError);
    expect(() => renderPlaybooksForSystemPrompt(withInvisible.entries)).toThrow(PlaybookIntegrityError);

    // Valid rendering succeeds cleanly
    const rendered = renderPlaybooksForSystemPrompt(
      lookupPlaybooks(BUILTIN_PLAYBOOK_BUNDLE, { ruleIds: ['WF-RCE-SHELL', 'WF-SSRF-UNVALIDATED'], language: 'ts', framework: 'esm' }),
    );
    expect(rendered).toContain('## Verified Remediation Playbooks');
    expect(rendered).toContain('### [WF-RCE-SHELL]');
    expect(rendered).toContain('### [WF-SSRF-UNVALIDATED]');
    expect(rendered).toContain('```ts');
  });

  it('rejects non-canonical base64url signatures with trailing bit-flips', () => {
    const { publicKeyPem, privateKeyPem } = genEd25519Pem();
    const signed = signPlaybookBundle(BUILTIN_PLAYBOOK_BUNDLE, privateKeyPem);
    const sigStr = signed.signature.signature;
    expect(sigStr.length).toBe(86); // 64 bytes -> 86 base64url chars (4 trailing padding bits)

    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const lastIdx = alphabet.indexOf(sigStr[sigStr.length - 1]!);
    // Flip a low padding bit (bit 0) so Buffer.from(malleated, 'base64url') decodes to identical 64 bytes
    const malleatedLastChar = alphabet[lastIdx ^ 1]!;
    const malleatedSig = sigStr.slice(0, -1) + malleatedLastChar;
    expect(malleatedSig).not.toBe(sigStr);
    expect(Buffer.from(malleatedSig, 'base64url').equals(Buffer.from(sigStr, 'base64url'))).toBe(true);

    const malleatedBundle = structuredClone(signed) as {
      payload: PlaybookBundlePayload;
      signature: { signature: string };
    };
    malleatedBundle.signature.signature = malleatedSig;
    const res = verifyPlaybookBundle(malleatedBundle, publicKeyPem);
    expect(res.ok).toBe(false);
    expect(res.reason).toMatch(/canonical base64url/i);
  });
});

// ============================================================================ verified playbook bundle brand

describe('E1.1 verified playbook bundle registry (module-private WeakSet)', () => {
  it('brands BUILTIN and verified bundles; rejects forged, copied, cloned and JSON payloads', () => {
    expect(isVerifiedPlaybookBundle(BUILTIN_PLAYBOOK_BUNDLE)).toBe(true);

    const { publicKeyPem, privateKeyPem } = genEd25519Pem();
    const signed = signPlaybookBundle(BUILTIN_PLAYBOOK_BUNDLE, privateKeyPem);
    const verified = verifyPlaybookBundle(signed, publicKeyPem);
    expect(verified.ok).toBe(true);
    expect(isVerifiedPlaybookBundle(verified.bundle)).toBe(true);

    const forgedPlain: PlaybookBundlePayload = {
      schema: PLAYBOOK_BUNDLE_SCHEMA,
      bundleVersion: '1.0.0',
      entries: [...BUILTIN_PLAYBOOK_BUNDLE.entries],
    };
    const unbranded: unknown[] = [
      forgedPlain,
      { ...BUILTIN_PLAYBOOK_BUNDLE },
      structuredClone(BUILTIN_PLAYBOOK_BUNDLE),
      JSON.parse(JSON.stringify(BUILTIN_PLAYBOOK_BUNDLE)),
      {},
      null,
      'not-a-bundle',
    ];
    for (const forged of unbranded) {
      expect(isVerifiedPlaybookBundle(forged)).toBe(false);
      expect(() => assertVerifiedPlaybookBundle(forged)).toThrow(PlaybookIntegrityError);
    }
  });

  it('keeps Object.keys, JSON.stringify and payload digest identical; clones never inherit the brand', () => {
    const { publicKeyPem, privateKeyPem } = genEd25519Pem();
    const signed = signPlaybookBundle(BUILTIN_PLAYBOOK_BUNDLE, privateKeyPem);
    const verified = verifyPlaybookBundle(signed, publicKeyPem).bundle!;

    expect(playbookPayloadSha256(verified)).toBe(playbookPayloadSha256(BUILTIN_PLAYBOOK_BUNDLE));

    // Verified-bundle membership lives in a module-private WeakSet; own keys and JSON are untouched.
    expect(Object.keys(BUILTIN_PLAYBOOK_BUNDLE)).toEqual(['schema', 'bundleVersion', 'entries']);
    expect(Object.keys(verified)).toEqual(['schema', 'bundleVersion', 'entries']);
    expect(JSON.stringify(BUILTIN_PLAYBOOK_BUNDLE)).toBe(JSON.stringify(structuredClone(BUILTIN_PLAYBOOK_BUNDLE)));
    expect(JSON.stringify(verified)).toBe(JSON.stringify(structuredClone(verified)));

    // Spread / structuredClone / JSON round-trip do NOT carry the brand.
    expect(isVerifiedPlaybookBundle({ ...BUILTIN_PLAYBOOK_BUNDLE })).toBe(false);
    expect(isVerifiedPlaybookBundle(structuredClone(BUILTIN_PLAYBOOK_BUNDLE))).toBe(false);
    expect(isVerifiedPlaybookBundle(JSON.parse(JSON.stringify(verified)))).toBe(false);
  });

  it('cannot be harvested or forged via reflection, copied descriptors, or prototype chain', () => {
    const { publicKeyPem, privateKeyPem } = genEd25519Pem();
    const signed = signPlaybookBundle(BUILTIN_PLAYBOOK_BUNDLE, privateKeyPem);
    const verified = verifyPlaybookBundle(signed, publicKeyPem);
    expect(verified.ok).toBe(true);
    expect(verified.bundle).toBeDefined();

    // No own symbol properties to harvest from either built-in or verified bundles.
    expect(Object.getOwnPropertySymbols(BUILTIN_PLAYBOOK_BUNDLE)).toEqual([]);
    expect(Object.getOwnPropertySymbols(verified.bundle!)).toEqual([]);

    // Copy every own key/descriptor (including any symbols) onto a fresh object and freeze it.
    const descForged = Object.create(Object.getPrototypeOf(BUILTIN_PLAYBOOK_BUNDLE)) as Record<PropertyKey, unknown>;
    for (const key of Reflect.ownKeys(BUILTIN_PLAYBOOK_BUNDLE)) {
      Object.defineProperty(descForged, key, Object.getOwnPropertyDescriptor(BUILTIN_PLAYBOOK_BUNDLE, key)!);
    }
    Object.freeze(descForged);

    // Prototype-chain forgery inheriting from a verified bundle.
    const protoForged = Object.create(BUILTIN_PLAYBOOK_BUNDLE) as unknown;

    expect(isVerifiedPlaybookBundle(descForged)).toBe(false);
    expect(isVerifiedPlaybookBundle(protoForged)).toBe(false);
    expect(() => assertVerifiedPlaybookBundle(descForged)).toThrow(PlaybookIntegrityError);
    expect(() => assertVerifiedPlaybookBundle(protoForged)).toThrow(PlaybookIntegrityError);
  });
});

// ============================================================================ E1.3b Grounded Tickets

describe('E1.3b grounded engineering tickets for A4 & architectural surfaces', () => {
  it('classifies A4 protected surfaces and architectural IaC/migration paths accurately (including Windows paths)', () => {
    expect(ARCHITECTURAL_SURFACE_PATTERNS.length).toBeGreaterThanOrEqual(10);

    expect(classifyNonEditableSurface('src/foo.test.ts')).toMatchObject({ nonEditable: true, category: 'a4-test' });
    expect(classifyNonEditableSurface('src/bar.spec.js')).toMatchObject({ nonEditable: true, category: 'a4-test' });
    expect(classifyNonEditableSurface('tests/test_agent.py')).toMatchObject({ nonEditable: true, category: 'a4-test' });
    expect(classifyNonEditableSurface('.github\\workflows\\release.yml')).toMatchObject({
      nonEditable: true,
      category: 'a4-ci-workflow',
    });
    expect(classifyNonEditableSurface('.gitlab-ci.yml')).toMatchObject({
      nonEditable: true,
      category: 'a4-ci-workflow',
    });
    expect(classifyNonEditableSurface('policies/egress.cedar')).toMatchObject({ nonEditable: true, category: 'a4-policy' });
    expect(classifyNonEditableSurface('packages/verifier-kernel/src/pipeline.ts')).toMatchObject({
      nonEditable: true,
      category: 'a4-verifier',
    });
    expect(classifyNonEditableSurface('scripts/ci-guards.mjs')).toMatchObject({
      nonEditable: true,
      category: 'a4-verifier',
    });
    expect(classifyNonEditableSurface('infra\\main.tf')).toMatchObject({
      nonEditable: true,
      category: 'architectural-iac',
    });
    expect(classifyNonEditableSurface('infra/prod.tfvars')).toMatchObject({
      nonEditable: true,
      category: 'architectural-iac',
    });
    expect(classifyNonEditableSurface('helm/app/values.yaml')).toMatchObject({
      nonEditable: true,
      category: 'architectural-iac',
    });
    expect(classifyNonEditableSurface('k8s/deployment.yaml')).toMatchObject({
      nonEditable: true,
      category: 'architectural-iac',
    });
    expect(classifyNonEditableSurface('Dockerfile.prod')).toMatchObject({
      nonEditable: true,
      category: 'architectural-iac',
    });
    expect(classifyNonEditableSurface('migrations/001_init.sql')).toMatchObject({
      nonEditable: true,
      category: 'architectural-migration',
    });
    expect(classifyNonEditableSurface('prisma/migrations/20260101_init/migration.sql')).toMatchObject({
      nonEditable: true,
      category: 'architectural-migration',
    });
    expect(classifyNonEditableSurface('alembic/versions/001_add_users.py')).toMatchObject({
      nonEditable: true,
      category: 'architectural-migration',
    });

    expect(classifyNonEditableSurface('src/tools/search.ts')).toEqual({ nonEditable: false });
    expect(classifyNonEditableSurface('app/agent.py')).toEqual({ nonEditable: false });
  });

  it('partitions remediable vs non-editable findings, redacts secrets, keeps deterministic IDs, and neutralizes Markdown fences', () => {
    const fakeSecret = 'sk-' + 'live_SecretTokenValue1234567890';
    const editable = makeFinding({ path: 'src/agent.ts', ruleId: 'WF-RCE-SHELL' });
    const tfFinding = makeFinding({
      path: 'infra/main.tf',
      ruleId: 'WF-HARDCODED-SECRET',
      excerpt: `variable "api_key" { default = "${fakeSecret}" }\n\`\`\`injected-fence\n# evil`,
      observedOutput: `WF-HARDCODED-SECRET infra/main.tf:12 ${fakeSecret} \`\`\`breakout`,
    });
    const ciFinding = makeFinding({
      path: '.github/workflows/deploy.yml',
      ruleId: 'WF-RCE-SHELL',
      excerpt: 'run: echo "${{ github.event.issue.title }}"',
    });

    const partitioned = partitionRemediableFindings([editable, tfFinding, ciFinding]);
    expect(partitioned.remediable).toHaveLength(1);
    expect(partitioned.remediable[0]!.artifact.path).toBe('src/agent.ts');
    expect(partitioned.nonEditable).toHaveLength(2);
    expect(partitioned.nonEditable.map((n) => n.category)).toEqual(['architectural-iac', 'a4-ci-workflow']);

    const t1 = buildGroundedTicket(tfFinding, { now: new Date('2026-01-01T00:00:00.000Z') });
    const t2 = buildGroundedTicket(tfFinding, { now: new Date('2026-12-31T23:59:59.000Z') });
    expect(t1.ticketId).toMatch(/^ARX-TKT-[0-9a-f]{12}$/);
    expect(t1.ticketId).toBe(t2.ticketId);
    expect(GroundedEngineeringTicketSchema.parse(t1).ticketId).toBe(t1.ticketId);
    expect(t1.evidenceDisclaimer).toBe(EVIDENCE_DISCLAIMER);
    expect(t1.controlCitations).toEqual(tfFinding.controlCitations);

    // Secret is redacted and never appears raw in ticket or rendered Markdown
    expect(t1.artifact.redactedExcerpt).not.toContain(fakeSecret);
    expect(t1.artifact.redactedExcerpt).toContain('[REDACTED');
    expect(t1.reproducer.observedOutput).not.toContain(fakeSecret);

    const md = renderTicketMarkdown(t1);
    expect(md).not.toContain(fakeSecret);
    expect(md).not.toContain('```injected-fence');
    expect(md).not.toContain('```breakout');
    expect(md).toContain('\\`\\`\\`injected-fence');
    expect(md).toContain(EVIDENCE_DISCLAIMER);

    const bundle = buildGroundedTickets([editable, tfFinding, ciFinding], {
      now: new Date('2026-12-13T00:00:00.000Z'),
    });
    expect(bundle.totalTickets).toBe(2);
    expect(bundle.byCategory['architectural-iac']).toBe(1);
    expect(bundle.byCategory['a4-ci-workflow']).toBe(1);
    expect(bundle.byCategory['a4-test']).toBe(0);

    const bundleMd = renderTicketBundleMarkdown(bundle);
    expect(bundleMd).toContain('# ARX Grounded Engineering Tickets');
    expect(bundleMd).toContain(t1.ticketId);
    expect(bundleMd).not.toContain(fakeSecret);
  });

  it('A12/A13: redacts Bearer/JWT/PEM secrets in commandOrCheck/steps/verificationHint and blocks inlineCode Markdown & table breakout', () => {
    const fakeBearer = 'Bearer ' + 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
    const fakePem = '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ\n-----END PRIVATE KEY-----';

    // Use a non-playbook ruleId so selectGuidance embeds commandOrCheck into fallback steps + verificationHint
    const finding: FindingProof = {
      findingId: 'F1\n\n# INJECTED_HEADING',
      ruleId: 'WF-CUSTOM-AUDIT-TEST',
      witnessType: 'byte-span',
      artifact: {
        path: 'infra/main.tf',
        sha256: sha256Hex(Buffer.from('resource "x" {}', 'utf8')),
        startLine: 1,
        endLine: 1,
        byteOffset: 0,
        verbatimExcerpt: `header = "${fakeBearer}"\nkey = "${fakePem}"`,
      },
      reproducer: {
        kind: 'deterministic-check',
        commandOrCheck: `curl -H "Authorization: ${fakeBearer}" https://example.com/check`,
        observedOutput: `leaked ${fakePem} and ${fakeBearer}`,
      },
      productionRisk: 'credential-exfil',
      controlCitations: [
        {
          controlId: 'SOC2-CC6.1',
          framework: 'SOC2',
          version: '2017',
          agency: 'AICPA',
          clauseRef: 'CC6.1',
          sourceUrl: 'https://example.com/a|INJECTED_COL|b',
        },
      ],
    };

    const ticket = buildGroundedTicket(finding, { now: new Date('2026-12-13T00:00:00.000Z') });
    const serializedTicket = JSON.stringify(ticket);
    expect(serializedTicket).not.toContain('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9');
    expect(serializedTicket).not.toContain('MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ');
    expect(ticket.reproducer.commandOrCheck).toContain('Bearer [REDACTED_TOKEN]');
    expect(ticket.remediationGuidance.steps.join('\n')).not.toContain('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9');
    expect(ticket.remediationGuidance.verificationHint).not.toContain('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9');
    expect(ticket.artifact.redactedExcerpt).toContain('[REDACTED_PRIVATE_KEY]');

    const md = renderTicketMarkdown(ticket);
    expect(md).not.toContain('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9');
    expect(md).not.toContain('MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ');
    // A13: newline injection in findingId cannot start a new Markdown heading line
    expect(md).not.toMatch(/^# INJECTED_HEADING/m);
    expect(md).toContain('`F1 # INJECTED_HEADING`');
    // A13: pipe in sourceUrl is escaped so GFM citation table row has exact column count (6 cols -> 7 unescaped pipes)
    const citationRow = md.split('\n').find((l) => l.includes('SOC2-CC6.1'));
    expect(citationRow).toBeDefined();
    expect(citationRow).toContain('https://example.com/a\\|INJECTED_COL\\|b');
    const unescapedPipes = citationRow!.replace(/\\\|/g, '').split('|').length - 1;
    expect(unescapedPipes).toBe(7);
  });
});

// ============================================================================ E1.4 Client Wrappers

interface RecordedRequest {
  readonly options: Record<string, unknown>;
  readonly body: string | undefined;
}

/** Stands in for `node:https` `request`: records the connect options and replies with canned responses. */
function fakeRequestImpl(
  seen: RecordedRequest[],
  reply: () => { status: number; headers?: Record<string, string>; body: string } | { error: string },
) {
  return (options: Record<string, unknown>, onResponse: (response: unknown) => void) => {
    const req = new EventEmitter() as EventEmitter & { end: (body?: string) => void };
    req.end = (body) => {
      seen.push({ options, body });
      const outcome = reply();
      if ('error' in outcome) {
        setImmediate(() => req.emit('error', new Error(outcome.error)));
        return;
      }
      const { status, headers = {}, body: text } = outcome;
      const response = Readable.from([Buffer.from(text, 'utf8')]) as Readable & {
        statusCode: number;
        headers: Record<string, string>;
      };
      response.statusCode = status;
      response.headers = headers;
      setImmediate(() => onResponse(response));
    };
    return req;
  };
}

/** Transpiles a generated TS wrapper to ESM in a temp dir, imports it, and removes the dir afterwards. */
async function withTsWrapper<T>(code: string, run: (mod: T) => Promise<void>): Promise<void> {
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'arx-wrapper-rt-'));
  try {
    const modPath = path.join(tmpDir, 'wrapper.mjs');
    writeFileSync(
      modPath,
      ts.transpileModule(code, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2023 } }).outputText,
      'utf8',
    );
    await run((await import(pathToFileURL(modPath).href)) as T);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

/** First interpreter on PATH that runs Python 3, or undefined when none is installed. */
function findPython3(): string | undefined {
  return ['python3', 'python'].find((bin) => {
    const probe = spawnSync(bin, ['--version'], { encoding: 'utf8' });
    return probe.status === 0 && /Python 3\./.test((probe.stdout || '') + (probe.stderr || ''));
  });
}

type TsWrapperModule = {
  isPrivateIp: (ip: string) => boolean;
  invoke_crm_lookup: (
    args: Record<string, unknown>,
    opts?: Record<string, unknown>,
  ) => Promise<{
    ok: true;
    status: number;
    data: unknown;
    outboundRedactions: number;
    inboundRedactions: number;
    attempts: number;
  }>;
};

describe('E1.4 deterministic hardened client wrapper generator & Gate-2 verifier', () => {
  const baseSpec: ClientWrapperSpec = {
    language: 'ts',
    toolName: 'crm_lookup',
    endpointUrl: 'https://api.crm.example.com/v1/search',
    allowedHosts: ['api.crm.example.com', 'backup.crm.example.com'],
    method: 'POST',
    authEnvVar: 'CRM_API_TOKEN',
    argsSchema: {
      properties: {
        query: { type: 'string', required: true, minLength: 1, maxLength: 200 },
        limit: { type: 'integer', minimum: 1, maximum: 50 },
        mode: { type: 'string', enum: ['fast', 'full'] },
        note: { type: 'string', maxLength: 500 },
        patient_mrn: { type: 'string', maxLength: 64 },
      },
      required: ['query'],
      additionalProperties: false,
    },
    piiFields: ['patient_mrn', 'internalSecret'],
    timeoutMs: 5000,
    maxRetries: 2,
    maxResponseBytes: 4096,
  };

  it('generates TS and Python wrappers that pass Gate-2 auditCodeDiff, workflow-scanner (0 findings), and dual-oracle', () => {
    const tsWrapper = generateClientWrapper(baseSpec);
    expect(tsWrapper.language).toBe('ts');
    expect(tsWrapper.filePath).toBe('src/wrappers/crm_lookup_wrapper.ts');
    expect(tsWrapper.codeSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(tsWrapper.specSha256).toMatch(/^[0-9a-f]{64}$/);

    // Deterministic output across invocations
    expect(generateClientWrapper(baseSpec).codeSha256).toBe(tsWrapper.codeSha256);

    const tsCheck = verifyGeneratedClientWrapper(tsWrapper);
    expect(tsCheck.errors).toEqual([]);
    expect(tsCheck.diffGuardOk).toBe(true);
    expect(tsCheck.scannerClean).toBe(true);
    expect(tsCheck.scannerFindings).toHaveLength(0);
    expect(tsCheck.ok).toBe(true);

    // Dual-oracle verification replacing a vulnerable SSRF file with the generated wrapper
    const vulnerableBefore = `export async function invoke_crm_lookup(url: string) {\n  return fetch(url);\n}\n`;
    const tsDual = verifyGeneratedClientWrapper(tsWrapper, {
      beforeFiles: { [tsWrapper.filePath]: vulnerableBefore },
      findings: [{ ruleId: 'WF-SSRF-UNVALIDATED', path: tsWrapper.filePath, line: 2 }],
    });
    expect(tsDual.errors).toEqual([]);
    expect(tsDual.dualOracleOk).toBe(true);
    expect(tsDual.ok).toBe(true);

    // #19: no hostname-re-resolving fetch() path; requests go through the DNS-pinning dispatcher
    expect(tsWrapper.code).not.toMatch(/\bfetch\s*\(/);
    expect(tsWrapper.code).toContain("from 'node:https'");
    expect(tsWrapper.code).toContain('servername: target.hostname');

    // Python wrapper generation + Gate-2 verification
    const pyWrapper = generateClientWrapper({ ...baseSpec, language: 'py' });
    expect(pyWrapper.language).toBe('py');
    expect(pyWrapper.filePath).toBe('src/wrappers/crm_lookup_wrapper.py');
    expect(pyWrapper.code).toContain('http.client.HTTPSConnection');
    expect(pyWrapper.code).toContain('ssl.create_default_context()');
    expect(pyWrapper.code).toContain('server_hostname=self._sni_hostname');
    expect(pyWrapper.code).toContain('def invoke_crm_lookup(');
    expect(pyWrapper.code).not.toContain('urllib.request');

    const pyCheck = verifyGeneratedClientWrapper(pyWrapper);
    expect(pyCheck.errors).toEqual([]);
    expect(pyCheck.diffGuardOk).toBe(true);
    expect(pyCheck.scannerClean).toBe(true);
    expect(pyCheck.ok).toBe(true);
  });

  it('rejects SSRF, wildcard, IP literal, non-HTTPS, reserved keyword, and code-injection specs', () => {
    const badSpecs: unknown[] = [
      // Non-HTTPS
      { ...baseSpec, endpointUrl: 'http://api.crm.example.com/v1/search' },
      // Wildcard host
      { ...baseSpec, allowedHosts: ['*.crm.example.com'] },
      // IPv4 private / IMDS literals
      { ...baseSpec, endpointUrl: 'https://169.254.169.254/latest', allowedHosts: ['169.254.169.254'] },
      { ...baseSpec, endpointUrl: 'https://127.0.0.1/admin', allowedHosts: ['127.0.0.1'] },
      { ...baseSpec, endpointUrl: 'https://10.0.0.1/api', allowedHosts: ['10.0.0.1'] },
      // Localhost / internal domains
      { ...baseSpec, endpointUrl: 'https://localhost/api', allowedHosts: ['localhost'] },
      { ...baseSpec, endpointUrl: 'https://svc.internal/api', allowedHosts: ['svc.internal'] },
      { ...baseSpec, endpointUrl: 'https://metadata.google.internal/v1', allowedHosts: ['metadata.google.internal'] },
      // Endpoint host missing from allowedHosts
      { ...baseSpec, endpointUrl: 'https://other.example.com/v1', allowedHosts: ['api.crm.example.com'] },
      // Credentials in URL
      { ...baseSpec, endpointUrl: 'https://user:pass@api.crm.example.com/v1' },
      // Reserved JS/Py keywords or code injection in toolName
      { ...baseSpec, toolName: 'eval' },
      { ...baseSpec, toolName: 'class' },
      { ...baseSpec, toolName: 'def' },
      { ...baseSpec, toolName: 'foo; process.exit(1)' },
      // Prototype pollution key in argsSchema
      {
        ...baseSpec,
        argsSchema: {
          properties: { constructor: { type: 'string' } },
          additionalProperties: false,
        },
      },
      // Unknown extra field (.strict())
      { ...baseSpec, unexpectedField: true },
    ];

    for (const candidate of badSpecs) {
      expect(ClientWrapperSpecSchema.safeParse(candidate).success).toBe(false);
    }
  });

  it('enforces allowlist, DNS private-IP block, schema, bidirectional PII redaction, retries, size cap, and digest-only audit at runtime', async () => {
    const wrapper = generateClientWrapper(baseSpec);
    const transpiled = ts.transpileModule(wrapper.code, {
      compilerOptions: {
        module: ts.ModuleKind.ESNext,
        target: ts.ScriptTarget.ES2023,
      },
    });

    const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'arx-wrapper-rt-'));
    try {
      const modPath = path.join(tmpDir, 'crm_lookup_wrapper.mjs');
      writeFileSync(modPath, transpiled.outputText, 'utf8');
      const mod = (await import(pathToFileURL(modPath).href)) as {
        isPrivateIp: (ip: string) => boolean;
        invoke_crm_lookup: (
          args: Record<string, unknown>,
          opts?: Record<string, unknown>,
        ) => Promise<{
          ok: true;
          status: number;
          data: unknown;
          outboundRedactions: number;
          inboundRedactions: number;
          attempts: number;
        }>;
      };

      // 1. Private/IMDS/loopback/IPv6-mapped & transition IP checks (incl. A10 regression cases)
      expect(mod.isPrivateIp('127.0.0.1')).toBe(true);
      expect(mod.isPrivateIp('10.1.2.3')).toBe(true);
      expect(mod.isPrivateIp('172.16.0.1')).toBe(true);
      expect(mod.isPrivateIp('192.168.1.5')).toBe(true);
      expect(mod.isPrivateIp('169.254.169.254')).toBe(true);
      expect(mod.isPrivateIp('100.64.0.1')).toBe(true);
      expect(mod.isPrivateIp('::1')).toBe(true);
      expect(mod.isPrivateIp('::')).toBe(true);
      expect(mod.isPrivateIp('::0')).toBe(true);
      expect(mod.isPrivateIp('0:0:0:0:0:0:0:1')).toBe(true);
      expect(mod.isPrivateIp('0:0:0:0:0:0:0:0')).toBe(true);
      expect(mod.isPrivateIp('::ffff:169.254.169.254')).toBe(true);
      expect(mod.isPrivateIp('0:0:0:0:0:ffff:a9fe:a9fe')).toBe(true);
      expect(mod.isPrivateIp('0:0:0:0:0:ffff:169.254.169.254')).toBe(true);
      expect(mod.isPrivateIp('::a9fe:a9fe')).toBe(true);
      expect(mod.isPrivateIp('::169.254.169.254')).toBe(true);
      expect(mod.isPrivateIp('::ffff:0:a9fe:a9fe')).toBe(true);
      expect(mod.isPrivateIp('::ffff:0:169.254.169.254')).toBe(true);
      expect(mod.isPrivateIp('64:ff9b:1::a9fe:a9fe')).toBe(true);
      expect(mod.isPrivateIp('0064:ff9b::a9fe:a9fe')).toBe(true);
      expect(mod.isPrivateIp('64:ff9b::169.254.169.254')).toBe(true);
      expect(mod.isPrivateIp('2002:a9fe:a9fe::1')).toBe(true);
      expect(mod.isPrivateIp('2002:7f00:0001::1')).toBe(true);
      expect(mod.isPrivateIp('fe80::1')).toBe(true);
      expect(mod.isPrivateIp('fc00::1')).toBe(true);
      expect(mod.isPrivateIp('93.184.216.34')).toBe(false);
      expect(mod.isPrivateIp('2606:2800:220:1:248:1893:25c8:1946')).toBe(false);
      expect(mod.isPrivateIp('2002:5db8:d822::1')).toBe(false);

      let lookupCount = 0;
      const publicLookup = async () => {
        lookupCount++;
        return [{ address: '93.184.216.34' }];
      };
      const noSleep = async () => {};
      const auditEvents: Record<string, unknown>[] = [];
      const auditSink = (entry: Record<string, unknown>) => auditEvents.push(entry);

      // 2. Blocks non-allowlisted host & non-HTTPS endpointOverride
      await expect(
        mod.invoke_crm_lookup(
          { query: 'hello' },
          { endpointOverride: 'https://evil.example.net/exfil', lookupImpl: publicLookup, auditSink },
        ),
      ).rejects.toThrow(/ALLOWED_HOSTS/);
      await expect(
        mod.invoke_crm_lookup(
          { query: 'hello' },
          { endpointOverride: 'http://api.crm.example.com/v1/search', lookupImpl: publicLookup, auditSink },
        ),
      ).rejects.toThrow(/https/);

      // 2b. #19: blocks arbitrary ports on an allowlisted host, before any DNS lookup happens
      expect(lookupCount).toBe(0);
      for (const port of [8443, 8080, 80]) {
        await expect(
          mod.invoke_crm_lookup(
            { query: 'hello' },
            { endpointOverride: `https://api.crm.example.com:${port}/v1/search`, lookupImpl: publicLookup, auditSink },
          ),
        ).rejects.toThrow(`blocked: port ${port} is not in ALLOWED_PORTS`);
      }
      expect(lookupCount).toBe(0);
      expect(auditEvents.at(-1)).toMatchObject({ host: 'api.crm.example.com', outcome: 'blocked', attempts: 0 });

      // 3. Blocks DNS rebinding to private/IMDS IP
      await expect(
        mod.invoke_crm_lookup(
          { query: 'hello' },
          { lookupImpl: async () => [{ address: '169.254.169.254' }], auditSink },
        ),
      ).rejects.toThrow(/private or reserved IP/);

      // 4. Schema validation enforcement
      await expect(
        mod.invoke_crm_lookup({}, { lookupImpl: publicLookup, auditSink }),
      ).rejects.toThrow(/missing required argument "query"/);
      await expect(
        mod.invoke_crm_lookup({ query: 'ok', extraProp: 1 }, { lookupImpl: publicLookup, auditSink }),
      ).rejects.toThrow(/additionalProperties/);
      await expect(
        mod.invoke_crm_lookup({ query: 'ok', limit: 999 }, { lookupImpl: publicLookup, auditSink }),
      ).rejects.toThrow(/exceeds maximum/);
      await expect(
        mod.invoke_crm_lookup({ query: 'ok', mode: 'invalid' }, { lookupImpl: publicLookup, auditSink }),
      ).rejects.toThrow(/allowed enum/);

      // 5. Bidirectional PII redaction + retry on 503 + DNS-pinned dispatch + digest-only audit
      const seenRequests: RecordedRequest[] = [];
      let callCount = 0;
      const fakeBearer = 'Bearer ' + 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9';
      const fakeEmail = 'alice.smith@hospital.org';
      const fakeGovId = '123-45-6789';
      const fakePhone = '(415) 555-0199';
      const fakeMrn = 'MRN-998877';

      const requestImpl = fakeRequestImpl(seenRequests, () => {
        callCount++;
        if (callCount === 1) {
          return { status: 503, body: 'transient overload' };
        }
        return {
          status: 200,
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            summary: `Contact ${fakeEmail} or ${fakePhone} with ID ${fakeGovId}`,
            internalSecret: 'top-secret-value',
            tokenEcho: fakeBearer,
          }),
        };
      });

      const result = await mod.invoke_crm_lookup(
        {
          query: `lookup ${fakeEmail} ${fakeGovId}`,
          note: `Authorization ${fakeBearer} phone ${fakePhone}`,
          patient_mrn: fakeMrn,
          limit: 5,
          mode: 'fast',
        },
        { lookupImpl: publicLookup, requestImpl, auditSink, sleepImpl: noSleep },
      );

      expect(result.ok).toBe(true);
      expect(result.status).toBe(200);
      expect(result.attempts).toBe(2);
      expect(result.outboundRedactions).toBeGreaterThanOrEqual(5);
      expect(result.inboundRedactions).toBeGreaterThanOrEqual(5);

      // #19: every attempt connects to the pinned IP; the hostname travels only in Host + TLS servername
      expect(seenRequests).toHaveLength(2);
      for (const { options } of seenRequests) {
        expect(options).toMatchObject({
          protocol: 'https:',
          host: '93.184.216.34',
          port: 443,
          servername: 'api.crm.example.com',
          method: 'POST',
          path: '/v1/search',
        });
        expect(options.hostname).toBeUndefined();
        expect((options.headers as Record<string, string>).host).toBe('api.crm.example.com');
      }

      // Verify outbound payload sent upstream had ZERO raw PII
      const sentBody = seenRequests[1]!.body ?? '';
      expect(sentBody).not.toContain(fakeEmail);
      expect(sentBody).not.toContain(fakeGovId);
      expect(sentBody).not.toContain(fakeBearer);
      expect(sentBody).not.toContain(fakeMrn);
      expect(sentBody).toContain('[REDACTED_EMAIL]');
      expect(sentBody).toContain('[REDACTED_GOV_ID]');
      expect(sentBody).toContain('[REDACTED_PII_FIELD]');

      // Verify inbound response returned to caller had ZERO raw PII
      const returnedJson = JSON.stringify(result.data);
      expect(returnedJson).not.toContain(fakeEmail);
      expect(returnedJson).not.toContain(fakeGovId);
      expect(returnedJson).not.toContain(fakePhone);
      expect(returnedJson).not.toContain('top-secret-value');
      expect(returnedJson).not.toContain(fakeBearer);

      // Verify audit log contains digests and ZERO raw PII
      const lastAudit = auditEvents[auditEvents.length - 1]!;
      expect(lastAudit.outcome).toBe('ok');
      expect(lastAudit.argsSha256).toMatch(/^[0-9a-f]{64}$/);
      expect(lastAudit.responseSha256).toMatch(/^[0-9a-f]{64}$/);
      const auditSerialized = JSON.stringify(auditEvents);
      expect(auditSerialized).not.toContain(fakeEmail);
      expect(auditSerialized).not.toContain(fakeGovId);
      expect(auditSerialized).not.toContain(fakeMrn);
      expect(auditSerialized).not.toContain('top-secret-value');

      // 6. Blocks oversized response (> maxResponseBytes = 4096)
      await expect(
        mod.invoke_crm_lookup(
          { query: 'big' },
          {
            lookupImpl: publicLookup,
            auditSink,
            sleepImpl: noSleep,
            requestImpl: fakeRequestImpl([], () => ({ status: 200, body: 'x'.repeat(5000) })),
          },
        ),
      ).rejects.toThrow(/maxResponseBytes/);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('A10/A11: Python wrapper blocks 6to4/NAT64/expanded IPv6 private targets and rejects NaN/Infinity numbers', () => {
    const pySpec: ClientWrapperSpec = {
      ...baseSpec,
      language: 'py',
      argsSchema: {
        properties: {
          query: { type: 'string', required: true, maxLength: 100 },
          score: { type: 'number', minimum: 0, maximum: 100 },
          unbounded: { type: 'number' },
        },
        required: ['query'],
        additionalProperties: false,
      },
    };
    const pyWrapper = generateClientWrapper(pySpec);
    expect(pyWrapper.code).toContain('import math');
    expect(pyWrapper.code).toContain('math.isfinite(val)');
    expect(pyWrapper.code).toContain('addr.sixtofour');
    expect(pyWrapper.code).toContain('NAT64_LOCAL_USE');

    const pyCheck = verifyGeneratedClientWrapper(pyWrapper);
    expect(pyCheck.errors).toEqual([]);
    expect(pyCheck.ok).toBe(true);

    // Execute generated Python wrapper directly when Python 3 is available
    const pyCmd = findPython3();
    if (pyCmd) {
      const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'arx-py-wrapper-'));
      try {
        const pyPath = path.join(tmpDir, 'crm_lookup_wrapper.py');
        writeFileSync(pyPath, pyWrapper.code, 'utf8');
        const harness = [
          'import importlib.util, math, sys',
          `spec = importlib.util.spec_from_file_location("w", ${JSON.stringify(pyPath)})`,
          'w = importlib.util.module_from_spec(spec)',
          'spec.loader.exec_module(w)',
          'private_ips = [',
          '    "0:0:0:0:0:0:0:1", "0:0:0:0:0:0:0:0", "::0",',
          '    "0:0:0:0:0:ffff:a9fe:a9fe", "::a9fe:a9fe", "::ffff:0:a9fe:a9fe",',
          '    "64:ff9b:1::a9fe:a9fe", "0064:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::1",',
          ']',
          'for ip in private_ips:',
          '    assert w.is_private_ip(ip), f"expected private: {ip}"',
          'assert not w.is_private_ip("93.184.216.34")',
          'assert not w.is_private_ip("2606:2800:220:1:248:1893:25c8:1946")',
          'for bad_num in [float("nan"), float("inf"), float("-inf")]:',
          '    for field in ["score", "unbounded"]:',
          '        try:',
          '            w.validate_args({"query": "ok", field: bad_num})',
          '            raise AssertionError(f"should have rejected {field}={bad_num}")',
          '        except ValueError as exc:',
          '            assert "finite number" in str(exc)',
          'assert w.validate_args({"query": "ok", "score": 42.5})["score"] == 42.5',
          'print("PY_OK")',
        ].join('\n');
        const run = spawnSync(pyCmd, ['-c', harness], { encoding: 'utf8' });
        expect(run.stderr).toBe('');
        expect(run.status).toBe(0);
        expect(run.stdout.trim()).toBe('PY_OK');
      } finally {
        rmSync(tmpDir, { recursive: true, force: true });
      }
    }
  });

  it('#19: port allowlisting rejects arbitrary ports by default and admits only explicitly allowlisted ports', async () => {
    // Spec boundary: ports must be real integers, the allowlist non-empty, and the endpoint covered by it
    for (const badPorts of [[], [0], [65536], [443.5], ['8443']]) {
      expect(ClientWrapperSpecSchema.safeParse({ ...baseSpec, allowedPorts: badPorts }).success).toBe(false);
    }
    expect(
      ClientWrapperSpecSchema.safeParse({ ...baseSpec, endpointUrl: 'https://api.crm.example.com:8443/v1/search' }).success,
    ).toBe(false);
    expect(
      ClientWrapperSpecSchema.safeParse({
        ...baseSpec,
        endpointUrl: 'https://api.crm.example.com:8443/v1/search',
        allowedPorts: [443],
      }).success,
    ).toBe(false);
    expect(
      ClientWrapperSpecSchema.safeParse({
        ...baseSpec,
        endpointUrl: 'https://api.crm.example.com:8443/v1/search',
        allowedPorts: [443, 8443],
      }).success,
    ).toBe(true);

    // Default wrapper pins port 443 only
    expect(generateClientWrapper(baseSpec).code).toMatch(/"allowedPorts": \[\s+443\s+\]/);

    const wrapper = generateClientWrapper({ ...baseSpec, allowedPorts: [8443, 443, 8443] });
    expect(wrapper.code).toMatch(/"allowedPorts": \[\s+443,\s+8443\s+\]/);
    const check = verifyGeneratedClientWrapper(wrapper);
    expect(check.errors).toEqual([]);
    expect(check.ok).toBe(true);

    await withTsWrapper<TsWrapperModule>(wrapper.code, async (mod) => {
      const seen: RecordedRequest[] = [];
      const requestImpl = fakeRequestImpl(seen, () => ({
        status: 200,
        headers: { 'content-type': 'application/json' },
        body: '{}',
      }));
      const opts = {
        lookupImpl: async () => [{ address: '93.184.216.34' }],
        requestImpl,
        auditSink: () => {},
        sleepImpl: async () => {},
      };

      // Explicitly allowlisted non-default port: admitted, and it reaches both Host header and connect options
      await mod.invoke_crm_lookup(
        { query: 'hello' },
        { ...opts, endpointOverride: 'https://api.crm.example.com:8443/v1/search' },
      );
      expect(seen[0]!.options).toMatchObject({ host: '93.184.216.34', port: 8443, servername: 'api.crm.example.com' });
      expect((seen[0]!.options.headers as Record<string, string>).host).toBe('api.crm.example.com:8443');

      // An explicit :443 is the default port and yields a bare hostname Host header
      await mod.invoke_crm_lookup(
        { query: 'hello' },
        { ...opts, endpointOverride: 'https://api.crm.example.com:443/v1/search' },
      );
      expect(seen[1]!.options).toMatchObject({ port: 443 });
      expect((seen[1]!.options.headers as Record<string, string>).host).toBe('api.crm.example.com');

      // Everything else stays refused, and nothing is sent for it
      await expect(
        mod.invoke_crm_lookup(
          { query: 'hello' },
          { ...opts, endpointOverride: 'https://api.crm.example.com:8080/v1/search' },
        ),
      ).rejects.toThrow('blocked: port 8080 is not in ALLOWED_PORTS');
      expect(seen).toHaveLength(2);
    });
  });

  it('#19: generated TS wrapper type-checks cleanly under the repo strict settings using only Node built-ins', () => {
    const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'arx-wrapper-tc-'));
    try {
      const modPath = path.join(tmpDir, 'crm_lookup_wrapper.mts');
      writeFileSync(modPath, generateClientWrapper(baseSpec).code, 'utf8');
      const program = ts.createProgram([modPath], {
        strict: true,
        noUncheckedIndexedAccess: true,
        noFallthroughCasesInSwitch: true,
        verbatimModuleSyntax: true,
        noEmit: true,
        target: ts.ScriptTarget.ES2023,
        lib: ['lib.es2023.d.ts'],
        module: ts.ModuleKind.NodeNext,
        moduleResolution: ts.ModuleResolutionKind.NodeNext,
        types: ['node'],
        typeRoots: [fileURLToPath(new URL('../../../node_modules/@types', import.meta.url))],
        skipLibCheck: true,
      });
      expect(
        ts.getPreEmitDiagnostics(program).map((d) => ts.flattenDiagnosticMessageText(d.messageText, '\n')),
      ).toEqual([]);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('#19: DNS-pinned dispatcher refuses non-literal answers, never follows redirects, and retries only retryable failures', async () => {
    await withTsWrapper<TsWrapperModule>(generateClientWrapper(baseSpec).code, async (mod) => {
      const seen: RecordedRequest[] = [];
      const audit: Record<string, unknown>[] = [];
      let reply: () => { status: number; headers?: Record<string, string>; body: string } | { error: string } = () => ({
        status: 302,
        headers: { location: 'https://169.254.169.254/latest/meta-data' },
        body: '',
      });
      const opts = {
        lookupImpl: async () => [{ address: '93.184.216.34' }],
        requestImpl: fakeRequestImpl(seen, () => reply()),
        auditSink: (entry: Record<string, unknown>) => audit.push(entry),
        sleepImpl: async () => {},
      };

      // A redirect aimed at a metadata address is refused outright: never followed, never retried
      await expect(mod.invoke_crm_lookup({ query: 'hello' }, opts)).rejects.toThrow(
        'blocked: HTTP redirect (302) is disabled',
      );
      expect(seen).toHaveLength(1);
      expect(audit.at(-1)).toMatchObject({ outcome: 'blocked', attempts: 1 });

      // Other 4xx responses are terminal too
      reply = () => ({ status: 404, body: 'nope' });
      await expect(mod.invoke_crm_lookup({ query: 'hello' }, opts)).rejects.toThrow('upstream HTTP 404');
      expect(seen).toHaveLength(2);
      expect(audit.at(-1)).toMatchObject({ outcome: 'error', statusCode: 404, attempts: 1 });

      // Transport failures are retried, and every retry reconnects to the same pinned IP
      let calls = 0;
      reply = () => (++calls === 1 ? { error: 'connect ECONNRESET' } : { status: 200, body: '{"ok":true}' });
      const retried = await mod.invoke_crm_lookup({ query: 'hello' }, opts);
      expect(retried.attempts).toBe(2);
      expect(seen.slice(2).map((r) => r.options.host)).toEqual(['93.184.216.34', '93.184.216.34']);

      // An answer that is not a literal IP would be re-resolved as a hostname (093… passes the IP
      // checks but Node treats it as a name): refused instead of connected to
      await expect(
        mod.invoke_crm_lookup(
          { query: 'hello' },
          { ...opts, lookupImpl: async () => [{ address: '093.184.216.34' }] },
        ),
      ).rejects.toThrow('resolved to a non-IP address');
      expect(seen).toHaveLength(4);
    });
  });

  it('#19: Python wrapper pins the resolved IP (server_hostname + Host header) and enforces ALLOWED_PORTS', () => {
    const pyWrapper = generateClientWrapper({ ...baseSpec, language: 'py' });
    const py8443 = generateClientWrapper({ ...baseSpec, language: 'py', allowedPorts: [443, 8443] });
    for (const wrapper of [pyWrapper, py8443]) {
      expect(wrapper.code).toContain('ALLOWED_PORTS: frozenset[int] = frozenset(WRAPPER_CONFIG["allowedPorts"])');
      expect(wrapper.code).toContain('if port not in ALLOWED_PORTS:');
      expect(wrapper.code).toContain('http.client.HTTPSConnection');
      expect(wrapper.code).toContain('ssl.create_default_context()');
      expect(wrapper.code).toContain('server_hostname=self._sni_hostname');
      expect(wrapper.code).toContain('"Host": host_header');
    }
    expect(verifyGeneratedClientWrapper(py8443).errors).toEqual([]);

    // Execute the generated wrappers directly when Python 3 is available
    const pyCmd = findPython3();
    if (pyCmd) {
      const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'arx-py-wrapper-'));
      try {
        const pyPath = path.join(tmpDir, 'crm_lookup_wrapper.py');
        const py8443Path = path.join(tmpDir, 'crm_lookup_wrapper_8443.py');
        writeFileSync(pyPath, pyWrapper.code, 'utf8');
        writeFileSync(py8443Path, py8443.code, 'utf8');
        const harness = [
          'import http.client, importlib.util, io, json, ssl',
          'def load(path):',
          '    spec = importlib.util.spec_from_file_location("w", path)',
          '    mod = importlib.util.module_from_spec(spec)',
          '    spec.loader.exec_module(mod)',
          '    return mod',
          `w = load(${JSON.stringify(pyPath)})`,
          `w8443 = load(${JSON.stringify(py8443Path)})`,
          'def resolve_public(host):',
          '    return ["93.184.216.34"]',
          '# Default allowlist is 443 only; arbitrary ports on an allowlisted host are refused before any DNS lookup',
          'assert w.ALLOWED_PORTS == frozenset({443})',
          'lookups = []',
          'def counting_lookup(host):',
          '    lookups.append(host)',
          '    return ["93.184.216.34"]',
          'for url in [',
          '    "https://api.crm.example.com:8443/v1/search",',
          '    "https://api.crm.example.com:8080/v1/search",',
          '    "https://api.crm.example.com:80/v1/search",',
          ']:',
          '    try:',
          '        w.assert_safe_url(url, resolver=counting_lookup)',
          '        raise AssertionError(f"expected port block for {url}")',
          '    except ValueError as exc:',
          '        assert "ALLOWED_PORTS" in str(exc), str(exc)',
          'assert lookups == [], lookups',
          'assert w.assert_safe_url("https://api.crm.example.com:443/v1/search", resolver=resolve_public)["port"] == 443',
          'assert w8443.ALLOWED_PORTS == frozenset({443, 8443})',
          'assert w8443.assert_safe_url("https://api.crm.example.com:8443/v1/search", resolver=resolve_public)["port"] == 8443',
          '# DNS pinning: the validated public IP is the only address anything connects to',
          'pinned = w.assert_safe_url("https://api.crm.example.com/v1/search?q=1", resolver=resolve_public)',
          'assert pinned == {"hostname": "api.crm.example.com", "port": 443, "address": "93.184.216.34", "path": "/v1/search?q=1"}, pinned',
          'try:',
          '    w.assert_safe_url("https://api.crm.example.com/v1/search", resolver=lambda host: ["169.254.169.254"])',
          '    raise AssertionError("expected private-IP block")',
          'except ValueError as exc:',
          '    assert "private or reserved IP" in str(exc)',
          '# Real connection class: exactly one TCP connect to the pinned IP, exactly one TLS wrap carrying the hostname',
          'conn = w._open_pinned(pinned, 5.0)',
          'assert isinstance(conn, http.client.HTTPSConnection)',
          'assert conn._context.check_hostname is True and conn._context.verify_mode == ssl.CERT_REQUIRED',
          'tcp, sni = [], []',
          'class FakeSocket:',
          '    def setsockopt(self, *args):',
          '        pass',
          'class FakeContext:',
          '    def wrap_socket(self, sock, server_hostname=None):',
          '        sni.append(server_hostname)',
          '        return sock',
          'def fake_connect(address, timeout, source_address):',
          '    tcp.append(address)',
          '    return FakeSocket()',
          'conn._create_connection = fake_connect',
          'conn._context = FakeContext()',
          'conn.connect()',
          'assert tcp == [("93.184.216.34", 443)], tcp',
          'assert sni == ["api.crm.example.com"], sni',
          '# Real http.client serialization: exactly one Host header on the wire, naming the hostname (not the pinned IP)',
          'class WireSocket:',
          '    def __init__(self):',
          '        self.sent = b""',
          '    def sendall(self, data):',
          '        self.sent += data',
          '    def makefile(self, mode):',
          '        return io.BytesIO(b"HTTP/1.1 200 OK\\r\\nContent-Length: 12\\r\\n\\r\\n{\\"ok\\": true}")',
          '    def close(self):',
          '        pass',
          'for mod, url, host_value in [',
          '    (w, "https://api.crm.example.com/v1/search?q=1", b"api.crm.example.com"),',
          '    (w8443, "https://api.crm.example.com:8443/v1/search", b"api.crm.example.com:8443"),',
          ']:',
          '    target = mod.assert_safe_url(url, resolver=resolve_public)',
          '    conn = mod._open_pinned(target, 5.0)',
          '    wire = WireSocket()',
          '    conn.sock = wire',
          '    conn.request("POST", target["path"], body=b"{}", headers={"Content-Type": "application/json", "Host": host_value.decode()})',
          '    assert conn.getresponse().status == 200',
          '    head = wire.sent.partition(b"\\r\\n\\r\\n")[0].split(b"\\r\\n")',
          '    assert head[0] == b"POST " + target["path"].encode() + b" HTTP/1.1", head[0]',
          '    assert [line for line in head[1:] if line.lower().startswith(b"host:")] == [b"Host: " + host_value], head',
          '    conn.close()',
          '# Dispatch: the Host header carries the hostname (plus port when non-default); redirects are never followed',
          'class FakeResponse:',
          '    def __init__(self, status, body):',
          '        self.status = status',
          '        self.body = body',
          '    def read(self, n):',
          '        return self.body[:n]',
          'class FakeConnection:',
          '    made = []',
          '    status = 200',
          '    def __init__(self, target, timeout):',
          '        self.target = target',
          '        self.closed = False',
          '        FakeConnection.made.append(self)',
          '    def request(self, method, url, body=None, headers=None):',
          '        self.method, self.url, self.body, self.headers = method, url, body, headers',
          '        self.response = FakeResponse(FakeConnection.status, b\'{"ok": true}\')',
          '    def getresponse(self):',
          '        return self.response',
          '    def close(self):',
          '        self.closed = True',
          'events = []',
          'result = w.invoke_crm_lookup(',
          '    {"query": "hello"},',
          '    resolver=resolve_public,',
          '    connection_factory=FakeConnection,',
          '    audit_sink=events.append,',
          '    sleep_fn=lambda seconds: None,',
          ')',
          'assert result["ok"] is True and result["status"] == 200, result',
          'sent = FakeConnection.made[0]',
          'assert sent.target["address"] == "93.184.216.34", sent.target',
          'assert (sent.method, sent.url) == ("POST", "/v1/search"), (sent.method, sent.url)',
          'assert json.loads(sent.body) == {"query": "hello"}, sent.body',
          'assert sent.headers["Host"] == "api.crm.example.com", sent.headers',
          'assert sent.closed is True',
          'FakeConnection.made.clear()',
          'w8443.invoke_crm_lookup(',
          '    {"query": "hello"},',
          '    endpoint_override="https://api.crm.example.com:8443/v1/search",',
          '    resolver=resolve_public,',
          '    connection_factory=FakeConnection,',
          '    audit_sink=events.append,',
          ')',
          'sent = FakeConnection.made[0]',
          'assert (sent.target["port"], sent.headers["Host"]) == (8443, "api.crm.example.com:8443"), sent.headers',
          'FakeConnection.made.clear()',
          'FakeConnection.status = 302',
          'try:',
          '    w.invoke_crm_lookup(',
          '        {"query": "hello"},',
          '        resolver=resolve_public,',
          '        connection_factory=FakeConnection,',
          '        audit_sink=events.append,',
          '        sleep_fn=lambda seconds: None,',
          '    )',
          '    raise AssertionError("expected redirect block")',
          'except ValueError as exc:',
          '    assert "HTTP redirect (302) is disabled" in str(exc), str(exc)',
          'assert len(FakeConnection.made) == 1, len(FakeConnection.made)',
          'assert events[-1]["outcome"] == "blocked", events[-1]',
          'print("PY_OK")',
        ].join('\n');
        const run = spawnSync(pyCmd, ['-c', harness], { encoding: 'utf8' });
        expect(run.stderr).toBe('');
        expect(run.status).toBe(0);
        expect(run.stdout.trim()).toBe('PY_OK');
      } finally {
        rmSync(tmpDir, { recursive: true, force: true });
      }
    }
  });
});

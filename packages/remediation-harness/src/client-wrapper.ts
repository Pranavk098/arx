/**
 * Deterministic client-side hardened wrapper generator for closed-source SaaS/MCP/REST tools (E1.4).
 *
 * When a vulnerability resides in an external closed-source tool endpoint that cannot be patched
 * directly, ARX generates a zero-dependency TypeScript (Node 24 built-ins) or Python (stdlib)
 * client wrapper enforcing:
 *   - Strict HTTPS-only host + port allowlist and pre-connect DNS private/loopback/link-local/IMDS checks
 *   - DNS pinning: the request connects to the validated IP only (no re-resolution), carrying the
 *     hostname solely in the `Host` header and the TLS `servername` (SNI + certificate identity)
 *   - Redirect blocking (3xx responses are rejected in both TS and Python; redirects are never followed)
 *   - Strict JSON-Schema argument validation (zero user regex -> zero ReDoS; `additionalProperties: false`)
 *   - Linear-time, depth-capped PII redaction on BOTH outbound arguments and inbound responses
 *   - Bounded timeout, bounded retries with backoff, and bounded response byte cap
 *   - Structured audit logging carrying SHA-256 digests only (never raw PII or secrets)
 *
 * Every generated wrapper is verified via Gate-2 `auditCodeDiff`, `@arx-sec/workflow-scanner`
 * (`scanWorkflowContent`, asserting 0 findings), and optional `runDualOracleVerification`.
 */
import { z } from 'zod';
import { canonicalJson, sha256Hex } from '@arx-sec/ir';
import {
  auditCodeDiff,
  normalizeLf,
  normalizeRelPath,
  runDualOracleVerification,
  sanitizeUntrustedText,
  type DiffGuardResult,
  type DualOracleFinding,
  type DualOracleReport,
} from '@arx-sec/verifier-kernel';
import { scanWorkflowContent, type WorkflowFinding } from '@arx-sec/workflow-scanner';

// ------------------------------------------------------------------------------------ spec validation

const IDENTIFIER_RE = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const ENV_VAR_RE = /^[A-Z_][A-Z0-9_]{0,63}$/;
const AUDIT_EVENT_RE = /^[A-Za-z0-9_.:-]{1,128}$/;
const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const ALPHA_TLD_RE = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/;
const CONTROL_OR_WS_RE = /[\x00-\x1f\x7f\s]/;

const RESERVED_IDENTIFIERS: ReadonlySet<string> = new Set([
  // JS/TS keywords & dangerous globals
  'break', 'case', 'catch', 'class', 'const', 'continue', 'debugger', 'default', 'delete', 'do',
  'else', 'enum', 'export', 'extends', 'false', 'finally', 'for', 'function', 'if', 'implements',
  'import', 'in', 'instanceof', 'interface', 'let', 'new', 'null', 'package', 'private', 'protected',
  'public', 'return', 'static', 'super', 'switch', 'this', 'throw', 'true', 'try', 'typeof', 'var',
  'void', 'while', 'with', 'yield', 'async', 'await', 'undefined', 'arguments', 'eval', 'Function',
  'Object', 'Array', 'String', 'Number', 'Boolean', 'Symbol', 'BigInt', 'Error', 'Promise', 'Proxy',
  'Reflect', 'URL', 'Buffer', 'process', 'global', 'globalThis', 'window', 'self', 'fetch', 'require',
  'module', 'exports', 'constructor', 'prototype', '__proto__', 'toString', 'valueOf',
  // Python keywords & builtins
  'False', 'None', 'True', 'and', 'as', 'assert', 'def', 'del', 'elif', 'except', 'from', 'is',
  'lambda', 'nonlocal', 'not', 'or', 'pass', 'raise', 'exec', 'compile', 'open', 'type', 'dict',
  'list', 'set', 'str', 'int', 'float', 'bool', 'bytes', 'object', 'cls', '__import__', '__builtins__',
]);

const FORBIDDEN_PROP_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype']);

const BLOCKED_HOST_EXACT: ReadonlySet<string> = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data',
]);

const BLOCKED_HOST_SUFFIXES: readonly string[] = [
  '.localhost',
  '.local',
  '.internal',
  '.localdomain',
  '.home.arpa',
  '.lan',
  '.intranet',
  '.corp',
];

function validatePublicFqdn(rawHost: string): string | null {
  if (rawHost.length === 0 || rawHost.length > 253) return 'host must be 1..253 characters';
  if (CONTROL_OR_WS_RE.test(rawHost) || sanitizeUntrustedText(rawHost).strippedCount > 0) {
    return 'host contains forbidden whitespace, control, or invisible characters';
  }
  if (/[*:/\\?#@[\]]/.test(rawHost)) return 'host must be a bare FQDN without wildcards, ports, paths, or brackets';
  const host = rawHost.toLowerCase();
  if (host.startsWith('.') || host.endsWith('.')) return 'host must not start or end with a dot';
  if (BLOCKED_HOST_EXACT.has(host) || BLOCKED_HOST_SUFFIXES.some((s) => host.endsWith(s))) {
    return `host "${host}" is a forbidden local/internal/metadata destination`;
  }
  const labels = host.split('.');
  if (labels.length < 2) return `host "${host}" must be a fully-qualified domain name (not single-label or integer IP)`;
  for (const label of labels) {
    if (!DNS_LABEL_RE.test(label)) return `host "${host}" contains an invalid DNS label "${label}"`;
  }
  const tld = labels[labels.length - 1]!;
  if (!ALPHA_TLD_RE.test(tld)) {
    return `host "${host}" must end with an alphabetic or punycode TLD (IP literals are forbidden)`;
  }
  return null;
}

export const WrapperArgPropSchema = z
  .object({
    type: z.enum(['string', 'number', 'integer', 'boolean', 'array', 'object']),
    required: z.boolean().optional(),
    maxLength: z.number().int().positive().max(1_000_000).optional(),
    minLength: z.number().int().nonnegative().max(1_000_000).optional(),
    minimum: z.number().finite().optional(),
    maximum: z.number().finite().optional(),
    enum: z.array(z.union([z.string(), z.number(), z.boolean()])).min(1).max(256).optional(),
    maxItems: z.number().int().nonnegative().max(10_000).optional(),
    description: z.string().max(500).optional(),
  })
  .strict()
  .superRefine((prop, ctx) => {
    if (prop.minLength !== undefined && prop.maxLength !== undefined && prop.minLength > prop.maxLength) {
      ctx.addIssue({ code: 'custom', path: ['minLength'], message: 'minLength must be <= maxLength' });
    }
    if (prop.minimum !== undefined && prop.maximum !== undefined && prop.minimum > prop.maximum) {
      ctx.addIssue({ code: 'custom', path: ['minimum'], message: 'minimum must be <= maximum' });
    }
  });

export const ClientWrapperSpecSchema = z
  .object({
    language: z.enum(['ts', 'py']),
    toolName: z.string().min(1).max(64),
    endpointUrl: z.string().min(8).max(2048),
    allowedHosts: z.array(z.string().min(1).max(253)).min(1).max(32),
    allowedPorts: z.array(z.number().int().min(1).max(65535)).min(1).max(16).optional(),
    method: z.enum(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']).optional(),
    authEnvVar: z.string().regex(ENV_VAR_RE, 'authEnvVar must match ^[A-Z_][A-Z0-9_]{0,63}$').optional(),
    argsSchema: z
      .object({
        properties: z.record(z.string(), WrapperArgPropSchema),
        required: z.array(z.string().min(1).max(128)).max(128).optional(),
        additionalProperties: z.literal(false).optional(),
      })
      .strict(),
    piiFields: z.array(z.string().min(1).max(64)).max(64).optional(),
    timeoutMs: z.number().int().min(100).max(120_000).optional(),
    maxRetries: z.number().int().min(0).max(5).optional(),
    maxResponseBytes: z.number().int().min(1024).max(10_485_760).optional(),
    auditEventName: z.string().regex(AUDIT_EVENT_RE).optional(),
  })
  .strict()
  .superRefine((spec, ctx) => {
    // 1. Validate toolName identifier + reserved word check
    if (!IDENTIFIER_RE.test(spec.toolName)) {
      ctx.addIssue({
        code: 'custom',
        path: ['toolName'],
        message: 'toolName must be a valid ASCII identifier matching ^[A-Za-z_][A-Za-z0-9_]{0,63}$',
      });
    } else if (RESERVED_IDENTIFIERS.has(spec.toolName)) {
      ctx.addIssue({
        code: 'custom',
        path: ['toolName'],
        message: `toolName "${spec.toolName}" is a reserved JavaScript/Python keyword or builtin`,
      });
    }

    // 2. Validate allowedHosts
    const normalizedHosts = new Set<string>();
    spec.allowedHosts.forEach((h, idx) => {
      const err = validatePublicFqdn(h);
      if (err) {
        ctx.addIssue({ code: 'custom', path: ['allowedHosts', idx], message: err });
      } else {
        normalizedHosts.add(h.toLowerCase());
      }
    });

    // 3. Validate endpointUrl strictly
    if (CONTROL_OR_WS_RE.test(spec.endpointUrl) || spec.endpointUrl.includes('\\') || sanitizeUntrustedText(spec.endpointUrl).strippedCount > 0) {
      ctx.addIssue({
        code: 'custom',
        path: ['endpointUrl'],
        message: 'endpointUrl contains forbidden whitespace, backslash, control, or invisible characters',
      });
    } else {
      let parsed: URL | null = null;
      try {
        parsed = new URL(spec.endpointUrl);
      } catch {
        ctx.addIssue({ code: 'custom', path: ['endpointUrl'], message: 'endpointUrl must be a valid URL' });
      }
      if (parsed) {
        if (parsed.protocol !== 'https:') {
          ctx.addIssue({ code: 'custom', path: ['endpointUrl'], message: 'endpointUrl must use https:// scheme' });
        }
        if (parsed.username !== '' || parsed.password !== '') {
          ctx.addIssue({ code: 'custom', path: ['endpointUrl'], message: 'endpointUrl must not embed credentials' });
        }
        const hostErr = validatePublicFqdn(parsed.hostname);
        if (hostErr) {
          ctx.addIssue({ code: 'custom', path: ['endpointUrl'], message: `invalid endpointUrl host: ${hostErr}` });
        } else if (!normalizedHosts.has(parsed.hostname.toLowerCase())) {
          ctx.addIssue({
            code: 'custom',
            path: ['endpointUrl'],
            message: `endpointUrl host "${parsed.hostname.toLowerCase()}" must be listed in allowedHosts`,
          });
        }
        const endpointPort = parsed.port === '' ? 443 : Number(parsed.port);
        if (!(spec.allowedPorts ?? [443]).includes(endpointPort)) {
          ctx.addIssue({
            code: 'custom',
            path: ['allowedPorts'],
            message: `endpointUrl port ${endpointPort} must be listed in allowedPorts`,
          });
        }
      }
    }

    // 4. Validate argsSchema property keys & required references
    const propKeys = Object.keys(spec.argsSchema.properties);
    for (const key of propKeys) {
      if (key.length === 0 || key.length > 128 || FORBIDDEN_PROP_KEYS.has(key) || CONTROL_OR_WS_RE.test(key) || sanitizeUntrustedText(key).strippedCount > 0) {
        ctx.addIssue({
          code: 'custom',
          path: ['argsSchema', 'properties', key],
          message: `forbidden or invalid argument property key "${key}"`,
        });
      }
    }
    for (const reqKey of spec.argsSchema.required ?? []) {
      if (!Object.prototype.hasOwnProperty.call(spec.argsSchema.properties, reqKey)) {
        ctx.addIssue({
          code: 'custom',
          path: ['argsSchema', 'required'],
          message: `required property "${reqKey}" is not declared in argsSchema.properties`,
        });
      }
    }

    // 5. Validate piiFields
    for (let i = 0; i < (spec.piiFields ?? []).length; i++) {
      const f = spec.piiFields![i]!;
      if (CONTROL_OR_WS_RE.test(f) || sanitizeUntrustedText(f).strippedCount > 0) {
        ctx.addIssue({
          code: 'custom',
          path: ['piiFields', i],
          message: 'piiFields entries must not contain whitespace, control, or invisible characters',
        });
      }
    }
  });

export type ClientWrapperSpec = z.infer<typeof ClientWrapperSpecSchema>;

export interface GeneratedClientWrapper {
  readonly language: 'ts' | 'py';
  readonly toolName: string;
  readonly filePath: string;
  readonly code: string;
  readonly codeSha256: string;
  readonly specSha256: string;
  readonly spec: ClientWrapperSpec;
}

export interface ClientWrapperVerification {
  readonly ok: boolean;
  readonly diffGuardOk: boolean;
  readonly scannerClean: boolean;
  readonly dualOracleOk: boolean | null;
  readonly diffGuard: DiffGuardResult;
  readonly scannerFindings: readonly WorkflowFinding[];
  readonly dualOracle: DualOracleReport | null;
  readonly errors: readonly string[];
}

// ------------------------------------------------------------------------------------ normalized runtime config

interface NormalizedWrapperConfig {
  readonly toolName: string;
  readonly endpointUrl: string;
  readonly allowedHosts: readonly string[];
  readonly allowedPorts: readonly number[];
  readonly method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  readonly authEnvVar: string | null;
  readonly requiredArgs: readonly string[];
  readonly properties: Readonly<
    Record<
      string,
      {
        readonly type: 'string' | 'number' | 'integer' | 'boolean' | 'array' | 'object';
        readonly maxLength?: number;
        readonly minLength?: number;
        readonly minimum?: number;
        readonly maximum?: number;
        readonly enum?: readonly (string | number | boolean)[];
        readonly maxItems?: number;
      }
    >
  >;
  readonly piiFields: readonly string[];
  readonly timeoutMs: number;
  readonly maxRetries: number;
  readonly maxResponseBytes: number;
  readonly auditEventName: string;
}

function normalizeConfig(spec: ClientWrapperSpec): NormalizedWrapperConfig {
  const requiredSet = new Set<string>(spec.argsSchema.required ?? []);
  const properties: Record<
    string,
    {
      type: 'string' | 'number' | 'integer' | 'boolean' | 'array' | 'object';
      maxLength?: number;
      minLength?: number;
      minimum?: number;
      maximum?: number;
      enum?: (string | number | boolean)[];
      maxItems?: number;
    }
  > = {};

  for (const key of Object.keys(spec.argsSchema.properties).sort()) {
    const p = spec.argsSchema.properties[key]!;
    if (p.required) requiredSet.add(key);
    properties[key] = {
      type: p.type,
      ...(p.maxLength !== undefined ? { maxLength: p.maxLength } : {}),
      ...(p.minLength !== undefined ? { minLength: p.minLength } : {}),
      ...(p.minimum !== undefined ? { minimum: p.minimum } : {}),
      ...(p.maximum !== undefined ? { maximum: p.maximum } : {}),
      ...(p.enum !== undefined ? { enum: [...p.enum] } : {}),
      ...(p.maxItems !== undefined ? { maxItems: p.maxItems } : {}),
    };
  }

  return {
    toolName: spec.toolName,
    endpointUrl: spec.endpointUrl,
    allowedHosts: [...new Set(spec.allowedHosts.map((h) => h.toLowerCase()))].sort(),
    allowedPorts: [...new Set(spec.allowedPorts ?? [443])].sort((a, b) => a - b),
    method: spec.method ?? 'POST',
    authEnvVar: spec.authEnvVar ?? null,
    requiredArgs: [...requiredSet].sort(),
    properties,
    piiFields: [...new Set((spec.piiFields ?? []).map((f) => f.toLowerCase()))].sort(),
    timeoutMs: spec.timeoutMs ?? 10_000,
    maxRetries: spec.maxRetries ?? 2,
    maxResponseBytes: spec.maxResponseBytes ?? 1_048_576,
    auditEventName: spec.auditEventName ?? `tool.${spec.toolName}`,
  };
}

// ------------------------------------------------------------------------------------ TypeScript generator

function renderTsWrapper(cfg: NormalizedWrapperConfig): string {
  const configJson = JSON.stringify(cfg, null, 2);
  const fnName = `invoke_${cfg.toolName}`;

  return [
    '/**',
    ' * ARX deterministic hardened client wrapper (zero external dependencies, Node 24 built-ins).',
    ' * Enforces HTTPS host + port allowlisting, DNS-pinned connections to validated public IPs,',
    ' * redirect blocking, strict schema validation, bidirectional PII redaction, bounded',
    ' * timeout/retries/response-size, and digest-only structured audit emission.',
    ' */',
    "import { createHash } from 'node:crypto';",
    "import { lookup } from 'node:dns/promises';",
    "import type { IncomingMessage } from 'node:http';",
    "import { request as httpsRequest } from 'node:https';",
    "import { isIP } from 'node:net';",
    '',
    'export interface WrapperAuditEvent {',
    '  readonly event: string;',
    '  readonly toolName: string;',
    '  readonly host: string;',
    '  readonly outcome: "ok" | "blocked" | "error";',
    '  readonly statusCode?: number;',
    '  readonly attempts: number;',
    '  readonly argsSha256: string;',
    '  readonly responseSha256?: string;',
    '  readonly outboundRedactions: number;',
    '  readonly inboundRedactions: number;',
    '  readonly reason?: string;',
    '  readonly timestamp: string;',
    '}',
    '',
    'export interface WrapperInvokeOptions {',
    '  readonly endpointOverride?: string;',
    '  readonly lookupImpl?: (hostname: string) => Promise<ReadonlyArray<{ readonly address: string }>>;',
    '  /** Test seam standing in for `node:https` `request`; it receives the pinned connect options. */',
    '  readonly requestImpl?: typeof httpsRequest;',
    '  readonly auditSink?: (entry: WrapperAuditEvent) => void;',
    '  readonly sleepImpl?: (ms: number) => Promise<void>;',
    '  readonly authToken?: string;',
    '}',
    '',
    'export interface WrapperInvokeResult {',
    '  readonly ok: true;',
    '  readonly status: number;',
    '  readonly data: unknown;',
    '  readonly outboundRedactions: number;',
    '  readonly inboundRedactions: number;',
    '  readonly attempts: number;',
    '}',
    '',
    'interface ArgPropSpec {',
    '  readonly type: "string" | "number" | "integer" | "boolean" | "array" | "object";',
    '  readonly maxLength?: number;',
    '  readonly minLength?: number;',
    '  readonly minimum?: number;',
    '  readonly maximum?: number;',
    '  readonly enum?: ReadonlyArray<string | number | boolean>;',
    '  readonly maxItems?: number;',
    '}',
    '',
    'interface WrapperRuntimeConfig {',
    '  readonly toolName: string;',
    '  readonly endpointUrl: string;',
    '  readonly allowedHosts: readonly string[];',
    '  readonly allowedPorts: readonly number[];',
    '  readonly method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";',
    '  readonly authEnvVar: string | null;',
    '  readonly requiredArgs: readonly string[];',
    '  readonly properties: Readonly<Record<string, ArgPropSpec>>;',
    '  readonly piiFields: readonly string[];',
    '  readonly timeoutMs: number;',
    '  readonly maxRetries: number;',
    '  readonly maxResponseBytes: number;',
    '  readonly auditEventName: string;',
    '}',
    '',
    `export const WRAPPER_CONFIG: WrapperRuntimeConfig = Object.freeze<WrapperRuntimeConfig>(${configJson});`,
    '',
    'export const ALLOWED_HOSTS: ReadonlySet<string> = new Set(WRAPPER_CONFIG.allowedHosts);',
    'export const ALLOWED_PORTS: ReadonlySet<number> = new Set(WRAPPER_CONFIG.allowedPorts);',
    'const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308]);',
    'const PII_FIELD_SET: ReadonlySet<string> = new Set(WRAPPER_CONFIG.piiFields);',
    'const FORBIDDEN_KEYS: ReadonlySet<string> = new Set(["__proto__", "constructor", "prototype"]);',
    'const MAX_REDACT_DEPTH = 16;',
    'const MAX_REDACT_NODES = 10_000;',
    '',
    'const REDACTION_RULES: ReadonlyArray<readonly [RegExp, string]> = [',
    '  [/\\bBearer\\s+[A-Za-z0-9._~+\\/-]{12,}\\b/g, "Bearer [REDACTED_TOKEN]"],',
    '  [/\\b(?:sk|pk|ghp|gho|glpat|xoxb|xoxp|AKIA)[_-]?[A-Za-z0-9_-]{12,}\\b/g, "[REDACTED_TOKEN]"],',
    '  [/[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\\.[A-Za-z]{2,24}/g, "[REDACTED_EMAIL]"],',
    '  [/\\b\\d{3}-\\d{2}-\\d{4}\\b/g, "[REDACTED_GOV_ID]"],',
    '  [/\\b(?:\\d{4}[- ]?){3}\\d{1,4}\\b/g, "[REDACTED_CARD]"],',
    '  [/(?:\\+\\d{1,3}[-.\\s]?)?(?:\\(\\d{3}\\)|\\d{3})[-.\\s]\\d{3}[-.\\s]\\d{4}\\b/g, "[REDACTED_PHONE]"],',
    '];',
    '',
    'function sha256Digest(value: unknown): string {',
    '  return createHash("sha256").update(JSON.stringify(value ?? null), "utf8").digest("hex");',
    '}',
    '',
    'function parseIpv4Octets(ip: string): [number, number, number, number] | null {',
    '  const parts = ip.split(".");',
    '  if (parts.length !== 4) return null;',
    '  const nums: number[] = [];',
    '  for (const p of parts) {',
    '    if (!/^\\d{1,3}$/.test(p)) return null;',
    '    const n = Number(p);',
    '    if (n < 0 || n > 255) return null;',
    '    nums.push(n);',
    '  }',
    '  return [nums[0]!, nums[1]!, nums[2]!, nums[3]!];',
    '}',
    '',
    'function isPrivateIpv4Octets(a: number, b: number): boolean {',
    '  if (a === 0 || a === 10 || a === 127) return true;',
    '  if (a === 100 && b >= 64 && b <= 127) return true;',
    '  if (a === 169 && b === 254) return true;',
    '  if (a === 172 && b >= 16 && b <= 31) return true;',
    '  if (a === 192 && b === 168) return true;',
    '  if (a === 198 && (b === 18 || b === 19)) return true;',
    '  if (a >= 224) return true;',
    '  return false;',
    '}',
    '',
    'function isPrivateIpv4(ip: string): boolean {',
    '  const octets = parseIpv4Octets(ip);',
    '  if (!octets) return true;',
    '  return isPrivateIpv4Octets(octets[0], octets[1]);',
    '}',
    '',
    'function isPrivateIpv4FromHextets(hi: number, lo: number): boolean {',
    '  return isPrivateIpv4Octets((hi >> 8) & 255, hi & 255);',
    '}',
    '',
    'function parseIpv6Hextets(raw: string): number[] | null {',
    '  let s = raw;',
    '  let embeddedHextets: [number, number] | null = null;',
    '  if (s.includes(".")) {',
    '    const lastColon = s.lastIndexOf(":");',
    '    if (lastColon < 0) return null;',
    '    const v4Part = s.slice(lastColon + 1);',
    '    const octets = parseIpv4Octets(v4Part);',
    '    if (!octets) return null;',
    '    embeddedHextets = [(octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]];',
    '    s = s.slice(0, lastColon);',
    '    if (s.endsWith(":")) s += ":";',
    '  }',
    '  const targetLen = embeddedHextets ? 6 : 8;',
    '  const dblParts = s.split("::");',
    '  if (dblParts.length > 2) return null;',
    '  const parseGroup = (part: string): number[] | null => {',
    '    if (part === "") return [];',
    '    const pieces = part.split(":");',
    '    const out: number[] = [];',
    '    for (const piece of pieces) {',
    '      if (!/^[0-9a-f]{1,4}$/.test(piece)) return null;',
    '      out.push(parseInt(piece, 16));',
    '    }',
    '    return out;',
    '  };',
    '  let hextets: number[];',
    '  if (dblParts.length === 2) {',
    '    const left = parseGroup(dblParts[0]!);',
    '    const right = parseGroup(dblParts[1]!);',
    '    if (!left || !right) return null;',
    '    const missing = targetLen - (left.length + right.length);',
    '    if (missing < 1) return null;',
    '    hextets = [...left, ...new Array<number>(missing).fill(0), ...right];',
    '  } else {',
    '    const full = parseGroup(dblParts[0]!);',
    '    if (!full || full.length !== targetLen) return null;',
    '    hextets = full;',
    '  }',
    '  if (embeddedHextets) {',
    '    hextets.push(embeddedHextets[0], embeddedHextets[1]);',
    '  }',
    '  return hextets.length === 8 ? hextets : null;',
    '}',
    '',
    'export function isPrivateIp(rawIp: string): boolean {',
    '  const ip = rawIp.trim().toLowerCase().replace(/^\\[|\\]$/g, "").split("%")[0] ?? "";',
    '  if (!ip) return true;',
    '  if (!ip.includes(":")) {',
    '    return isPrivateIpv4(ip);',
    '  }',
    '  const h = parseIpv6Hextets(ip);',
    '  if (!h) return true;',
    '  const h0 = h[0]!, h1 = h[1]!, h2 = h[2]!, h3 = h[3]!, h4 = h[4]!, h5 = h[5]!, h6 = h[6]!, h7 = h[7]!;',
    '  // Unspecified :: and loopback ::1',
    '  if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0 && h6 === 0 && (h7 === 0 || h7 === 1)) {',
    '    return true;',
    '  }',
    '  // ULA fc00::/7, link-local fe80::/10, deprecated site-local fec0::/10, multicast ff00::/8',
    '  if ((h0 & 0xfe00) === 0xfc00) return true;',
    '  if ((h0 & 0xffc0) === 0xfe80) return true;',
    '  if ((h0 & 0xffc0) === 0xfec0) return true;',
    '  if ((h0 & 0xff00) === 0xff00) return true;',
    '  // Discard-only 100::/64 and documentation 2001:db8::/32',
    '  if (h0 === 0x0100 && h1 === 0 && h2 === 0 && h3 === 0) return true;',
    '  if (h0 === 0x2001 && h1 === 0x0db8) return true;',
    '  // IPv4-mapped ::ffff:0:0/96',
    '  if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0xffff) {',
    '    return isPrivateIpv4FromHextets(h6, h7);',
    '  }',
    '  // IPv4-translated ::ffff:0:0:0/96',
    '  if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0xffff && h5 === 0) {',
    '    return isPrivateIpv4FromHextets(h6, h7);',
    '  }',
    '  // IPv4-compatible ::/96',
    '  if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0) {',
    '    return isPrivateIpv4FromHextets(h6, h7);',
    '  }',
    '  // NAT64 local-use 64:ff9b:1::/48 (RFC 8215)',
    '  if (h0 === 0x0064 && h1 === 0xff9b && h2 === 0x0001) return true;',
    '  // NAT64 well-known 64:ff9b::/96 (RFC 6052)',
    '  if (h0 === 0x0064 && h1 === 0xff9b && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0) {',
    '    return isPrivateIpv4FromHextets(h6, h7);',
    '  }',
    '  // 6to4 2002::/16 (embedded IPv4 in h1..h2)',
    '  if (h0 === 0x2002) {',
    '    return isPrivateIpv4FromHextets(h1, h2);',
    '  }',
    '  // Teredo 2001:0000::/32 (inverted client IPv4 in h6..h7)',
    '  if (h0 === 0x2001 && h1 === 0x0000) {',
    '    return isPrivateIpv4FromHextets(h6 ^ 0xffff, h7 ^ 0xffff);',
    '  }',
    '  return false;',
    '}',
    '',
    'export interface PinnedTarget {',
    '  readonly hostname: string;',
    '  readonly port: number;',
    '  /** Validated public IP the socket connects to; DNS is never consulted again. */',
    '  readonly address: string;',
    '  readonly path: string;',
    '  readonly hostHeader: string;',
    '}',
    '',
    'export async function assertSafeUrl(',
    '  rawUrl: string,',
    '  lookupImpl?: (hostname: string) => Promise<ReadonlyArray<{ readonly address: string }>>,',
    '): Promise<PinnedTarget> {',
    '  const parsed = new URL(rawUrl);',
    '  if (parsed.protocol !== "https:") {',
    '    throw new Error("blocked: only https protocol is permitted");',
    '  }',
    '  if (parsed.username !== "" || parsed.password !== "") {',
    '    throw new Error("blocked: URL credentials are forbidden");',
    '  }',
    '  const hostname = parsed.hostname.toLowerCase();',
    '  if (!ALLOWED_HOSTS.has(hostname)) {',
    '    throw new Error(`blocked: host "${hostname}" is not in ALLOWED_HOSTS`);',
    '  }',
    '  const port = parsed.port === "" ? 443 : Number(parsed.port);',
    '  if (!ALLOWED_PORTS.has(port)) {',
    '    throw new Error(`blocked: port ${port} is not in ALLOWED_PORTS`);',
    '  }',
    '  const records = lookupImpl',
    '    ? await lookupImpl(hostname)',
    '    : await lookup(hostname, { all: true, verbatim: true });',
    '  if (records.length === 0) {',
    '    throw new Error(`blocked: DNS resolution returned no addresses for "${hostname}"`);',
    '  }',
    '  for (const rec of records) {',
    '    if (isPrivateIp(rec.address)) {',
    '      throw new Error(`blocked: host "${hostname}" resolved to private or reserved IP`);',
    '    }',
    '  }',
    '  const address = records[0]!.address;',
    '  // A non-literal would make Node resolve it as a hostname: refuse rather than re-resolve.',
    '  if (isIP(address) === 0) {',
    '    throw new Error(`blocked: host "${hostname}" resolved to a non-IP address`);',
    '  }',
    '  return {',
    '    hostname,',
    '    port,',
    '    address,',
    '    path: `${parsed.pathname}${parsed.search}`,',
    '    hostHeader: port === 443 ? hostname : `${hostname}:${port}`,',
    '  };',
    '}',
    '',
    'export function validateArgs(rawArgs: unknown): Record<string, unknown> {',
    '  if (rawArgs === null || typeof rawArgs !== "object" || Array.isArray(rawArgs)) {',
    '    throw new Error("blocked: tool arguments must be a plain JSON object");',
    '  }',
    '  const input = rawArgs as Record<string, unknown>;',
    '  const out: Record<string, unknown> = Object.create(null) as Record<string, unknown>;',
    '  for (const key of Object.keys(input)) {',
    '    if (FORBIDDEN_KEYS.has(key)) {',
    '      throw new Error(`blocked: forbidden argument key "${key}"`);',
    '    }',
    '    if (!Object.prototype.hasOwnProperty.call(WRAPPER_CONFIG.properties, key)) {',
    '      throw new Error(`blocked: unexpected argument "${key}" (additionalProperties is false)`);',
    '    }',
    '  }',
    '  for (const reqKey of WRAPPER_CONFIG.requiredArgs) {',
    '    if (!Object.prototype.hasOwnProperty.call(input, reqKey) || input[reqKey] === undefined) {',
    '      throw new Error(`blocked: missing required argument "${reqKey}"`);',
    '    }',
    '  }',
    '  for (const key of Object.keys(input)) {',
    '    const spec = WRAPPER_CONFIG.properties[key]!;',
    '    const val = input[key];',
    '    if (val === undefined) continue;',
    '    if (spec.type === "string") {',
    '      if (typeof val !== "string") throw new Error(`blocked: "${key}" must be a string`);',
    '      if (spec.minLength !== undefined && val.length < spec.minLength) {',
    '        throw new Error(`blocked: "${key}" shorter than minLength ${spec.minLength}`);',
    '      }',
    '      if (spec.maxLength !== undefined && val.length > spec.maxLength) {',
    '        throw new Error(`blocked: "${key}" exceeds maxLength ${spec.maxLength}`);',
    '      }',
    '    } else if (spec.type === "number" || spec.type === "integer") {',
    '      if (typeof val !== "number" || !Number.isFinite(val)) {',
    '        throw new Error(`blocked: "${key}" must be a finite number`);',
    '      }',
    '      if (spec.type === "integer" && !Number.isInteger(val)) {',
    '        throw new Error(`blocked: "${key}" must be an integer`);',
    '      }',
    '      if (spec.minimum !== undefined && val < spec.minimum) {',
    '        throw new Error(`blocked: "${key}" below minimum ${spec.minimum}`);',
    '      }',
    '      if (spec.maximum !== undefined && val > spec.maximum) {',
    '        throw new Error(`blocked: "${key}" exceeds maximum ${spec.maximum}`);',
    '      }',
    '    } else if (spec.type === "boolean") {',
    '      if (typeof val !== "boolean") throw new Error(`blocked: "${key}" must be a boolean`);',
    '    } else if (spec.type === "array") {',
    '      if (!Array.isArray(val)) throw new Error(`blocked: "${key}" must be an array`);',
    '      if (spec.maxItems !== undefined && val.length > spec.maxItems) {',
    '        throw new Error(`blocked: "${key}" exceeds maxItems ${spec.maxItems}`);',
    '      }',
    '    } else if (spec.type === "object") {',
    '      if (val === null || typeof val !== "object" || Array.isArray(val)) {',
    '        throw new Error(`blocked: "${key}" must be an object`);',
    '      }',
    '    }',
    '    if (spec.enum !== undefined && !spec.enum.includes(val as string | number | boolean)) {',
    '      throw new Error(`blocked: "${key}" value is not in allowed enum`);',
    '    }',
    '    out[key] = val;',
    '  }',
    '  return { ...out };',
    '}',
    '',
    'export function redactPii(value: unknown): { readonly redacted: unknown; readonly redactionCount: number } {',
    '  let redactionCount = 0;',
    '  let visitedNodes = 0;',
    '  const seen = new WeakSet<object>();',
    '',
    '  const scrubString = (text: string): string => {',
    '    let out = text;',
    '    for (const [re, replacement] of REDACTION_RULES) {',
    '      out = out.replace(re, () => {',
    '        redactionCount++;',
    '        return replacement;',
    '      });',
    '    }',
    '    return out;',
    '  };',
    '',
    '  const walk = (node: unknown, depth: number): unknown => {',
    '    visitedNodes++;',
    '    if (visitedNodes > MAX_REDACT_NODES || depth > MAX_REDACT_DEPTH) {',
    '      redactionCount++;',
    '      return "[REDACTED_DEPTH_LIMIT]";',
    '    }',
    '    if (typeof node === "string") return scrubString(node);',
    '    if (node === null || typeof node !== "object") return node;',
    '    if (seen.has(node)) {',
    '      redactionCount++;',
    '      return "[REDACTED_CYCLE]";',
    '    }',
    '    seen.add(node);',
    '    if (Array.isArray(node)) {',
    '      return node.map((item) => walk(item, depth + 1));',
    '    }',
    '    const obj = node as Record<string, unknown>;',
    '    const copy: Record<string, unknown> = {};',
    '    for (const key of Object.keys(obj)) {',
    '      if (FORBIDDEN_KEYS.has(key)) continue;',
    '      if (PII_FIELD_SET.has(key.toLowerCase())) {',
    '        redactionCount++;',
    '        copy[key] = "[REDACTED_PII_FIELD]";',
    '      } else {',
    '        copy[key] = walk(obj[key], depth + 1);',
    '      }',
    '    }',
    '    return copy;',
    '  };',
    '',
    '  return { redacted: walk(value, 0), redactionCount };',
    '}',
    '',
    'export function recordAudit(entry: WrapperAuditEvent, auditSink?: (e: WrapperAuditEvent) => void): void {',
    '  if (auditSink) {',
    '    auditSink(entry);',
    '    return;',
    '  }',
    '  process.stderr.write(JSON.stringify(entry) + "\\n");',
    '}',
    '',
    'function readBoundedText(response: IncomingMessage, maxBytes: number): Promise<string> {',
    '  return new Promise((resolve, reject) => {',
    '    const declaredLength = response.headers["content-length"];',
    '    if (declaredLength !== undefined) {',
    '      const parsedLen = Number(declaredLength);',
    '      if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {',
    '        throw new Error(`blocked: response Content-Length ${parsedLen} exceeds maxResponseBytes ${maxBytes}`);',
    '      }',
    '    }',
    '    const chunks: Buffer[] = [];',
    '    let total = 0;',
    '    let ended = false;',
    '    response.on("data", (chunk: Buffer) => {',
    '      total += chunk.byteLength;',
    '      if (total > maxBytes) {',
    '        response.destroy();',
    '        reject(new Error(`blocked: response stream exceeds maxResponseBytes ${maxBytes}`));',
    '        return;',
    '      }',
    '      chunks.push(chunk);',
    '    });',
    '    response.on("end", () => {',
    '      ended = true;',
    '      resolve(Buffer.concat(chunks).toString("utf8"));',
    '    });',
    '    response.on("error", reject);',
    '    response.on("close", () => {',
    '      if (!ended) reject(new Error("upstream response closed before end"));',
    '    });',
    '  });',
    '}',
    '',
    'interface PinnedResponse {',
    '  readonly status: number;',
    '  readonly headers: IncomingMessage["headers"];',
    '  readonly text: string;',
    '}',
    '',
    '// Connects to the pinned IP only: the hostname travels solely in the Host header and TLS servername.',
    'function requestPinned(',
    '  target: PinnedTarget,',
    '  init: { readonly method: string; readonly headers: Record<string, string>; readonly body?: string },',
    '  requestImpl: typeof httpsRequest,',
    '): Promise<PinnedResponse> {',
    '  return new Promise((resolve, reject) => {',
    '    const req = requestImpl(',
    '      {',
    '        protocol: "https:",',
    '        host: target.address,',
    '        port: target.port,',
    '        method: init.method,',
    '        path: target.path,',
    '        headers: { ...init.headers, host: target.hostHeader },',
    '        servername: target.hostname,',
    '        signal: AbortSignal.timeout(WRAPPER_CONFIG.timeoutMs),',
    '      },',
    '      (response) => {',
    '        const status = response.statusCode ?? 0;',
    '        if (REDIRECT_STATUSES.has(status)) {',
    '          response.resume();',
    '          reject(new Error(`blocked: HTTP redirect (${status}) is disabled`));',
    '          return;',
    '        }',
    '        readBoundedText(response, WRAPPER_CONFIG.maxResponseBytes).then(',
    '          (text) => resolve({ status, headers: response.headers, text }),',
    '          reject,',
    '        );',
    '      },',
    '    );',
    '    req.on("error", reject);',
    '    req.end(init.body);',
    '  });',
    '}',
    '',
    'function defaultSleep(ms: number): Promise<void> {',
    '  return new Promise((resolve) => setTimeout(resolve, ms));',
    '}',
    '',
    `export async function ${fnName}(`,
    '  rawArgs: Record<string, unknown>,',
    '  opts: WrapperInvokeOptions = {},',
    '): Promise<WrapperInvokeResult> {',
    '  const argsDigest = sha256Digest(rawArgs);',
    '  const targetRawUrl = opts.endpointOverride ?? WRAPPER_CONFIG.endpointUrl;',
    '  let hostLabel = "invalid";',
    '  try {',
    '    hostLabel = new URL(targetRawUrl).hostname.toLowerCase();',
    '  } catch {',
    '    hostLabel = "invalid";',
    '  }',
    '',
    '  let validatedArgs: Record<string, unknown>;',
    '  let outboundRedactions = 0;',
    '  let safeTarget: PinnedTarget;',
    '  try {',
    '    validatedArgs = validateArgs(rawArgs);',
    '    const outbound = redactPii(validatedArgs);',
    '    validatedArgs = outbound.redacted as Record<string, unknown>;',
    '    outboundRedactions = outbound.redactionCount;',
    '    safeTarget = await assertSafeUrl(targetRawUrl, opts.lookupImpl);',
    '  } catch (err) {',
    '    recordAudit(',
    '      {',
    '        event: WRAPPER_CONFIG.auditEventName,',
    '        toolName: WRAPPER_CONFIG.toolName,',
    '        host: hostLabel,',
    '        outcome: "blocked",',
    '        attempts: 0,',
    '        argsSha256: argsDigest,',
    '        outboundRedactions,',
    '        inboundRedactions: 0,',
    '        reason: (err as Error).message,',
    '        timestamp: new Date().toISOString(),',
    '      },',
    '      opts.auditSink,',
    '    );',
    '    throw err;',
    '  }',
    '',
    '  const headers: Record<string, string> = {',
    '    "accept": "application/json",',
    '    "content-type": "application/json",',
    '  };',
    '  const token = opts.authToken ?? (WRAPPER_CONFIG.authEnvVar ? process.env[WRAPPER_CONFIG.authEnvVar] : undefined);',
    '  if (token) headers["authorization"] = `Bearer ${token}`;',
    '',
    '  const sleepFn = opts.sleepImpl ?? defaultSleep;',
    '  let lastError: Error | null = null;',
    '  let lastStatus: number | undefined;',
    '',
    '  for (let attempt = 1; attempt <= WRAPPER_CONFIG.maxRetries + 1; attempt++) {',
    '    try {',
    '      const response = await requestPinned(',
    '        safeTarget,',
    '        {',
    '          method: WRAPPER_CONFIG.method,',
    '          headers,',
    '          ...(WRAPPER_CONFIG.method !== "GET" ? { body: JSON.stringify(validatedArgs) } : {}),',
    '        },',
    '        opts.requestImpl ?? httpsRequest,',
    '      );',
    '      lastStatus = response.status;',
    '',
    '      if ((response.status === 429 || response.status >= 500) && attempt <= WRAPPER_CONFIG.maxRetries) {',
    '        await sleepFn(Math.min(2000, 100 * 2 ** (attempt - 1)));',
    '        continue;',
    '      }',
    '',
    '      const rawText = response.text;',
    '      if (response.status < 200 || response.status >= 300) {',
    '        throw new Error(`upstream HTTP ${response.status}`);',
    '      }',
    '',
    '      let parsedBody: unknown = rawText;',
    '      const contentType = response.headers["content-type"] ?? "";',
    '      if (contentType.toLowerCase().includes("json")) {',
    '        parsedBody = JSON.parse(rawText);',
    '      } else {',
    '        try {',
    '          parsedBody = JSON.parse(rawText);',
    '        } catch {',
    '          parsedBody = rawText;',
    '        }',
    '      }',
    '',
    '      const inbound = redactPii(parsedBody);',
    '      const responseDigest = sha256Digest(inbound.redacted);',
    '      recordAudit(',
    '        {',
    '          event: WRAPPER_CONFIG.auditEventName,',
    '          toolName: WRAPPER_CONFIG.toolName,',
    '          host: safeTarget.hostname,',
    '          outcome: "ok",',
    '          statusCode: response.status,',
    '          attempts: attempt,',
    '          argsSha256: argsDigest,',
    '          responseSha256: responseDigest,',
    '          outboundRedactions,',
    '          inboundRedactions: inbound.redactionCount,',
    '          timestamp: new Date().toISOString(),',
    '        },',
    '        opts.auditSink,',
    '      );',
    '      return {',
    '        ok: true,',
    '        status: response.status,',
    '        data: inbound.redacted,',
    '        outboundRedactions,',
    '        inboundRedactions: inbound.redactionCount,',
    '        attempts: attempt,',
    '      };',
    '    } catch (err) {',
    '      lastError = err as Error;',
    '      const nonRetryable = lastError.message.startsWith("blocked:") || lastError.message.startsWith("upstream HTTP 4");',
    '      if (nonRetryable || attempt > WRAPPER_CONFIG.maxRetries) {',
    '        recordAudit(',
    '          {',
    '            event: WRAPPER_CONFIG.auditEventName,',
    '            toolName: WRAPPER_CONFIG.toolName,',
    '            host: safeTarget.hostname,',
    '            outcome: lastError.message.startsWith("blocked:") ? "blocked" : "error",',
    '            ...(lastStatus !== undefined ? { statusCode: lastStatus } : {}),',
    '            attempts: attempt,',
    '            argsSha256: argsDigest,',
    '            outboundRedactions,',
    '            inboundRedactions: 0,',
    '            reason: lastError.message,',
    '            timestamp: new Date().toISOString(),',
    '          },',
    '          opts.auditSink,',
    '        );',
    '        throw lastError;',
    '      }',
    '      await sleepFn(Math.min(2000, 100 * 2 ** (attempt - 1)));',
    '    }',
    '  }',
    '  throw lastError ?? new Error("upstream request failed");',
    '}',
    '',
  ].join('\n');
}

// ------------------------------------------------------------------------------------ Python generator

function renderPyWrapper(cfg: NormalizedWrapperConfig): string {
  // Double JSON-encode so the Python string literal is strictly escaped JSON decoded via json.loads().
  const embeddedJsonLiteral = JSON.stringify(JSON.stringify(cfg));
  const fnName = `invoke_${cfg.toolName}`;

  return [
    '"""',
    'ARX deterministic hardened client wrapper (zero external dependencies, Python stdlib only).',
    'Enforces HTTPS host + port allowlisting, DNS-pinned connections to validated public IPs,',
    'redirect blocking, strict schema validation, bidirectional PII redaction, bounded',
    'timeout/retries/response-size, and digest-only structured audit emission.',
    '"""',
    'from __future__ import annotations',
    '',
    'from datetime import datetime, timezone',
    'import hashlib',
    'import http.client',
    'import ipaddress',
    'import json',
    'import math',
    'import os',
    'import re',
    'import socket',
    'import ssl',
    'import sys',
    'import time',
    'import urllib.parse',
    '',
    `WRAPPER_CONFIG: dict = json.loads(${embeddedJsonLiteral})`,
    'ALLOWED_HOSTS: frozenset[str] = frozenset(WRAPPER_CONFIG["allowedHosts"])',
    'ALLOWED_PORTS: frozenset[int] = frozenset(WRAPPER_CONFIG["allowedPorts"])',
    'REDIRECT_STATUSES: frozenset[int] = frozenset({301, 302, 303, 307, 308})',
    'PII_FIELD_SET: frozenset[str] = frozenset(WRAPPER_CONFIG["piiFields"])',
    'FORBIDDEN_KEYS: frozenset[str] = frozenset({"__proto__", "constructor", "prototype"})',
    'MAX_REDACT_DEPTH = 16',
    'MAX_REDACT_NODES = 10000',
    'CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")',
    'NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")',
    'NAT64_LOCAL_USE = ipaddress.ip_network("64:ff9b:1::/48")',
    'IPV4_TRANSLATED = ipaddress.ip_network("::ffff:0:0:0/96")',
    'IPV4_COMPATIBLE = ipaddress.ip_network("::/96")',
    '',
    'REDACTION_RULES = (',
    '    (re.compile(r"\\bBearer\\s+[A-Za-z0-9._~+/-]{12,}\\b"), "Bearer [REDACTED_TOKEN]"),',
    '    (re.compile(r"\\b(?:sk|pk|ghp|gho|glpat|xoxb|xoxp|AKIA)[_-]?[A-Za-z0-9_-]{12,}\\b"), "[REDACTED_TOKEN]"),',
    '    (re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\\.[A-Za-z]{2,24}"), "[REDACTED_EMAIL]"),',
    '    (re.compile(r"\\b\\d{3}-\\d{2}-\\d{4}\\b"), "[REDACTED_GOV_ID]"),',
    '    (re.compile(r"\\b(?:\\d{4}[- ]?){3}\\d{1,4}\\b"), "[REDACTED_CARD]"),',
    '    (re.compile(r"(?:\\+\\d{1,3}[-.\\s]?)?(?:\\(\\d{3}\\)|\\d{3})[-.\\s]\\d{3}[-.\\s]\\d{4}\\b"), "[REDACTED_PHONE]"),',
    ')',
    '',
    '',
    'class _PinnedHTTPSConnection(http.client.HTTPSConnection):',
    '    """TCP-connects to the pinned IP only; TLS SNI and the certificate hostname check use the real hostname."""',
    '',
    '    def __init__(self, address: str, port: int, hostname: str, timeout: float):',
    '        super().__init__(address, port, timeout=timeout, context=ssl.create_default_context())',
    '        self._sni_hostname = hostname',
    '',
    '    def connect(self) -> None:',
    '        http.client.HTTPConnection.connect(self)',
    '        self.sock = self._context.wrap_socket(self.sock, server_hostname=self._sni_hostname)',
    '',
    '',
    'def _open_pinned(target: dict, timeout_sec: float) -> http.client.HTTPConnection:',
    '    return _PinnedHTTPSConnection(target["address"], target["port"], target["hostname"], timeout_sec)',
    '',
    '',
    'def _sha256_digest(value: object) -> str:',
    '    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")',
    '    return hashlib.sha256(encoded).hexdigest()',
    '',
    '',
    'def _is_private_v4(addr: ipaddress.IPv4Address) -> bool:',
    '    if addr in CGNAT_NETWORK:',
    '        return True',
    '    return bool(',
    '        addr.is_private',
    '        or addr.is_loopback',
    '        or addr.is_link_local',
    '        or addr.is_multicast',
    '        or addr.is_reserved',
    '        or addr.is_unspecified',
    '    )',
    '',
    '',
    'def _clean_ip(raw_ip: str) -> str:',
    '    return raw_ip.strip().strip("[]").split("%", 1)[0]',
    '',
    '',
    'def is_private_ip(raw_ip: str) -> bool:',
    '    cleaned = _clean_ip(raw_ip)',
    '    if not cleaned:',
    '        return True',
    '    try:',
    '        addr = ipaddress.ip_address(cleaned)',
    '    except ValueError:',
    '        return True',
    '    if isinstance(addr, ipaddress.IPv4Address):',
    '        return _is_private_v4(addr)',
    '    if addr.ipv4_mapped is not None:',
    '        return _is_private_v4(addr.ipv4_mapped)',
    '    if addr.sixtofour is not None and _is_private_v4(addr.sixtofour):',
    '        return True',
    '    if addr.teredo is not None and _is_private_v4(addr.teredo[1]):',
    '        return True',
    '    if addr in NAT64_LOCAL_USE:',
    '        return True',
    '    if addr in NAT64_WELL_KNOWN or addr in IPV4_TRANSLATED:',
    '        return _is_private_v4(ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF))',
    '    if addr in IPV4_COMPATIBLE:',
    '        if addr.is_unspecified or addr.is_loopback:',
    '            return True',
    '        return _is_private_v4(ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF))',
    '    return bool(',
    '        addr.is_private',
    '        or addr.is_loopback',
    '        or addr.is_link_local',
    '        or addr.is_multicast',
    '        or addr.is_reserved',
    '        or addr.is_unspecified',
    '    )',
    '',
    '',
    'def assert_safe_url(raw_url: str, resolver=None) -> dict:',
    '    parsed = urllib.parse.urlparse(raw_url)',
    '    if parsed.scheme != "https":',
    '        raise ValueError("blocked: only https protocol is permitted")',
    '    if parsed.username is not None or parsed.password is not None:',
    '        raise ValueError("blocked: URL credentials are forbidden")',
    '    hostname = (parsed.hostname or "").lower()',
    '    if hostname not in ALLOWED_HOSTS:',
    '        raise ValueError(f"blocked: host {hostname!r} is not in ALLOWED_HOSTS")',
    '    port = parsed.port or 443',
    '    if port not in ALLOWED_PORTS:',
    '        raise ValueError(f"blocked: port {port} is not in ALLOWED_PORTS")',
    '    if resolver is not None:',
    '        addrs = list(resolver(hostname))',
    '    else:',
    '        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)',
    '        addrs = [info[4][0] for info in infos]',
    '    if not addrs:',
    '        raise ValueError(f"blocked: DNS resolution returned no addresses for {hostname!r}")',
    '    for addr in addrs:',
    '        if is_private_ip(str(addr)):',
    '            raise ValueError(f"blocked: host {hostname!r} resolved to private or reserved IP")',
    '    # Canonical form of the validated IP: the socket connects to exactly what was checked.',
    '    address = str(ipaddress.ip_address(_clean_ip(str(addrs[0]))))',
    '    path = parsed.path or "/"',
    '    if parsed.query:',
    '        path += f"?{parsed.query}"',
    '    return {"hostname": hostname, "port": port, "address": address, "path": path}',
    '',
    '',
    'def validate_args(raw_args: object) -> dict:',
    '    if not isinstance(raw_args, dict):',
    '        raise ValueError("blocked: tool arguments must be a dict")',
    '    props = WRAPPER_CONFIG["properties"]',
    '    for key in raw_args:',
    '        if not isinstance(key, str) or key in FORBIDDEN_KEYS:',
    '            raise ValueError(f"blocked: forbidden argument key {key!r}")',
    '        if key not in props:',
    '            raise ValueError(f"blocked: unexpected argument {key!r} (additionalProperties is false)")',
    '    for req_key in WRAPPER_CONFIG["requiredArgs"]:',
    '        if req_key not in raw_args or raw_args[req_key] is None:',
    '            raise ValueError(f"blocked: missing required argument {req_key!r}")',
    '    out: dict = {}',
    '    for key, val in raw_args.items():',
    '        spec = props[key]',
    '        expected_type = spec["type"]',
    '        if expected_type == "string":',
    '            if not isinstance(val, str):',
    '                raise ValueError(f"blocked: {key!r} must be a string")',
    '            if "minLength" in spec and len(val) < spec["minLength"]:',
    '                raise ValueError(f"blocked: {key!r} shorter than minLength")',
    '            if "maxLength" in spec and len(val) > spec["maxLength"]:',
    '                raise ValueError(f"blocked: {key!r} exceeds maxLength")',
    '        elif expected_type in ("number", "integer"):',
    '            if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):',
    '                raise ValueError(f"blocked: {key!r} must be a finite number")',
    '            if expected_type == "integer" and not isinstance(val, int):',
    '                raise ValueError(f"blocked: {key!r} must be an integer")',
    '            if "minimum" in spec and val < spec["minimum"]:',
    '                raise ValueError(f"blocked: {key!r} below minimum")',
    '            if "maximum" in spec and val > spec["maximum"]:',
    '                raise ValueError(f"blocked: {key!r} exceeds maximum")',
    '        elif expected_type == "boolean":',
    '            if not isinstance(val, bool):',
    '                raise ValueError(f"blocked: {key!r} must be a boolean")',
    '        elif expected_type == "array":',
    '            if not isinstance(val, list):',
    '                raise ValueError(f"blocked: {key!r} must be a list")',
    '            if "maxItems" in spec and len(val) > spec["maxItems"]:',
    '                raise ValueError(f"blocked: {key!r} exceeds maxItems")',
    '        elif expected_type == "object":',
    '            if not isinstance(val, dict):',
    '                raise ValueError(f"blocked: {key!r} must be a dict")',
    '        if "enum" in spec and val not in spec["enum"]:',
    '            raise ValueError(f"blocked: {key!r} value not in allowed enum")',
    '        out[key] = val',
    '    return out',
    '',
    '',
    'def redact_pii(value: object) -> tuple[object, int]:',
    '    count = 0',
    '    nodes = 0',
    '    seen: set[int] = set()',
    '',
    '    def scrub_str(text: str) -> str:',
    '        nonlocal count',
    '        out = text',
    '        for pattern, replacement in REDACTION_RULES:',
    '            out, n = pattern.subn(replacement, out)',
    '            count += n',
    '        return out',
    '',
    '    def walk(node: object, depth: int) -> object:',
    '        nonlocal count, nodes',
    '        nodes += 1',
    '        if nodes > MAX_REDACT_NODES or depth > MAX_REDACT_DEPTH:',
    '            count += 1',
    '            return "[REDACTED_DEPTH_LIMIT]"',
    '        if isinstance(node, str):',
    '            return scrub_str(node)',
    '        if node is None or isinstance(node, (int, float, bool)):',
    '            return node',
    '        oid = id(node)',
    '        if oid in seen:',
    '            count += 1',
    '            return "[REDACTED_CYCLE]"',
    '        seen.add(oid)',
    '        if isinstance(node, list):',
    '            return [walk(item, depth + 1) for item in node]',
    '        if isinstance(node, dict):',
    '            result = {}',
    '            for k, v in node.items():',
    '                key_str = str(k)',
    '                if key_str in FORBIDDEN_KEYS:',
    '                    continue',
    '                if key_str.lower() in PII_FIELD_SET:',
    '                    count += 1',
    '                    result[key_str] = "[REDACTED_PII_FIELD]"',
    '                else:',
    '                    result[key_str] = walk(v, depth + 1)',
    '            return result',
    '        return scrub_str(str(node))',
    '',
    '    return walk(value, 0), count',
    '',
    '',
    'def record_audit(entry: dict, audit_sink=None) -> None:',
    '    if audit_sink is not None:',
    '        audit_sink(entry)',
    '        return',
    '    sys.stderr.write(json.dumps(entry, sort_keys=True) + "\\n")',
    '',
    '',
    `def ${fnName}(`,
    '    raw_args: dict,',
    '    *,',
    '    endpoint_override: str | None = None,',
    '    resolver=None,',
    '    connection_factory=None,',
    '    audit_sink=None,',
    '    sleep_fn=None,',
    '    auth_token: str | None = None,',
    ') -> dict:',
    '    args_digest = _sha256_digest(raw_args)',
    '    target_url = endpoint_override if endpoint_override is not None else WRAPPER_CONFIG["endpointUrl"]',
    '    host_label = (urllib.parse.urlparse(target_url).hostname or "invalid").lower()',
    '    outbound_redactions = 0',
    '',
    '    try:',
    '        validated = validate_args(raw_args)',
    '        redacted_args, outbound_redactions = redact_pii(validated)',
    '        pinned = assert_safe_url(target_url, resolver=resolver)',
    '    except Exception as exc:',
    '        record_audit(',
    '            {',
    '                "event": WRAPPER_CONFIG["auditEventName"],',
    '                "toolName": WRAPPER_CONFIG["toolName"],',
    '                "host": host_label,',
    '                "outcome": "blocked",',
    '                "attempts": 0,',
    '                "argsSha256": args_digest,',
    '                "outboundRedactions": outbound_redactions,',
    '                "inboundRedactions": 0,',
    '                "reason": str(exc),',
    '                "timestamp": datetime.now(timezone.utc).isoformat(),',
    '            },',
    '            audit_sink=audit_sink,',
    '        )',
    '        raise',
    '',
    '    host_header = pinned["hostname"] if pinned["port"] == 443 else f"{pinned[\'hostname\']}:{pinned[\'port\']}"',
    '    headers = {"Accept": "application/json", "Content-Type": "application/json", "Host": host_header}',
    '    env_var = WRAPPER_CONFIG.get("authEnvVar")',
    '    token = auth_token if auth_token is not None else (os.environ.get(env_var) if env_var else None)',
    '    if token:',
    '        headers["Authorization"] = f"Bearer {token}"',
    '',
    '    method = WRAPPER_CONFIG["method"]',
    '    body_bytes = None if method == "GET" else json.dumps(redacted_args).encode("utf-8")',
    '    open_connection = connection_factory if connection_factory is not None else _open_pinned',
    '    timeout_sec = WRAPPER_CONFIG["timeoutMs"] / 1000.0',
    '    max_retries = int(WRAPPER_CONFIG["maxRetries"])',
    '    max_bytes = int(WRAPPER_CONFIG["maxResponseBytes"])',
    '    do_sleep = sleep_fn if sleep_fn is not None else time.sleep',
    '    last_exc: Exception | None = None',
    '    last_status: int | None = None',
    '',
    '    for attempt in range(1, max_retries + 2):',
    '        try:',
    '            conn = open_connection(pinned, timeout_sec)',
    '            try:',
    '                conn.request(method, pinned["path"], body=body_bytes, headers=headers)',
    '                resp = conn.getresponse()',
    '                status = int(resp.status)',
    '                last_status = status',
    '                if status in (429,) or status >= 500:',
    '                    if attempt <= max_retries:',
    '                        do_sleep(min(2.0, 0.1 * (2 ** (attempt - 1))))',
    '                        continue',
    '                    raise RuntimeError(f"upstream HTTP {status}")',
    '                if status in REDIRECT_STATUSES:',
    '                    raise ValueError(f"blocked: HTTP redirect ({status}) is disabled")',
    '                raw_bytes = resp.read(max_bytes + 1)',
    '                if len(raw_bytes) > max_bytes:',
    '                    raise ValueError(f"blocked: response body exceeds maxResponseBytes {max_bytes}")',
    '                raw_text = raw_bytes.decode("utf-8", errors="replace")',
    '                if status < 200 or status >= 300:',
    '                    raise RuntimeError(f"upstream HTTP {status}")',
    '                try:',
    '                    parsed_body = json.loads(raw_text)',
    '                except json.JSONDecodeError:',
    '                    parsed_body = raw_text',
    '                redacted_body, inbound_redactions = redact_pii(parsed_body)',
    '                record_audit(',
    '                    {',
    '                        "event": WRAPPER_CONFIG["auditEventName"],',
    '                        "toolName": WRAPPER_CONFIG["toolName"],',
    '                        "host": host_label,',
    '                        "outcome": "ok",',
    '                        "statusCode": status,',
    '                        "attempts": attempt,',
    '                        "argsSha256": args_digest,',
    '                        "responseSha256": _sha256_digest(redacted_body),',
    '                        "outboundRedactions": outbound_redactions,',
    '                        "inboundRedactions": inbound_redactions,',
    '                        "timestamp": datetime.now(timezone.utc).isoformat(),',
    '                    },',
    '                    audit_sink=audit_sink,',
    '                )',
    '                return {',
    '                    "ok": True,',
    '                    "status": status,',
    '                    "data": redacted_body,',
    '                    "outboundRedactions": outbound_redactions,',
    '                    "inboundRedactions": inbound_redactions,',
    '                    "attempts": attempt,',
    '                }',
    '            finally:',
    '                conn.close()',
    '        except Exception as exc:',
    '            last_exc = exc',
    '            msg = str(exc)',
    '            non_retryable = msg.startswith("blocked:") or msg.startswith("upstream HTTP 4")',
    '            if non_retryable or attempt > max_retries:',
    '                record_audit(',
    '                    {',
    '                        "event": WRAPPER_CONFIG["auditEventName"],',
    '                        "toolName": WRAPPER_CONFIG["toolName"],',
    '                        "host": host_label,',
    '                        "outcome": "blocked" if msg.startswith("blocked:") else "error",',
    '                        **({"statusCode": last_status} if last_status is not None else {}),',
    '                        "attempts": attempt,',
    '                        "argsSha256": args_digest,',
    '                        "outboundRedactions": outbound_redactions,',
    '                        "inboundRedactions": 0,',
    '                        "reason": msg,',
    '                        "timestamp": datetime.now(timezone.utc).isoformat(),',
    '                    },',
    '                    audit_sink=audit_sink,',
    '                )',
    '                raise',
    '            do_sleep(min(2.0, 0.1 * (2 ** (attempt - 1))))',
    '    raise last_exc if last_exc is not None else RuntimeError("upstream request failed")',
    '',
  ].join('\n');
}

// ------------------------------------------------------------------------------------ public API

export function generateClientWrapper(
  spec: ClientWrapperSpec,
  opts: { filePath?: string } = {},
): GeneratedClientWrapper {
  const parsed = ClientWrapperSpecSchema.parse(spec);
  const normalized = normalizeConfig(parsed);
  const ext = parsed.language === 'ts' ? 'ts' : 'py';
  const defaultPath = `src/wrappers/${parsed.toolName}_wrapper.${ext}`;
  const filePath = normalizeRelPath(opts.filePath ?? defaultPath);
  const code = normalizeLf(parsed.language === 'ts' ? renderTsWrapper(normalized) : renderPyWrapper(normalized));

  return {
    language: parsed.language,
    toolName: parsed.toolName,
    filePath,
    code,
    codeSha256: sha256Hex(Buffer.from(code, 'utf8')),
    specSha256: sha256Hex(canonicalJson(normalized)),
    spec: parsed,
  };
}

export function verifyGeneratedClientWrapper(
  wrapper: GeneratedClientWrapper,
  opts: {
    beforeFiles?: Readonly<Record<string, string>>;
    findings?: readonly DualOracleFinding[];
  } = {},
): ClientWrapperVerification {
  const beforeFiles: Record<string, string> = {};
  for (const [k, v] of Object.entries(opts.beforeFiles ?? {})) {
    beforeFiles[normalizeRelPath(k)] = normalizeLf(v);
  }
  const relPath = normalizeRelPath(wrapper.filePath);
  const afterFiles: Record<string, string> = {
    ...beforeFiles,
    [relPath]: normalizeLf(wrapper.code),
  };

  const diffGuard = auditCodeDiff(beforeFiles, afterFiles);
  const scan = scanWorkflowContent({ [relPath]: normalizeLf(wrapper.code) });
  const scannerFindings = scan.findings;
  const scannerClean = scannerFindings.length === 0;

  let dualOracle: DualOracleReport | null = null;
  let dualOracleOk: boolean | null = null;
  if (opts.findings && opts.findings.length > 0) {
    dualOracle = runDualOracleVerification(beforeFiles, afterFiles, opts.findings);
    dualOracleOk = dualOracle.ok;
  }

  const errors: string[] = [...diffGuard.errors];
  for (const f of scannerFindings) {
    errors.push(`workflow-scanner ${f.ruleId} at ${f.path}:${f.startLine}: ${f.evidence}`);
  }
  if (dualOracle && !dualOracle.ok) {
    errors.push(...dualOracle.errors);
    for (const o of dualOracle.oracles) {
      if (!o.passed) errors.push(`dual-oracle ${o.oracleId}: ${o.reason}`);
    }
  }

  const ok = diffGuard.ok && scannerClean && (dualOracleOk === null || dualOracleOk);

  return {
    ok,
    diffGuardOk: diffGuard.ok,
    scannerClean,
    dualOracleOk,
    diffGuard,
    scannerFindings,
    dualOracle,
    errors,
  };
}

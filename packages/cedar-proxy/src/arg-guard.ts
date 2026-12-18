/**
 * Runtime MCP argument schema validation and deterministic payload guard.
 *
 * Enforces strict JSON Schema checks (with ReDoS-safe pattern compilation),
 * prototype-pollution & DoS depth/node/size caps, and single-pass leaf checks for
 * SSRF (including decimal/hex/octal/shorthand IPv4, IPv4-mapped/compat/NAT64 IPv6,
 * backslash authority, and non-HTTPS schemes), path traversal & credential stems
 * (multi-pass percent decoding + NFKC confusable folding + NUL rejection), and
 * shell metacharacters unless explicitly allowlisted.
 */
import { readFileSync } from 'node:fs';
import { canonicalJson, sha256Hex } from '@arx-sec/ir';

export interface JsonSchemaObject {
  type?: string | readonly string[];
  required?: readonly string[];
  properties?: Readonly<Record<string, JsonSchemaObject>>;
  additionalProperties?: boolean | JsonSchemaObject;
  items?: JsonSchemaObject | readonly JsonSchemaObject[];
  enum?: readonly unknown[];
  pattern?: string;
  minimum?: number;
  maximum?: number;
  minLength?: number;
  maxLength?: number;
  maxItems?: number;
  maxProperties?: number;
  description?: string;
  title?: string;
  default?: unknown;
  [key: string]: unknown;
}

export type ArgGuardViolationKind =
  | 'unknown-tool'
  | 'schema-type'
  | 'schema-required'
  | 'schema-additional-property'
  | 'schema-enum'
  | 'schema-pattern'
  | 'schema-invalid-regex'
  | 'schema-range'
  | 'schema-length'
  | 'schema-items'
  | 'schema-properties'
  | 'schema-hash-mismatch'
  | 'prototype-pollution'
  | 'limit-exceeded'
  | 'ssrf-non-https'
  | 'ssrf-private-ip'
  | 'ssrf-special-host'
  | 'ssrf-domain-not-allowed'
  | 'malformed-url'
  | 'path-traversal'
  | 'credential-path'
  | 'shell-metachar';

export interface ArgGuardViolation {
  kind: ArgGuardViolationKind;
  path: string;
  message: string;
}

export interface PinnedToolEntryLike {
  inputSchemaSha256?: string;
  inputSchema?: JsonSchemaObject;
  descriptionSha256?: string;
  annotationsSha256?: string;
  annotations?: Record<string, unknown>;
}

export interface PinnedServerEntryLike {
  tools: Readonly<Record<string, PinnedToolEntryLike>>;
  [key: string]: unknown;
}

export interface McpPinLockLike {
  lockVersion?: string;
  createdAt?: string;
  servers: Readonly<Record<string, PinnedServerEntryLike>>;
}

export interface LoadedMcpLockSchemas {
  schemas: Map<string, JsonSchemaObject>;
  schemaHashes: Map<string, string>;
}

export interface ArgGuardOptions {
  toolSchemas?: ReadonlyMap<string, JsonSchemaObject> | Readonly<Record<string, JsonSchemaObject>>;
  pinnedSchemaHashes?: ReadonlyMap<string, string> | Readonly<Record<string, string>>;
  lock?: McpPinLockLike;
  serverSlug?: string;
  /** Deny calls to tools without a registered schema (default false). */
  requireSchema?: boolean;
  /** Alias for `requireSchema`. */
  strictUnknownTools?: boolean;
  /** Optional HTTPS domain allowlist. */
  allowedDomains?: Iterable<string>;
  /** Allow shell metacharacters globally (default false). */
  allowShellMetachars?: boolean;
  /** Tool names explicitly allowed to carry shell metacharacters. */
  allowedShellTools?: Iterable<string>;
  /** Field paths (e.g. `command`, `$.command`, or `run.command`) allowed to carry shell metacharacters. */
  allowedShellFields?: Iterable<string>;
  /** Maximum object/array nesting depth (default 16). */
  maxDepth?: number;
  /** Maximum total JSON nodes inspected (default 1024). */
  maxNodes?: number;
  /** Maximum UTF-8 byte length of any string leaf (default 65536). */
  maxStringBytes?: number;
  /** Enable SSRF / path traversal / shell metacharacter leaf inspection (default true). */
  inspectPayloads?: boolean;
}

export interface ArgGuardResult {
  ok: boolean;
  violations: ArgGuardViolation[];
}

export interface ToolsListHydrationResult {
  ok: boolean;
  hydrated: string[];
  mismatches: { toolName: string; expected: string; actual: string }[];
  /** Pinned tools absent from `tools/list` (sorted), empty when every pinned tool was seen. */
  missingPinnedTools: string[];
}

const DEFAULT_MAX_DEPTH = 16;
const DEFAULT_MAX_NODES = 1024;
const DEFAULT_MAX_STRING_BYTES = 65536;
const MAX_PATTERN_LENGTH = 512;
const MAX_PATTERN_INPUT_LENGTH = 8192;
const MAX_REGEX_CACHE_ENTRIES = 512;

const POLLUTION_KEYS = ['__proto__', 'constructor', 'prototype'] as const;

const regexCache = new Map<string, RegExp | null>();

/**
 * Loads tool schemas and/or pinned `inputSchemaSha256` hashes from an `arx.mcp.lock.json`
 * file path or parsed lock object. Supports both hash-only v0.1.0 lockfiles and lockfiles
 * that embed `inputSchema` directly (verifying the hash when both are present).
 */
export function loadSchemasFromMcpLock(
  lockOrPath: string | McpPinLockLike,
  serverSlug?: string,
): LoadedMcpLockSchemas {
  const raw: unknown = typeof lockOrPath === 'string' ? JSON.parse(readFileSync(lockOrPath, 'utf8')) : lockOrPath;
  if (!isPlainObject(raw) || !isPlainObject(raw.servers)) {
    throw new TypeError('Invalid MCP lockfile: expected an object with a "servers" record');
  }
  const servers = raw.servers as Record<string, unknown>;
  const schemas = new Map<string, JsonSchemaObject>();
  const schemaHashes = new Map<string, string>();

  const slugs = serverSlug !== undefined ? [serverSlug] : Object.keys(servers);
  for (const slug of slugs) {
    const server = servers[slug];
    if (!isPlainObject(server) || !isPlainObject(server.tools)) continue;
    const tools = server.tools as Record<string, unknown>;
    for (const toolName of Object.keys(tools)) {
      const entry = tools[toolName];
      if (!isPlainObject(entry)) continue;
      const hash = typeof entry.inputSchemaSha256 === 'string' && entry.inputSchemaSha256 !== ''
        ? entry.inputSchemaSha256.toLowerCase()
        : undefined;
      if (hash !== undefined) schemaHashes.set(toolName, hash);
      if (isPlainObject(entry.inputSchema)) {
        const schema = entry.inputSchema as JsonSchemaObject;
        if (hash !== undefined) {
          const actual = sha256Hex(canonicalJson(schema));
          if (actual !== hash) {
            throw new Error(
              `MCP lockfile schema hash mismatch for "${slug}/${toolName}": expected ${hash}, got ${actual}`,
            );
          }
        }
        schemas.set(toolName, schema);
      }
    }
  }
  return { schemas, schemaHashes };
}

/**
 * Validates `args` against a JSON Schema subset with ReDoS-safe `pattern` evaluation,
 * prototype-pollution blocking, and depth/node/string caps.
 */
export function validateArgsAgainstSchema(
  args: unknown,
  schema: JsonSchemaObject,
  opts: Pick<ArgGuardOptions, 'maxDepth' | 'maxNodes' | 'maxStringBytes'> = {},
): ArgGuardResult {
  const violations: ArgGuardViolation[] = [];
  const state: TraversalState = {
    nodes: 0,
    maxDepth: opts.maxDepth ?? DEFAULT_MAX_DEPTH,
    maxNodes: opts.maxNodes ?? DEFAULT_MAX_NODES,
    maxStringBytes: opts.maxStringBytes ?? DEFAULT_MAX_STRING_BYTES,
    limitHit: false,
  };
  validateNode(args, schema, '$', 0, state, violations);
  return { ok: violations.length === 0, violations };
}

/**
 * Inspects tool arguments in a single bounded pass for prototype pollution, resource limits,
 * and SSRF / path-traversal / credential-path / shell-metacharacter payloads across all
 * string leaves (plus optional schema validation when `schema` is provided).
 */
export function inspectToolArguments(
  toolName: string,
  args: unknown,
  opts: ArgGuardOptions & { schema?: JsonSchemaObject } = {},
): ArgGuardResult {
  const violations: ArgGuardViolation[] = [];
  const maxDepth = opts.maxDepth ?? DEFAULT_MAX_DEPTH;
  const maxNodes = opts.maxNodes ?? DEFAULT_MAX_NODES;
  const maxStringBytes = opts.maxStringBytes ?? DEFAULT_MAX_STRING_BYTES;

  const allowedDomains = normalizeAllowedDomains(opts.allowedDomains);
  const allowShell =
    opts.allowShellMetachars === true ||
    hasInIterable(opts.allowedShellTools, toolName);
  const allowedShellFields = new Set<string>(opts.allowedShellFields ?? []);
  const inspectPayloads = opts.inspectPayloads ?? true;

  const state: TraversalState = {
    nodes: 0,
    maxDepth,
    maxNodes,
    maxStringBytes,
    limitHit: false,
  };

  if (opts.schema !== undefined) {
    validateAndInspectNode(
      args,
      opts.schema,
      '$',
      0,
      state,
      violations,
      toolName,
      inspectPayloads,
      allowedDomains,
      allowShell,
      allowedShellFields,
    );
  } else {
    inspectOnlyNode(
      args,
      '$',
      0,
      state,
      violations,
      toolName,
      inspectPayloads,
      allowedDomains,
      allowShell,
      allowedShellFields,
    );
  }

  return { ok: violations.length === 0, violations };
}

export class McpArgGuard {
  private readonly toolSchemas = new Map<string, JsonSchemaObject>();
  private readonly pinnedSchemaHashes = new Map<string, string>();
  private readonly requireSchema: boolean;
  private readonly allowedDomains: ReadonlySet<string> | undefined;
  private readonly allowShellMetachars: boolean;
  private readonly allowedShellTools: ReadonlySet<string>;
  private readonly allowedShellFields: ReadonlySet<string>;
  private readonly maxDepth: number;
  private readonly maxNodes: number;
  private readonly maxStringBytes: number;
  private readonly inspectPayloads: boolean;

  constructor(opts: ArgGuardOptions = {}) {
    if (opts.lock !== undefined) {
      const loaded = loadSchemasFromMcpLock(opts.lock, opts.serverSlug);
      for (const [k, v] of loaded.schemas) this.toolSchemas.set(k, v);
      for (const [k, v] of loaded.schemaHashes) this.pinnedSchemaHashes.set(k, v);
    }
    if (opts.toolSchemas !== undefined) {
      if (opts.toolSchemas instanceof Map) {
        for (const [k, v] of opts.toolSchemas) this.toolSchemas.set(k, v);
      } else {
        for (const k of Object.keys(opts.toolSchemas)) {
          const schema = (opts.toolSchemas as Record<string, JsonSchemaObject>)[k];
          if (schema !== undefined) this.toolSchemas.set(k, schema);
        }
      }
    }
    if (opts.pinnedSchemaHashes !== undefined) {
      if (opts.pinnedSchemaHashes instanceof Map) {
        for (const [k, v] of opts.pinnedSchemaHashes) this.pinnedSchemaHashes.set(k, v.toLowerCase());
      } else {
        for (const k of Object.keys(opts.pinnedSchemaHashes)) {
          const hash = (opts.pinnedSchemaHashes as Record<string, string>)[k];
          if (hash !== undefined) this.pinnedSchemaHashes.set(k, hash.toLowerCase());
        }
      }
    }
    this.requireSchema = opts.requireSchema ?? opts.strictUnknownTools ?? false;
    this.allowedDomains = normalizeAllowedDomains(opts.allowedDomains);
    this.allowShellMetachars = opts.allowShellMetachars ?? false;
    this.allowedShellTools = new Set(opts.allowedShellTools ?? []);
    this.allowedShellFields = new Set(opts.allowedShellFields ?? []);
    this.maxDepth = opts.maxDepth ?? DEFAULT_MAX_DEPTH;
    this.maxNodes = opts.maxNodes ?? DEFAULT_MAX_NODES;
    this.maxStringBytes = opts.maxStringBytes ?? DEFAULT_MAX_STRING_BYTES;
    this.inspectPayloads = opts.inspectPayloads ?? true;
  }

  registerSchema(toolName: string, schema: JsonSchemaObject): void {
    this.toolSchemas.set(toolName, schema);
  }

  getSchema(toolName: string): JsonSchemaObject | undefined {
    return this.toolSchemas.get(toolName);
  }

  /**
   * Verifies live MCP `tools/list` schemas against pinned `inputSchemaSha256` hashes
   * and hydrates verified schemas into the runtime schema map. Fails closed on any hash mismatch.
   * Hydration is atomic: schemas are staged and committed only when the whole list verifies
   * (no malformed entry, no conflicting duplicate, no missing pinned tool).
   */
  verifyAndHydrateToolsList(tools: readonly unknown[]): ToolsListHydrationResult {
    if (!Array.isArray(tools)) {
      return { ok: false, hydrated: [], mismatches: [], missingPinnedTools: [...this.pinnedSchemaHashes.keys()].sort() };
    }

    const stagedSchemas = new Map<string, JsonSchemaObject>();
    const stagedHydrated: string[] = [];
    const mismatches: { toolName: string; expected: string; actual: string }[] = [];
    const seenPinned = new Set<string>();
    const seenTools = new Set<string>();
    let malformed = false;

    for (const item of tools) {
      if (!isPlainObject(item) || typeof item.name !== 'string' || item.name === '') {
        malformed = true;
        continue;
      }
      const toolName = item.name;
      const expected = this.pinnedSchemaHashes.get(toolName);
      if (expected !== undefined) seenPinned.add(toolName);
      const rawSchema = isPlainObject(item.inputSchema) ? (item.inputSchema as JsonSchemaObject) : {};
      const canonical = canonicalJson(rawSchema);
      const actual = sha256Hex(canonical);

      if (expected !== undefined && actual !== expected) {
        mismatches.push({ toolName, expected, actual });
        continue;
      }
      const isDuplicate = seenTools.has(toolName);
      seenTools.add(toolName);
      if (isDuplicate) {
        // A repeated tool must repeat the schema already staged for it exactly.
        const staged = stagedSchemas.get(toolName);
        if (staged !== undefined && canonicalJson(staged) !== canonical) {
          mismatches.push({ toolName, expected: sha256Hex(canonicalJson(staged)), actual });
        }
        continue;
      }

      if (expected !== undefined) {
        stagedSchemas.set(toolName, rawSchema);
        stagedHydrated.push(toolName);
      } else if (this.pinnedSchemaHashes.size === 0 && !this.requireSchema && isPlainObject(item.inputSchema)) {
        // When no pin hashes are configured and strict schema mode is off, do not overwrite explicit schemas.
        if (!this.toolSchemas.has(toolName)) {
          stagedSchemas.set(toolName, rawSchema);
          stagedHydrated.push(toolName);
        }
      }
    }

    const missingPinnedTools = [...this.pinnedSchemaHashes.keys()].filter((name) => !seenPinned.has(name)).sort();
    if (malformed || mismatches.length > 0 || missingPinnedTools.length > 0) {
      return { ok: false, hydrated: [], mismatches, missingPinnedTools };
    }
    for (const [toolName, schema] of stagedSchemas) this.toolSchemas.set(toolName, schema);
    return { ok: true, hydrated: stagedHydrated, mismatches: [], missingPinnedTools: [] };
  }

  validate(toolName: string, args: unknown): ArgGuardResult {
    const schema = this.toolSchemas.get(toolName);
    if (schema === undefined && this.requireSchema) {
      return {
        ok: false,
        violations: [
          {
            kind: 'unknown-tool',
            path: '$',
            message: `tool "${toolName}" has no registered or verified input schema`,
          },
        ],
      };
    }

    const violations: ArgGuardViolation[] = [];
    const state: TraversalState = {
      nodes: 0,
      maxDepth: this.maxDepth,
      maxNodes: this.maxNodes,
      maxStringBytes: this.maxStringBytes,
      limitHit: false,
    };
    const allowShell = this.allowShellMetachars || this.allowedShellTools.has(toolName);

    if (schema !== undefined) {
      validateAndInspectNode(
        args,
        schema,
        '$',
        0,
        state,
        violations,
        toolName,
        this.inspectPayloads,
        this.allowedDomains,
        allowShell,
        this.allowedShellFields,
      );
    } else {
      inspectOnlyNode(
        args,
        '$',
        0,
        state,
        violations,
        toolName,
        this.inspectPayloads,
        this.allowedDomains,
        allowShell,
        this.allowedShellFields,
      );
    }

    return { ok: violations.length === 0, violations };
  }

  check(toolName: string, args: unknown): ArgGuardResult {
    return this.validate(toolName, args);
  }
}

// ---------------------------------------------------------------------------
// Traversal & JSON Schema validation
// ---------------------------------------------------------------------------

interface TraversalState {
  nodes: number;
  maxDepth: number;
  maxNodes: number;
  maxStringBytes: number;
  limitHit: boolean;
}

function checkBounds(
  depth: number,
  path: string,
  state: TraversalState,
  violations: ArgGuardViolation[],
): boolean {
  if (state.limitHit) return false;
  if (depth > state.maxDepth) {
    state.limitHit = true;
    violations.push({
      kind: 'limit-exceeded',
      path,
      message: `argument nesting depth exceeded maxDepth (${state.maxDepth})`,
    });
    return false;
  }
  state.nodes += 1;
  if (state.nodes > state.maxNodes) {
    state.limitHit = true;
    violations.push({
      kind: 'limit-exceeded',
      path,
      message: `argument node count exceeded maxNodes (${state.maxNodes})`,
    });
    return false;
  }
  return true;
}

function checkPrototypePollution(
  obj: Record<string, unknown>,
  path: string,
  violations: ArgGuardViolation[],
): boolean {
  let polluted = false;
  for (const key of POLLUTION_KEYS) {
    if (Object.prototype.hasOwnProperty.call(obj, key)) {
      polluted = true;
      violations.push({
        kind: 'prototype-pollution',
        path: `${path}.${key}`,
        message: `forbidden prototype-pollution key "${key}"`,
      });
    }
  }
  return polluted;
}

function checkStringSize(
  value: string,
  path: string,
  maxStringBytes: number,
  violations: ArgGuardViolation[],
): boolean {
  // Fast path: UTF-8 encodes each UTF-16 code unit in at most 3 bytes (surrogate pairs: 4 bytes for 2 units).
  if (value.length * 3 <= maxStringBytes) return true;
  const bytes = value.length > maxStringBytes ? value.length : Buffer.byteLength(value, 'utf8');
  if (bytes > maxStringBytes) {
    violations.push({
      kind: 'limit-exceeded',
      path,
      message: `string byte length exceeded maxStringBytes (${maxStringBytes})`,
    });
    return false;
  }
  return true;
}

function validateNode(
  value: unknown,
  schema: JsonSchemaObject,
  path: string,
  depth: number,
  state: TraversalState,
  violations: ArgGuardViolation[],
): void {
  if (!checkBounds(depth, path, state, violations)) return;
  applySchemaChecks(value, schema, path, state, violations);

  if (Array.isArray(value)) {
    const itemSchema = schema.items;
    for (let i = 0; i < value.length; i++) {
      if (state.limitHit) return;
      const subSchema = Array.isArray(itemSchema)
        ? (itemSchema[i] as JsonSchemaObject | undefined)
        : isPlainObject(itemSchema)
          ? (itemSchema as JsonSchemaObject)
          : undefined;
      if (subSchema !== undefined) {
        validateNode(value[i], subSchema, `${path}[${i}]`, depth + 1, state, violations);
      } else {
        checkUnvalidatedBounds(value[i], `${path}[${i}]`, depth + 1, state, violations);
      }
    }
  } else if (isPlainObject(value)) {
    checkPrototypePollution(value, path, violations);
    const props = isPlainObject(schema.properties) ? (schema.properties as Record<string, JsonSchemaObject>) : undefined;
    const addProps = schema.additionalProperties;
    const keys = Object.keys(value);
    for (const key of keys) {
      if (state.limitHit) return;
      if (isPollutionKey(key)) continue;
      const childPath = `${path}.${key}`;
      const propSchema = props !== undefined && Object.prototype.hasOwnProperty.call(props, key) ? props[key] : undefined;
      if (propSchema !== undefined) {
        validateNode(value[key], propSchema, childPath, depth + 1, state, violations);
      } else if (addProps === false) {
        violations.push({
          kind: 'schema-additional-property',
          path: childPath,
          message: `unexpected property "${key}" (additionalProperties is false)`,
        });
      } else if (isPlainObject(addProps)) {
        validateNode(value[key], addProps as JsonSchemaObject, childPath, depth + 1, state, violations);
      } else {
        checkUnvalidatedBounds(value[key], childPath, depth + 1, state, violations);
      }
    }
  }
}

function checkUnvalidatedBounds(
  value: unknown,
  path: string,
  depth: number,
  state: TraversalState,
  violations: ArgGuardViolation[],
): void {
  if (!checkBounds(depth, path, state, violations)) return;
  if (typeof value === 'string') {
    checkStringSize(value, path, state.maxStringBytes, violations);
  } else if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      if (state.limitHit) return;
      checkUnvalidatedBounds(value[i], `${path}[${i}]`, depth + 1, state, violations);
    }
  } else if (isPlainObject(value)) {
    checkPrototypePollution(value, path, violations);
    for (const key of Object.keys(value)) {
      if (state.limitHit) return;
      if (isPollutionKey(key)) continue;
      checkUnvalidatedBounds(value[key], `${path}.${key}`, depth + 1, state, violations);
    }
  }
}

function validateAndInspectNode(
  value: unknown,
  schema: JsonSchemaObject,
  path: string,
  depth: number,
  state: TraversalState,
  violations: ArgGuardViolation[],
  toolName: string,
  inspectPayloads: boolean,
  allowedDomains: ReadonlySet<string> | undefined,
  allowShell: boolean,
  allowedShellFields: ReadonlySet<string>,
): void {
  if (!checkBounds(depth, path, state, violations)) return;
  applySchemaChecks(value, schema, path, state, violations);

  if (typeof value === 'string') {
    if (inspectPayloads && !state.limitHit) {
      inspectStringLeaf(value, path, toolName, allowedDomains, allowShell, allowedShellFields, violations);
    }
    return;
  }

  if (Array.isArray(value)) {
    const itemSchema = schema.items;
    for (let i = 0; i < value.length; i++) {
      if (state.limitHit) return;
      const subSchema = Array.isArray(itemSchema)
        ? (itemSchema[i] as JsonSchemaObject | undefined)
        : isPlainObject(itemSchema)
          ? (itemSchema as JsonSchemaObject)
          : undefined;
      if (subSchema !== undefined) {
        validateAndInspectNode(
          value[i],
          subSchema,
          `${path}[${i}]`,
          depth + 1,
          state,
          violations,
          toolName,
          inspectPayloads,
          allowedDomains,
          allowShell,
          allowedShellFields,
        );
      } else {
        inspectOnlyNode(
          value[i],
          `${path}[${i}]`,
          depth + 1,
          state,
          violations,
          toolName,
          inspectPayloads,
          allowedDomains,
          allowShell,
          allowedShellFields,
        );
      }
    }
  } else if (isPlainObject(value)) {
    checkPrototypePollution(value, path, violations);
    const props = isPlainObject(schema.properties) ? (schema.properties as Record<string, JsonSchemaObject>) : undefined;
    const addProps = schema.additionalProperties;
    for (const key of Object.keys(value)) {
      if (state.limitHit) return;
      if (isPollutionKey(key)) continue;
      const childPath = `${path}.${key}`;
      const propSchema = props !== undefined && Object.prototype.hasOwnProperty.call(props, key) ? props[key] : undefined;
      if (propSchema !== undefined) {
        validateAndInspectNode(
          value[key],
          propSchema,
          childPath,
          depth + 1,
          state,
          violations,
          toolName,
          inspectPayloads,
          allowedDomains,
          allowShell,
          allowedShellFields,
        );
      } else if (addProps === false) {
        violations.push({
          kind: 'schema-additional-property',
          path: childPath,
          message: `unexpected property "${key}" (additionalProperties is false)`,
        });
      } else if (isPlainObject(addProps)) {
        validateAndInspectNode(
          value[key],
          addProps as JsonSchemaObject,
          childPath,
          depth + 1,
          state,
          violations,
          toolName,
          inspectPayloads,
          allowedDomains,
          allowShell,
          allowedShellFields,
        );
      } else {
        inspectOnlyNode(
          value[key],
          childPath,
          depth + 1,
          state,
          violations,
          toolName,
          inspectPayloads,
          allowedDomains,
          allowShell,
          allowedShellFields,
        );
      }
    }
  }
}

function inspectOnlyNode(
  value: unknown,
  path: string,
  depth: number,
  state: TraversalState,
  violations: ArgGuardViolation[],
  toolName: string,
  inspectPayloads: boolean,
  allowedDomains: ReadonlySet<string> | undefined,
  allowShell: boolean,
  allowedShellFields: ReadonlySet<string>,
): void {
  if (!checkBounds(depth, path, state, violations)) return;
  if (typeof value === 'string') {
    if (!checkStringSize(value, path, state.maxStringBytes, violations)) return;
    if (inspectPayloads) {
      inspectStringLeaf(value, path, toolName, allowedDomains, allowShell, allowedShellFields, violations);
    }
  } else if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      if (state.limitHit) return;
      inspectOnlyNode(
        value[i],
        `${path}[${i}]`,
        depth + 1,
        state,
        violations,
        toolName,
        inspectPayloads,
        allowedDomains,
        allowShell,
        allowedShellFields,
      );
    }
  } else if (isPlainObject(value)) {
    checkPrototypePollution(value, path, violations);
    for (const key of Object.keys(value)) {
      if (state.limitHit) return;
      if (isPollutionKey(key)) continue;
      inspectOnlyNode(
        value[key],
        `${path}.${key}`,
        depth + 1,
        state,
        violations,
        toolName,
        inspectPayloads,
        allowedDomains,
        allowShell,
        allowedShellFields,
      );
    }
  }
}

function applySchemaChecks(
  value: unknown,
  schema: JsonSchemaObject,
  path: string,
  state: TraversalState,
  violations: ArgGuardViolation[],
): void {
  if (schema.type !== undefined) {
    const allowedTypes = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!allowedTypes.some((t) => matchesJsonType(value, t))) {
      violations.push({
        kind: 'schema-type',
        path,
        message: `expected type ${allowedTypes.join(' | ')}, got ${jsonTypeOf(value)}`,
      });
      return;
    }
  }

  if (Array.isArray(schema.enum)) {
    const matched = schema.enum.some((allowed) => deepEqualJson(value, allowed));
    if (!matched) {
      violations.push({
        kind: 'schema-enum',
        path,
        message: `value is not in allowed enum`,
      });
    }
  }

  if (typeof value === 'string') {
    if (!checkStringSize(value, path, state.maxStringBytes, violations)) return;
    if (typeof schema.minLength === 'number' && value.length < schema.minLength) {
      violations.push({
        kind: 'schema-length',
        path,
        message: `string length ${value.length} is below minLength (${schema.minLength})`,
      });
    }
    if (typeof schema.maxLength === 'number' && value.length > schema.maxLength) {
      violations.push({
        kind: 'schema-length',
        path,
        message: `string length ${value.length} exceeds maxLength (${schema.maxLength})`,
      });
    }
    if (typeof schema.pattern === 'string') {
      const compiled = compileSafePattern(schema.pattern);
      if (compiled === null) {
        violations.push({
          kind: 'schema-invalid-regex',
          path,
          message: `schema pattern rejected as invalid or ReDoS-unsafe`,
        });
      } else if (value.length > MAX_PATTERN_INPUT_LENGTH) {
        violations.push({
          kind: 'limit-exceeded',
          path,
          message: `string length ${value.length} exceeds pattern evaluation cap (${MAX_PATTERN_INPUT_LENGTH})`,
        });
      } else if (!compiled.test(value)) {
        violations.push({
          kind: 'schema-pattern',
          path,
          message: `string does not match schema pattern`,
        });
      }
    }
  } else if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      violations.push({ kind: 'schema-type', path, message: `number must be finite` });
      return;
    }
    if (typeof schema.minimum === 'number' && value < schema.minimum) {
      violations.push({
        kind: 'schema-range',
        path,
        message: `number ${value} is below minimum (${schema.minimum})`,
      });
    }
    if (typeof schema.maximum === 'number' && value > schema.maximum) {
      violations.push({
        kind: 'schema-range',
        path,
        message: `number ${value} exceeds maximum (${schema.maximum})`,
      });
    }
  } else if (Array.isArray(value)) {
    if (typeof schema.maxItems === 'number' && value.length > schema.maxItems) {
      violations.push({
        kind: 'schema-items',
        path,
        message: `array length ${value.length} exceeds maxItems (${schema.maxItems})`,
      });
    }
  } else if (isPlainObject(value)) {
    const keys = Object.keys(value);
    if (typeof schema.maxProperties === 'number' && keys.length > schema.maxProperties) {
      violations.push({
        kind: 'schema-properties',
        path,
        message: `object property count ${keys.length} exceeds maxProperties (${schema.maxProperties})`,
      });
    }
    if (Array.isArray(schema.required)) {
      for (const reqKey of schema.required) {
        if (!Object.prototype.hasOwnProperty.call(value, reqKey) || value[reqKey] === undefined) {
          violations.push({
            kind: 'schema-required',
            path: `${path}.${reqKey}`,
            message: `missing required property "${reqKey}"`,
          });
        }
      }
    }
  }
}

/**
 * Compiles a JSON Schema `pattern` with fail-closed ReDoS screening:
 * - length <= 512
 * - rejects backreferences (`\1`..`\9`)
 * - rejects nested quantifiers (`(a+)+`, `(.*)*`, `(\w+)+`, `([a-z]+){2,}`, etc.)
 * - rejects consecutive quantifiers (`a++`, `a**`, `a+*`)
 * - rejects quantified groups containing alternations (`(a|ab)+`, `(a|a)+`)
 */
function compileSafePattern(pattern: string): RegExp | null {
  const cached = regexCache.get(pattern);
  if (cached !== undefined) return cached;

  const compiled = isSafeRegexPattern(pattern) ? tryCompileRegex(pattern) : null;
  if (regexCache.size >= MAX_REGEX_CACHE_ENTRIES) {
    const oldest = regexCache.keys().next().value;
    if (oldest !== undefined) regexCache.delete(oldest);
  }
  regexCache.set(pattern, compiled);
  return compiled;
}

function tryCompileRegex(pattern: string): RegExp | null {
  try {
    return new RegExp(pattern);
  } catch {
    return null;
  }
}

function isSafeRegexPattern(pattern: string): boolean {
  if (pattern.length > MAX_PATTERN_LENGTH) return false;

  interface GroupFrame {
    hasQuantifier: boolean;
    hasAlternation: boolean;
    isLookaround: boolean;
  }
  const stack: GroupFrame[] = [];
  let inCharClass = false;
  let prevWasQuantifier = false;

  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]!;
    if (ch === '\\') {
      const next = pattern[i + 1];
      if (next === undefined) return false;
      if (!inCharClass && ((next >= '1' && next <= '9') || (next === 'k' && pattern[i + 2] === '<'))) {
        // Numeric or ES2018 named backreference: exponential backtracking risk.
        return false;
      }
      prevWasQuantifier = false;
      i += 1;
      continue;
    }

    if (inCharClass) {
      if (ch === ']') {
        inCharClass = false;
        prevWasQuantifier = false;
      }
      continue;
    }

    if (ch === '[') {
      inCharClass = true;
      prevWasQuantifier = false;
      continue;
    }

    if (ch === '(') {
      let isLookaround = false;
      if (pattern[i + 1] === '?') {
        const afterQ = pattern[i + 2];
        if (afterQ === ':') {
          i += 2;
        } else if (afterQ === '=' || afterQ === '!') {
          isLookaround = true;
          i += 2;
        } else if (afterQ === '<') {
          const afterLt = pattern[i + 3];
          if (afterLt === '=' || afterLt === '!') {
            isLookaround = true;
            i += 3;
          } else {
            const closeAngle = pattern.indexOf('>', i + 3);
            if (closeAngle < 0) return false;
            i = closeAngle;
          }
        }
      }
      stack.push({ hasQuantifier: false, hasAlternation: false, isLookaround });
      prevWasQuantifier = false;
      continue;
    }

    if (ch === '|') {
      const top = stack[stack.length - 1];
      if (top !== undefined) top.hasAlternation = true;
      prevWasQuantifier = false;
      continue;
    }

    if (ch === ')') {
      const closed = stack.pop();
      if (closed === undefined) return false;
      const quant = readQuantifier(pattern, i + 1);
      if (quant !== null) {
        // Reject quantified lookaround, nested quantifiers, or quantified alternation.
        if (closed.isLookaround) return false;
        if (quant.isRepetitive && (closed.hasQuantifier || closed.hasAlternation)) return false;
        // Propagate quantifier and alternation to enclosing group (including optional `?` groups).
        const parent = stack[stack.length - 1];
        if (parent !== undefined) {
          parent.hasQuantifier = true;
          if (closed.hasAlternation) parent.hasAlternation = true;
        }
        i = quant.endIndex;
        prevWasQuantifier = true;
      } else {
        const parent = stack[stack.length - 1];
        if (parent !== undefined) {
          if (closed.hasQuantifier) parent.hasQuantifier = true;
          if (closed.hasAlternation) parent.hasAlternation = true;
        }
        prevWasQuantifier = false;
      }
      continue;
    }

    if (ch === '*' || ch === '+' || ch === '{') {
      const quant = readQuantifier(pattern, i);
      if (quant !== null) {
        if (prevWasQuantifier) return false;
        const top = stack[stack.length - 1];
        if (top !== undefined && quant.isRepetitive) top.hasQuantifier = true;
        i = quant.endIndex;
        prevWasQuantifier = true;
        continue;
      }
    }

    if (ch === '?') {
      if (prevWasQuantifier) return false;
      const top = stack[stack.length - 1];
      if (top !== undefined) top.hasQuantifier = true;
      prevWasQuantifier = true;
      continue;
    }

    prevWasQuantifier = false;
  }

  return !inCharClass && stack.length === 0;
}

function readQuantifier(pattern: string, idx: number): { endIndex: number; isRepetitive: boolean } | null {
  if (idx >= pattern.length) return null;
  const ch = pattern[idx]!;
  if (ch === '*' || ch === '+') {
    let end = idx;
    if (pattern[end + 1] === '?') end += 1;
    return { endIndex: end, isRepetitive: true };
  }
  if (ch === '?') {
    let end = idx;
    if (pattern[end + 1] === '?') end += 1;
    return { endIndex: end, isRepetitive: false };
  }
  if (ch === '{') {
    const m = /^\{(\d+)(?:,(\d*))?\}/.exec(pattern.slice(idx));
    if (m === null) return null;
    const min = Number(m[1]);
    const hasComma = m[0].includes(',');
    const max = hasComma ? (m[2] === '' ? Infinity : Number(m[2])) : min;
    let end = idx + m[0].length - 1;
    if (pattern[end + 1] === '?') end += 1;
    return { endIndex: end, isRepetitive: max > 1 };
  }
  return null;
}

// ---------------------------------------------------------------------------
// Deterministic leaf payload inspection (SSRF, path traversal, shell metachars)
// ---------------------------------------------------------------------------

function inspectStringLeaf(
  value: string,
  path: string,
  toolName: string,
  allowedDomains: ReadonlySet<string> | undefined,
  allowShell: boolean,
  allowedShellFields: ReadonlySet<string>,
  violations: ArgGuardViolation[],
): void {
  if (value === '') return;
  inspectSsrfInString(value, path, allowedDomains, violations);
  inspectPathAndCredentials(value, path, violations);
  if (!allowShell && !isShellFieldAllowed(toolName, path, allowedShellFields)) {
    inspectShellMetachars(value, path, violations);
  }
}

// --- SSRF inspection ---

const SCHEME_URL_RE = /(?:[a-z][a-z0-9+.-]{0,15}):\/\/[^\s"'<>`]+/gi;
const DANGEROUS_COLON_SCHEME_RE = /(?:^|[\s"'(=])((?:file|gopher|dict|ldap|ldaps|ftp|http|https|ws|wss):\/[^\s"'<>`]*)/gi;
const PROTOCOL_RELATIVE_RE = /(?:^|[\s"'(=])(\/\/[a-z0-9[\].:%_@\\-][^\s"'<>`]*)/gi;

const SPECIAL_HOSTS = new Set(['localhost', 'metadata', 'metadata.google.internal']);

function inspectSsrfInString(
  value: string,
  path: string,
  allowedDomains: ReadonlySet<string> | undefined,
  violations: ArgGuardViolation[],
): void {
  const seen = new Set<string>();
  let matchedUrl = false;

  for (const m of value.matchAll(SCHEME_URL_RE)) {
    matchedUrl = true;
    const raw = trimTrailingPunctuation(m[0]);
    if (!seen.has(raw)) {
      seen.add(raw);
      validateUrlToken(raw, path, allowedDomains, violations);
    }
  }

  for (const m of value.matchAll(DANGEROUS_COLON_SCHEME_RE)) {
    const raw = trimTrailingPunctuation(m[1]!);
    if (seen.has(raw)) continue;
    // Skip matches already covered by scheme://
    if (raw.includes('://')) continue;
    matchedUrl = true;
    seen.add(raw);
    validateUrlToken(raw, path, allowedDomains, violations);
  }

  for (const m of value.matchAll(PROTOCOL_RELATIVE_RE)) {
    const raw = trimTrailingPunctuation(m[1]!);
    if (seen.has(raw)) continue;
    // Do not confuse Windows UNC paths (\\host) or file:/// triple slashes with //host.
    if (raw.startsWith('///')) continue;
    matchedUrl = true;
    seen.add(raw);
    validateUrlToken(`https:${raw}`, path, allowedDomains, violations, true);
  }

  if (!matchedUrl) {
    inspectBareIpOrSpecialHost(value.trim(), path, allowedDomains, violations);
  }
}

function validateUrlToken(
  rawUrl: string,
  path: string,
  allowedDomains: ReadonlySet<string> | undefined,
  violations: ArgGuardViolation[],
  wasProtocolRelative = false,
): void {
  // Scheme check before URL parsing.
  const schemeMatch = /^([a-z][a-z0-9+.-]*):/i.exec(rawUrl);
  if (schemeMatch === null) {
    violations.push({ kind: 'malformed-url', path, message: `unparseable URL token` });
    return;
  }
  const scheme = schemeMatch[1]!.toLowerCase();
  if (wasProtocolRelative) {
    // Protocol-relative URLs inherit caller scheme and bypass HTTPS-only pinning.
    violations.push({
      kind: 'ssrf-non-https',
      path,
      message: `protocol-relative URL is not permitted (https:// required)`,
    });
  } else if (scheme !== 'https') {
    violations.push({
      kind: 'ssrf-non-https',
      path,
      message: `disallowed URL scheme "${scheme}:" (only https: is permitted)`,
    });
    return;
  }

  // Authority extraction BEFORE WHATWG URL normalization (which rewrites `\` to `/`).
  const afterScheme = rawUrl.slice(scheme.length + 1);
  if (!afterScheme.startsWith('//')) {
    violations.push({ kind: 'malformed-url', path, message: `malformed https URL authority` });
    return;
  }
  const rest = afterScheme.slice(2);
  const authorityEnd = findAuthorityEnd(rest);
  const rawAuthority = authorityEnd >= 0 ? rest.slice(0, authorityEnd) : rest;

  if (rawAuthority === '' || rawAuthority.includes('\\')) {
    violations.push({
      kind: 'malformed-url',
      path,
      message: `malformed URL authority (empty or contains backslash)`,
    });
    return;
  }

  // Reject IPv6 zone IDs (e.g. %25eth0 or %eth0) inside bracketed authority.
  const hostPort = stripUserInfo(rawAuthority);
  if (hostPort.startsWith('[') && hostPort.includes('%')) {
    violations.push({
      kind: 'ssrf-private-ip',
      path,
      message: `IPv6 zone identifier is not permitted in URL host`,
    });
    return;
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    violations.push({ kind: 'malformed-url', path, message: `malformed URL cannot be parsed` });
    return;
  }

  const rawHost = extractRawHost(hostPort);
  let normalizedHost = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (normalizedHost.startsWith('[') && normalizedHost.endsWith(']')) {
    normalizedHost = normalizedHost.slice(1, -1);
  }
  if (normalizedHost === '') {
    violations.push({ kind: 'malformed-url', path, message: `URL has empty hostname` });
    return;
  }

  // Check both rawHost (catches alternate IP encodings even if URL parser diverges) and normalizedHost.
  const hostViolation = classifyForbiddenHost(normalizedHost, allowedDomains) ??
    (rawHost !== '' && rawHost !== normalizedHost ? classifyForbiddenHost(rawHost, undefined) : null);
  if (hostViolation !== null) {
    violations.push({ kind: hostViolation.kind, path, message: hostViolation.message });
  }
}

function inspectBareIpOrSpecialHost(
  trimmed: string,
  path: string,
  allowedDomains: ReadonlySet<string> | undefined,
  violations: ArgGuardViolation[],
): void {
  if (trimmed === '' || /\s/.test(trimmed)) return;

  // Strip optional /path, ?query, #fragment.
  const slashIdx = trimmed.search(/[/?#]/);
  const hostPort = slashIdx >= 0 ? trimmed.slice(0, slashIdx) : trimmed;
  if (hostPort === '') return;

  // Bracketed IPv6 literal: [::1], [::ffff:169.254.169.254]:80
  if (hostPort.startsWith('[')) {
    const close = hostPort.indexOf(']');
    if (close < 0) return;
    const inner = hostPort.slice(1, close).toLowerCase();
    if (inner.includes('%')) {
      violations.push({ kind: 'ssrf-private-ip', path, message: `IPv6 zone identifier is not permitted` });
      return;
    }
    const v = classifyForbiddenHost(inner, allowedDomains);
    if (v !== null) violations.push({ kind: v.kind, path, message: v.message });
    return;
  }

  // Strip optional :port (only if single colon, so raw IPv6 stays intact).
  const firstColon = hostPort.indexOf(':');
  const lastColon = hostPort.lastIndexOf(':');
  let hostCandidate = hostPort;
  if (firstColon > 0 && firstColon === lastColon) {
    const portPart = hostPort.slice(firstColon + 1);
    if (/^\d{1,5}$/.test(portPart)) {
      hostCandidate = hostPort.slice(0, firstColon);
    }
  }
  const lower = hostCandidate.toLowerCase().replace(/\.$/, '');
  if (lower === '') return;

  // Special hostnames (localhost, *.localhost, *.local, *.internal, metadata.google.internal)
  if (isSpecialHostname(lower)) {
    violations.push({
      kind: 'ssrf-special-host',
      path,
      message: `SSRF blocked special hostname "${lower}"`,
    });
    return;
  }

  // Bare IPv6 literal (contains at least two colons, e.g. ::1, ::ffff:169.254.169.254, fe80::1)
  if (firstColon >= 0 && firstColon !== lastColon) {
    if (lower.includes('%')) {
      violations.push({ kind: 'ssrf-private-ip', path, message: `IPv6 zone identifier is not permitted` });
      return;
    }
    const groups = parseIpv6Groups(lower);
    if (groups !== null && isPrivateOrReservedIpv6(groups)) {
      violations.push({
        kind: 'ssrf-private-ip',
        path,
        message: `SSRF blocked private/reserved IPv6 literal "${lower}"`,
      });
    }
    return;
  }

  // Bare 4-part IPv4 (decimal, hex, octal) OR explicit hex 32-bit IP (0x...) OR shorthand with port/path
  const parts = lower.split('.');
  const isFourPart = parts.length === 4;
  const isHexSingle = parts.length === 1 && /^0x[0-9a-f]{6,8}$/i.test(lower);
  const isShorthandWithEndpoint =
    (parts.length === 2 || parts.length === 3) &&
    (slashIdx >= 0 || firstColon > 0 || parts.some((p) => /^0x/i.test(p) || /^0[0-7]+$/.test(p)));

  if (isFourPart || isHexSingle || isShorthandWithEndpoint) {
    const octets = parseFlexibleIpv4(lower);
    if (octets !== null && isPrivateOrReservedIpv4(octets)) {
      violations.push({
        kind: 'ssrf-private-ip',
        path,
        message: `SSRF blocked private/reserved IPv4 address "${lower}"`,
      });
    }
  }
}

function classifyForbiddenHost(
  host: string,
  allowedDomains: ReadonlySet<string> | undefined,
): { kind: ArgGuardViolationKind; message: string } | null {
  const lower = host.toLowerCase().replace(/\.$/, '');
  if (lower === '') return { kind: 'malformed-url', message: 'empty hostname' };

  if (isSpecialHostname(lower)) {
    return { kind: 'ssrf-special-host', message: `SSRF blocked special hostname "${lower}"` };
  }

  if (lower.includes('%')) {
    return { kind: 'ssrf-private-ip', message: `IPv6 zone identifier is not permitted` };
  }

  // Check IPv4 (including decimal, hex, octal, shorthand encodings).
  const ipv4 = parseFlexibleIpv4(lower);
  if (ipv4 !== null) {
    if (isPrivateOrReservedIpv4(ipv4)) {
      return {
        kind: 'ssrf-private-ip',
        message: `SSRF blocked private/reserved IPv4 "${ipv4.join('.')}"`,
      };
    }
    if (allowedDomains !== undefined && !isAllowedDomain(ipv4.join('.'), allowedDomains)) {
      return {
        kind: 'ssrf-domain-not-allowed',
        message: `host "${ipv4.join('.')}" is not in allowedDomains`,
      };
    }
    return null;
  }

  // Check IPv6.
  if (lower.includes(':')) {
    const groups = parseIpv6Groups(lower);
    if (groups === null) {
      return { kind: 'malformed-url', message: `malformed IPv6 host "${lower}"` };
    }
    if (isPrivateOrReservedIpv6(groups)) {
      return { kind: 'ssrf-private-ip', message: `SSRF blocked private/reserved IPv6 "${lower}"` };
    }
    if (allowedDomains !== undefined && !isAllowedDomain(lower, allowedDomains)) {
      return { kind: 'ssrf-domain-not-allowed', message: `host "${lower}" is not in allowedDomains` };
    }
    return null;
  }

  if (allowedDomains !== undefined && !isAllowedDomain(lower, allowedDomains)) {
    return { kind: 'ssrf-domain-not-allowed', message: `host "${lower}" is not in allowedDomains` };
  }
  return null;
}

function isSpecialHostname(lower: string): boolean {
  return (
    SPECIAL_HOSTS.has(lower) ||
    lower.endsWith('.localhost') ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal')
  );
}

/**
 * Parses IPv4 addresses in standard dotted-quad, shorthand (1..3 parts),
 * decimal (`2852039166`), hex (`0xa9fea9fe`, `0xa9.0xfe.0xa9.0xfe`), and
 * octal (`0177.0.0.1`, `0251.0376.0251.0376`) notations.
 */
function parseFlexibleIpv4(host: string): [number, number, number, number] | null {
  const parts = host.split('.');
  if (parts.length === 0 || parts.length > 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (part === '') return null;
    let n: number;
    if (/^0x[0-9a-f]+$/i.test(part)) {
      n = Number.parseInt(part.slice(2), 16);
    } else if (/^0[0-7]+$/.test(part)) {
      n = Number.parseInt(part, 8);
    } else if (/^\d+$/.test(part)) {
      n = Number.parseInt(part, 10);
    } else {
      return null;
    }
    if (!Number.isSafeInteger(n) || n < 0) return null;
    nums.push(n);
  }

  // Last part takes remaining bytes; earlier parts must be <= 255.
  for (let i = 0; i < nums.length - 1; i++) {
    if (nums[i]! > 255) return null;
  }
  const lastMax = 256 ** (5 - nums.length) - 1;
  const last = nums[nums.length - 1]!;
  if (last > lastMax) return null;

  let value = last;
  for (let i = 0; i < nums.length - 1; i++) {
    value += nums[i]! * 256 ** (3 - i);
  }
  if (value > 0xffffffff) return null;
  return [
    (value >>> 24) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff,
  ];
}

function isPrivateOrReservedIpv4([a, b, c]: [number, number, number, number]): boolean {
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT / Alibaba IMDS)
  if (a === 127) return true; // 127.0.0.0/8
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (IMDS / link-local)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
  return false;
}

function parseIpv6Groups(raw: string): number[] | null {
  let addr = raw;
  // Handle embedded dotted IPv4 tail (e.g. ::ffff:169.254.169.254 or 64:ff9b::169.254.169.254).
  const lastColon = addr.lastIndexOf(':');
  let tailGroups: number[] = [];
  if (lastColon >= 0 && addr.slice(lastColon + 1).includes('.')) {
    const ipv4 = parseFlexibleIpv4(addr.slice(lastColon + 1));
    if (ipv4 === null) return null;
    tailGroups = [(ipv4[0] << 8) | ipv4[1], (ipv4[2] << 8) | ipv4[3]];
    addr = addr.slice(0, lastColon);
    if (addr.endsWith(':')) addr += '0'; // preserve :: before embedded IPv4? Handle carefully below.
  }

  // Re-do cleanly when embedded IPv4 is present so `::169.254.169.254` and `64:ff9b::169.254.169.254` preserve `::`.
  if (tailGroups.length === 2) {
    const prefix = raw[lastColon - 1] === ':' ? raw.slice(0, lastColon + 1) : raw.slice(0, lastColon);
    const halves = prefix.split('::');
    if (halves.length > 2) return null;
    const left = halves[0] === '' ? [] : halves[0]!.split(':');
    const right = halves.length === 2 ? (halves[1] === '' ? [] : halves[1]!.split(':')) : [];
    const targetGroups = 6;
    const missing = halves.length === 2 ? targetGroups - left.length - right.length : 0;
    if (missing < 0 || (halves.length === 1 && left.length !== targetGroups)) return null;
    const groups: number[] = [];
    for (const g of left) {
      if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
      groups.push(Number.parseInt(g, 16));
    }
    for (let i = 0; i < missing; i++) groups.push(0);
    for (const g of right) {
      if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
      groups.push(Number.parseInt(g, 16));
    }
    groups.push(...tailGroups);
    return groups.length === 8 ? groups : null;
  }

  const halves = addr.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] === '' ? [] : halves[0]!.split(':');
  const right = halves.length === 2 ? (halves[1] === '' ? [] : halves[1]!.split(':')) : [];
  const missing = halves.length === 2 ? 8 - left.length - right.length : 0;
  if (missing < 0 || (halves.length === 1 && left.length !== 8)) return null;
  const groups: number[] = [];
  for (const g of left) {
    if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
    groups.push(Number.parseInt(g, 16));
  }
  for (let i = 0; i < missing; i++) groups.push(0);
  for (const g of right) {
    if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
    groups.push(Number.parseInt(g, 16));
  }
  return groups.length === 8 ? groups : null;
}

function isPrivateOrReservedIpv6(g: readonly number[]): boolean {
  const g0 = g[0]!;
  // :: (unspecified) and ::1 (loopback)
  const allZeroPrefix = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0;
  if (allZeroPrefix && g[6] === 0 && (g[7] === 0 || g[7] === 1)) return true;
  // fc00::/7 (ULA — includes AWS IPv6 IMDS fd00:ec2::254)
  if ((g0 & 0xfe00) === 0xfc00) return true;
  // fe80::/10 (link-local)
  if ((g0 & 0xffc0) === 0xfe80) return true;
  // ff00::/8 (multicast)
  if ((g0 & 0xff00) === 0xff00) return true;

  // IPv4-mapped ::ffff:0:0/96
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff) {
    return isPrivateOrReservedIpv4(ipv4FromTwoGroups(g[6]!, g[7]!));
  }
  // RFC 2765 IPv4-translated ::ffff:0:0:0/96
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0xffff && g[5] === 0) {
    return isPrivateOrReservedIpv4(ipv4FromTwoGroups(g[6]!, g[7]!));
  }
  // IPv4-compatible ::/96 (deprecated; check embedded IPv4)
  if (allZeroPrefix) {
    return isPrivateOrReservedIpv4(ipv4FromTwoGroups(g[6]!, g[7]!));
  }
  // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48
  if (g[0] === 0x0064 && g[1] === 0xff9b && ((g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) || g[2] === 0x0001)) {
    return isPrivateOrReservedIpv4(ipv4FromTwoGroups(g[6]!, g[7]!));
  }
  // 6to4 2002::/16 (embeds IPv4 in groups 1 and 2)
  if (g[0] === 0x2002) {
    return isPrivateOrReservedIpv4(ipv4FromTwoGroups(g[1]!, g[2]!));
  }
  return false;
}

function ipv4FromTwoGroups(hi: number, lo: number): [number, number, number, number] {
  return [(hi >>> 8) & 0xff, hi & 0xff, (lo >>> 8) & 0xff, lo & 0xff];
}

function findAuthorityEnd(rest: string): number {
  for (let i = 0; i < rest.length; i++) {
    const c = rest[i];
    if (c === '/' || c === '?' || c === '#') return i;
  }
  return -1;
}

function stripUserInfo(authority: string): string {
  const at = authority.lastIndexOf('@');
  return at >= 0 ? authority.slice(at + 1) : authority;
}

function extractRawHost(hostPort: string): string {
  if (hostPort.startsWith('[')) {
    const close = hostPort.indexOf(']');
    return close >= 0 ? hostPort.slice(1, close).toLowerCase() : '';
  }
  const colon = hostPort.lastIndexOf(':');
  return (colon >= 0 ? hostPort.slice(0, colon) : hostPort).toLowerCase().replace(/\.$/, '');
}

function trimTrailingPunctuation(url: string): string {
  return url.replace(/[),.;]+$/, '');
}

function isAllowedDomain(host: string, allowed: ReadonlySet<string>): boolean {
  if (allowed.has(host)) return true;
  for (const d of allowed) {
    if (host.endsWith(`.${d}`)) return true;
  }
  return false;
}

// --- Path traversal & credential path inspection ---

const INVISIBLE_CHARS_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u00AD]/g;
const CONFUSABLE_DOT_RE = /[\uFF0E\u2024\u3002\uFE52]/g;
const CONFUSABLE_SLASH_RE = /[\uFF0F\u2215\u2044]/g;
const CONFUSABLE_BACKSLASH_RE = /[\uFF3C\u29F5]/g;

const ALLOWED_ENV_TEMPLATES = new Set(['.env.example', '.env.sample', '.env.template', '.env.dist']);

const CREDENTIAL_STEM_PATTERNS: readonly { re: RegExp; label: string }[] = [
  { re: /(?:^|[/:\s="'~])\.ssh(?:[/?#\s"']|$)/, label: '.ssh' },
  { re: /(?:^|[/:\s="'])id_rsa(?:\.pub)?(?:[/?#\s"']|$)/, label: 'id_rsa' },
  { re: /(?:^|[/:\s="'])id_ed25519(?:\.pub)?(?:[/?#\s"']|$)/, label: 'id_ed25519' },
  { re: /(?:^|[/:\s="'~])\.aws\/credentials(?:[/?#\s"']|$)/, label: '.aws/credentials' },
  { re: /(?:^|[/:\s="'~])\.kube\/config(?:[/?#\s"']|$)/, label: '.kube/config' },
  { re: /(?:^|[/\s="'])\/?etc\/shadow(?:[/?#\s"']|$)/, label: '/etc/shadow' },
  { re: /(?:^|[/\s="'])\/?etc\/passwd(?:[/?#\s"']|$)/, label: '/etc/passwd' },
  { re: /(?:^|[/:\s="'~])\.npmrc(?:[/?#\s"']|$)/, label: '.npmrc' },
  { re: /(?:^|[/:\s="'~])\.netrc(?:[/?#\s"']|$)/, label: '.netrc' },
  {
    re: /(?:^|[\s="'])[a-z]:\/(?:windows|system32|programdata|users\/[^/\s"']+\/\.(?:ssh|aws|kube|gnupg|npmrc|netrc|env))(?:[/?#\s"']|$)/,
    label: 'windows-system-or-credential-path',
  },
];

const ENV_SEGMENT_RE = /(?:^|[/:\s="'])(\.env(?:\.[^/?#\s"']*)?)(?:$|[/?#\s"'])/g;

function inspectPathAndCredentials(value: string, path: string, violations: ArgGuardViolation[]): void {
  // Reject NUL bytes immediately (raw or percent-encoded).
  if (value.includes('\0') || /%00/i.test(value)) {
    violations.push({
      kind: 'path-traversal',
      path,
      message: 'NUL byte is not permitted in argument string',
    });
    return;
  }

  // Decode percent-encoding up to 3 passes safely (handling malformed sequences gracefully).
  const forms: string[] = [value];
  let cur = value;
  for (let pass = 0; pass < 3; pass++) {
    const next = safePercentDecode(cur);
    if (next === cur) break;
    if (next.includes('\0')) {
      violations.push({
        kind: 'path-traversal',
        path,
        message: 'percent-encoded NUL byte is not permitted',
      });
      return;
    }
    forms.push(next);
    cur = next;
  }

  let traversalReported = false;
  let credentialReported = false;

  for (const rawForm of forms) {
    const folded = foldPathConfusables(rawForm);

    if (!traversalReported) {
      // UNC / Windows device paths: \\host\share, \\?\..., \\.\...
      if (folded.startsWith('\\\\')) {
        traversalReported = true;
        violations.push({
          kind: 'path-traversal',
          path,
          message: 'UNC or Windows device path is not permitted',
        });
      } else {
        const posix = folded.replace(/\\/g, '/');
        if (/(?:^|[/:\s="'])\.\.(?:[/?#\s"']|$)/.test(posix)) {
          traversalReported = true;
          violations.push({
            kind: 'path-traversal',
            path,
            message: 'parent-directory path traversal ("..") is not permitted',
          });
        }
      }
    }

    if (!credentialReported) {
      const lowerPosix = folded.replace(/\\/g, '/').toLowerCase();
      for (const { re, label } of CREDENTIAL_STEM_PATTERNS) {
        if (re.test(lowerPosix)) {
          credentialReported = true;
          violations.push({
            kind: 'credential-path',
            path,
            message: `sensitive credential path "${label}" is not permitted`,
          });
          break;
        }
      }
      if (!credentialReported) {
        for (const m of lowerPosix.matchAll(ENV_SEGMENT_RE)) {
          const seg = m[1]!;
          if (!ALLOWED_ENV_TEMPLATES.has(seg)) {
            credentialReported = true;
            violations.push({
              kind: 'credential-path',
              path,
              message: `sensitive credential path "${seg}" is not permitted`,
            });
            break;
          }
        }
      }
    }

    if (traversalReported && credentialReported) break;
  }
}

function safePercentDecode(s: string): string {
  if (!s.includes('%')) return s;
  try {
    return decodeURIComponent(s);
  } catch {
    // Fallback: decode valid %XX pairs individually without throwing on stray %.
    return s.replace(/%([0-9a-fA-F]{2})/g, (_m, hex: string) => String.fromCharCode(Number.parseInt(hex, 16)));
  }
}

function foldPathConfusables(s: string): string {
  return s
    .replace(CONFUSABLE_DOT_RE, '.')
    .replace(CONFUSABLE_SLASH_RE, '/')
    .replace(CONFUSABLE_BACKSLASH_RE, '\\')
    .normalize('NFKC')
    .replace(INVISIBLE_CHARS_RE, '');
}

// --- Shell metacharacter inspection ---

const SHELL_METACHAR_RE = /;|&&|\|\||\||`|\$\(|\$\{|\$IFS\b|<\(|>\(|\r|\n|[<>]/;

function inspectShellMetachars(value: string, path: string, violations: ArgGuardViolation[]): void {
  const m = SHELL_METACHAR_RE.exec(value);
  if (m !== null) {
    violations.push({
      kind: 'shell-metachar',
      path,
      message: `shell metacharacter "${formatToken(m[0])}" is not permitted`,
    });
    return;
  }
  if (hasDisallowedAmpersand(value)) {
    violations.push({
      kind: 'shell-metachar',
      path,
      message: 'shell metacharacter "&" is not permitted outside an https:// URL query string',
    });
  }
}

/**
 * Blocks single `&` background/chaining operators while preserving benign `&` separators
 * inside a validated `https://` URL query component (`?a=1&b=2`).
 */
function hasDisallowedAmpersand(value: string): boolean {
  if (!value.includes('&')) return false;
  const masked = value.replace(/https:\/\/[^\s"'<>`]+/gi, (tok) => {
    const qIdx = tok.indexOf('?');
    if (qIdx < 0) return tok;
    try {
      const parsed = new URL(tok);
      if (parsed.protocol !== 'https:') return tok;
    } catch {
      return tok;
    }
    const hashIdx = tok.indexOf('#', qIdx);
    const queryEnd = hashIdx >= 0 ? hashIdx : tok.length;
    const safeQuery = tok.slice(qIdx, queryEnd).replace(/&/g, '_');
    return tok.slice(0, qIdx) + safeQuery + tok.slice(queryEnd);
  });
  return masked.includes('&');
}

function formatToken(tok: string): string {
  if (tok === '\r') return '\\r';
  if (tok === '\n') return '\\n';
  return tok;
}

function isShellFieldAllowed(toolName: string, path: string, allowedFields: ReadonlySet<string>): boolean {
  if (allowedFields.size === 0) return false;
  if (allowedFields.has(path)) return true;
  const stripped = path.startsWith('$.') ? path.slice(2) : path;
  if (allowedFields.has(stripped)) return true;
  if (allowedFields.has(`${toolName}.${stripped}`)) return true;
  return false;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function isPollutionKey(key: string): boolean {
  return key === '__proto__' || key === 'constructor' || key === 'prototype';
}

function normalizeAllowedDomains(domains?: Iterable<string>): ReadonlySet<string> | undefined {
  if (domains === undefined) return undefined;
  const out = new Set<string>();
  for (const d of domains) {
    const clean = d.trim().toLowerCase().replace(/\.$/, '');
    if (clean !== '') out.add(clean);
  }
  return out;
}

function hasInIterable(iter: Iterable<string> | undefined, value: string): boolean {
  if (iter === undefined) return false;
  for (const item of iter) if (item === value) return true;
  return false;
}

function jsonTypeOf(v: unknown): string {
  if (v === null) return 'null';
  if (Array.isArray(v)) return 'array';
  return typeof v;
}

function matchesJsonType(v: unknown, expected: string): boolean {
  switch (expected) {
    case 'string':
      return typeof v === 'string';
    case 'number':
      return typeof v === 'number' && Number.isFinite(v);
    case 'integer':
      return typeof v === 'number' && Number.isInteger(v);
    case 'boolean':
      return typeof v === 'boolean';
    case 'null':
      return v === null;
    case 'array':
      return Array.isArray(v);
    case 'object':
      return isPlainObject(v);
    default:
      return false;
  }
}

function deepEqualJson(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true;
  if (typeof a !== typeof b || a === null || b === null) return false;
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) if (!deepEqualJson(a[i], b[i])) return false;
    return true;
  }
  if (isPlainObject(a) && isPlainObject(b)) {
    const ak = Object.keys(a);
    const bk = Object.keys(b);
    if (ak.length !== bk.length) return false;
    for (const k of ak) {
      if (!Object.prototype.hasOwnProperty.call(b, k)) return false;
      if (!deepEqualJson(a[k], b[k])) return false;
    }
    return true;
  }
  return false;
}

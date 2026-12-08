/**
 * Project config (`skillforge.yaml`) — a zero-dependency loader.
 *
 * Accepts JSON (text starting with `{`) or a deliberately small YAML subset: `key: value` scalars,
 * block lists (`key:` followed by `  - item`), inline lists (`[a, b]`), one level of nested maps,
 * `#` comments and single/double-quoted strings. Anything outside that subset is a clear error,
 * never a silent misparse. Explicit CLI flags always override these values.
 */
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';

export const CONFIG_FILENAMES = ['skillforge.yaml', 'skillforge.yml', 'skillforge.json'] as const;

export interface SkillforgeConfig {
  policyPack?: string;
  allowHosts?: string[];
  discoveryRoots?: string[];
  harness?: 'claude' | 'opencode';
  model?: string;
  backend?: 'isolated-home' | 'docker';
  cachePath?: string;
  baaEndpoint?: string;
}

export interface LoadedConfig {
  config: SkillforgeConfig;
  /** Absolute path of the file the config came from, or null when none exists. */
  path: string | null;
}

export class ConfigError extends Error {
  constructor(file: string, message: string) {
    super(`${file}: ${message}`);
    this.name = 'ConfigError';
  }
}

type YamlValue = string | string[] | { [k: string]: YamlValue };

function stripComment(line: string): string {
  let quote: string | null = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i]!;
    if (quote) {
      if (c === quote) quote = null;
    } else if (c === '"' || c === "'") {
      quote = c;
    } else if (c === '#' && (i === 0 || /\s/.test(line[i - 1]!))) {
      return line.slice(0, i);
    }
  }
  return line;
}

function scalar(raw: string): string {
  const s = raw.trim();
  if (s.length >= 2 && ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'")))) return s.slice(1, -1);
  return s;
}

function inlineList(raw: string): string[] {
  const inner = raw.trim().slice(1, -1).trim();
  return inner === '' ? [] : inner.split(',').map(scalar);
}

/** Parses the supported YAML subset into plain strings / string lists / one-level maps. */
export function parseYamlSubset(text: string, file = 'skillforge.yaml'): Record<string, YamlValue> {
  const root: Record<string, YamlValue> = {};
  // Top-level key whose value is an indented block (a list, or a one-level nested map).
  let block: { key: string; kind: 'list' | 'map' | null } | null = null;
  // Nested-map key whose value is an indented block list.
  let nestedList: { map: Record<string, YamlValue>; key: string; indent: number } | null = null;

  const parseKey = (body: string, lineNo: number): [string, string] => {
    const m = /^([A-Za-z_][\w-]*)\s*:(?:\s+(.*))?$/.exec(body);
    if (!m) throw new ConfigError(file, `line ${lineNo}: expected "key: value" (unsupported YAML: ${JSON.stringify(body)})`);
    return [m[1]!, m[2]?.trim() ?? ''];
  };
  const value = (rest: string, lineNo: number): YamlValue => {
    if (rest.startsWith('[') && rest.endsWith(']')) return inlineList(rest);
    if (rest.startsWith('{')) throw new ConfigError(file, `line ${lineNo}: inline maps are not supported; use JSON or nested keys`);
    return scalar(rest);
  };

  text.split(/\r?\n/).forEach((rawLine, i) => {
    const lineNo = i + 1;
    const line = stripComment(rawLine).replace(/\s+$/, '');
    if (line.trim() === '' || line.trim() === '---') return;
    if (/^\s*\t/.test(line)) throw new ConfigError(file, `line ${lineNo}: tabs are not allowed for indentation`);
    const indent = line.length - line.trimStart().length;
    const body = line.trim();
    const isItem = body === '-' || body.startsWith('- ');

    if (indent === 0) {
      if (isItem) throw new ConfigError(file, `line ${lineNo}: list item without a parent key`);
      const [key, rest] = parseKey(body, lineNo);
      nestedList = null;
      if (rest === '') {
        root[key] = [];
        block = { key, kind: null };
      } else {
        root[key] = value(rest, lineNo);
        block = null;
      }
      return;
    }

    if (nestedList && indent > nestedList.indent && isItem) {
      (nestedList.map[nestedList.key] as string[]).push(scalar(body.slice(1)));
      return;
    }
    if (!block) throw new ConfigError(file, `line ${lineNo}: unexpected indentation`);
    if (isItem) {
      if (block.kind === 'map') throw new ConfigError(file, `line ${lineNo}: cannot mix list items into map "${block.key}"`);
      block.kind = 'list';
      (root[block.key] as string[]).push(scalar(body.slice(1)));
      return;
    }
    if (block.kind === 'list') throw new ConfigError(file, `line ${lineNo}: cannot mix keys into list "${block.key}"`);
    if (block.kind === null) {
      block.kind = 'map';
      root[block.key] = {};
    }
    const map = root[block.key] as Record<string, YamlValue>;
    const [key, rest] = parseKey(body, lineNo);
    if (rest === '') {
      map[key] = [];
      nestedList = { map, key, indent };
    } else {
      map[key] = value(rest, lineNo);
      nestedList = null;
    }
  });
  return root;
}

const STRING_KEYS = ['policyPack', 'model', 'cachePath', 'baaEndpoint'] as const;
const LIST_KEYS = ['allowHosts', 'discoveryRoots'] as const;
const KNOWN_KEYS = new Set<string>([...STRING_KEYS, ...LIST_KEYS, 'harness', 'backend']);

/** Validates a parsed object into a typed config (unknown keys are errors: typos must not be silent). */
export function validateConfig(raw: unknown, file = 'skillforge.yaml'): SkillforgeConfig {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) throw new ConfigError(file, 'top level must be a map');
  const obj = raw as Record<string, unknown>;
  const cfg: SkillforgeConfig = {};
  for (const key of Object.keys(obj)) {
    if (!KNOWN_KEYS.has(key)) throw new ConfigError(file, `unknown key "${key}" (expected one of ${[...KNOWN_KEYS].join(', ')})`);
  }
  for (const key of STRING_KEYS) {
    const v = obj[key];
    if (v === undefined) continue;
    if (typeof v !== 'string' || v === '') throw new ConfigError(file, `"${key}" must be a non-empty string`);
    cfg[key] = v;
  }
  for (const key of LIST_KEYS) {
    const v = obj[key];
    if (v === undefined) continue;
    if (!Array.isArray(v) || !v.every((x) => typeof x === 'string' && x !== '')) {
      throw new ConfigError(file, `"${key}" must be a list of non-empty strings`);
    }
    cfg[key] = v as string[];
  }
  if (obj.harness !== undefined) {
    if (obj.harness !== 'claude' && obj.harness !== 'opencode') throw new ConfigError(file, '"harness" must be claude or opencode');
    cfg.harness = obj.harness;
  }
  if (obj.backend !== undefined) {
    if (obj.backend !== 'isolated-home' && obj.backend !== 'docker') throw new ConfigError(file, '"backend" must be isolated-home or docker');
    cfg.backend = obj.backend;
  }
  return cfg;
}

export function parseConfigText(text: string, file = 'skillforge.yaml'): SkillforgeConfig {
  const trimmed = text.trim();
  if (trimmed === '') return {};
  let raw: unknown;
  if (trimmed.startsWith('{')) {
    try {
      raw = JSON.parse(trimmed);
    } catch (e) {
      throw new ConfigError(file, `invalid JSON: ${e instanceof Error ? e.message : String(e)}`);
    }
  } else {
    raw = parseYamlSubset(text, file);
  }
  return validateConfig(raw, file);
}

/** Loads the first of `skillforge.yaml|yml|json` found in `cwd` (no file ⇒ empty config). */
export function loadConfig(cwd: string): LoadedConfig {
  for (const name of CONFIG_FILENAMES) {
    const full = path.join(cwd, name);
    if (existsSync(full)) return { config: parseConfigText(readFileSync(full, 'utf8'), name), path: full };
  }
  return { config: {}, path: null };
}

/**
 * `.arxignore` / `--ignore` glob filtering: gitignore-style patterns, deterministic POSIX
 * matching, last matching rule wins (`!` negation re-includes). Pure node:fs/node:path.
 */
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';

export interface IgnoreRule {
  /** Source line as written (trimmed, including any leading `!` / trailing `/`). */
  pattern: string;
  negated: boolean;
  /** Trailing `/`: the pattern names a directory (and everything under it). */
  dirOnly: boolean;
  /** Compiled matcher for a POSIX repo-relative path or any of its ancestor directories. */
  regex: RegExp;
}

/** Translates one glob segment; `*` and `?` never cross `/`. */
function segmentSource(s: string): string {
  return s.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/]*').replace(/\?/g, '[^/]');
}

function globToRegexSource(glob: string): string {
  if (glob === '**') return '.+';
  if (glob.endsWith('/**')) return `${globToRegexSource(glob.slice(0, -3))}/.+`;
  let src = '';
  let sep = '';
  for (const part of glob.split('/')) {
    if (part === '**') {
      // `a/**/b`: zero or more intermediate directories.
      src += `${sep}(?:[^/]+/)*`;
      sep = '';
    } else {
      src += sep + segmentSource(part);
      sep = '/';
    }
  }
  return src;
}

/** Parses `.gitignore`-style text: blank lines and `#` comments are skipped. */
export function parseIgnoreText(text: string): IgnoreRule[] {
  const rules: IgnoreRule[] = [];
  for (const raw of text.replace(/\r\n?/g, '\n').split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const negated = line.startsWith('!');
    let pattern = negated ? line.slice(1) : line;
    const dirOnly = pattern.endsWith('/');
    if (dirOnly) pattern = pattern.slice(0, -1);
    // A `/` anywhere (except trailing) anchors the pattern to the repository root.
    let anyDepth = !pattern.startsWith('/') && !pattern.includes('/');
    if (pattern.startsWith('/')) pattern = pattern.slice(1);
    if (pattern.startsWith('**/')) {
      pattern = pattern.slice(3);
      anyDepth = true;
    }
    if (!pattern) continue;
    const src = globToRegexSource(pattern);
    rules.push({
      pattern: line,
      negated,
      dirOnly,
      regex: new RegExp(anyDepth ? `(?:^|.*/)${src}$` : `^${src}$`),
    });
  }
  return rules;
}

/** Reads `<repoRoot>/.arxignore` (UTF-8, LF-normalized); `[]` when absent. */
export function loadArxIgnore(repoRoot: string): IgnoreRule[] {
  const file = path.join(repoRoot, '.arxignore');
  return existsSync(file) ? parseIgnoreText(readFileSync(file, 'utf8')) : [];
}

function ruleMatches(rule: IgnoreRule, relPath: string): boolean {
  if (rule.regex.test(relPath)) return true;
  // Ignoring a directory ignores everything beneath it.
  const parts = relPath.split('/');
  for (let i = 1; i < parts.length; i++) {
    if (rule.regex.test(parts.slice(0, i).join('/'))) return true;
  }
  return false;
}

/**
 * Deterministic POSIX matcher: true = ignored. `patterns` (CLI `--ignore`) are applied after
 * `fileRules` (`.arxignore`) so they override; the last matching rule wins, `!` re-includes.
 */
export function compileIgnoreMatcher(
  patterns: readonly string[],
  fileRules?: readonly IgnoreRule[],
): (relPath: string) => boolean {
  const rules = [...(fileRules ?? []), ...parseIgnoreText(patterns.join('\n'))];
  if (rules.length === 0) return () => false;
  return (relPath) => {
    const p = relPath.split('\\').join('/').replace(/^\.\//, '');
    let ignored = false;
    for (const rule of rules) {
      if (ruleMatches(rule, p)) ignored = !rule.negated;
    }
    return ignored;
  };
}

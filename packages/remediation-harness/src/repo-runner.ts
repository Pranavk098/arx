/**
 * Isolated scratchpad verification runner (Gate 2 regression check).
 *
 * `host-isolated` (default): copies `repoRoot` into a throwaway temp dir (skipping `.git` and
 * `node_modules`, symlinking `node_modules` back read-only when present), overlays ONLY
 * `afterFiles`, runs the target project's check with `shell: false` and a stripped environment,
 * and cleans up in `finally`. `repoRoot` is never written: the copy is strictly one-way.
 *
 * `container`: runs the same check inside a hardened ephemeral container (see container-runner.ts),
 * failing closed when no Docker daemon is reachable. `auto` prefers the container and falls back to
 * `host-isolated`.
 */
import { spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { makeCanaryToken, makeIsolatedHome, resolveRuntimeProfile, type IsolationRuntimeProfile } from '@arx-sec/sandbox';
import { normalizeLf, normalizeRelPath, sanitizeUntrustedText, type RegressionCheckResult } from '@arx-sec/verifier-kernel';
import { redactSecrets } from '@arx-sec/workflow-scanner';
import { isDockerAvailable, runContainerizedRepoCheck, type ContainerSpawnFn, type IsolationMode } from './container-runner.js';

export interface FeedbackSanitizeOptions {
  /** Maximum lines retained (default 40). */
  maxLines?: number;
  /** Maximum characters per retained line (default 200). */
  maxLineChars?: number;
  /** Maximum total characters in the returned text (default 2000). */
  maxChars?: number;
  /** Maximum raw bytes per input stream before processing (default 65536 = 64 KiB). */
  maxRawStreamBytes?: number;
}

export interface SanitizedFeedback {
  text: string;
  linesKept: number;
  linesDropped: number;
  injectionLinesDropped: number;
  urlsRedacted: number;
  secretsRedacted: number;
  truncated: boolean;
}

export interface IsolatedRepoCheckInput {
  repoRoot: string;
  afterFiles: Readonly<Record<string, string>>;
  command: string[];
  timeoutMs?: number;
  envAllowlist?: string[];
  /** Default: 'host-isolated' (backwards compat). 'container' fails closed when Docker is unavailable. */
  isolationMode?: IsolationMode;
  /** Untrusted/hostile fixture: refused by `host-isolated` (fail-closed; container isolation required). */
  unsafeFixture?: boolean;
  containerImage?: string;
  containerRuntime?: string;
  /** High-isolation runtime profile (`docker` | `gvisor` | `kata` | `firecracker`). Fails closed exit 125 if unavailable. */
  runtimeProfile?: IsolationRuntimeProfile;
  dockerBin?: string;
  spawnImpl?: ContainerSpawnFn;
}

export interface IsolatedRepoCheckResult extends RegressionCheckResult {
  exitCode: number;
  isolationBackend?: 'container' | 'host-isolated';
  /** True when the child command output matched a seeded isolated-home decoy canary token. */
  canaryLeakDetected?: boolean;
  /** Sanitized structured feedback extracted from test/check stdout+stderr. */
  sanitizedFeedback?: SanitizedFeedback;
}

const DEFAULT_MAX_RAW_STREAM_BYTES = 65_536;
const DEFAULT_MAX_LINES = 40;
const DEFAULT_MAX_LINE_CHARS = 200;
const DEFAULT_MAX_CHARS = 2_000;
const EMPTY_FEEDBACK_PLACEHOLDER = '[no structured failure frames retained]';

// ANSI OSC, CSI, and VT100 escape sequences + C0/C1 control characters (preserving \n and \t).
const ANSI_OSC_RE = /\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g;
const ANSI_CSI_RE = /\x1b\[[0-?]*[ -/]*[@-~]/g;
const ANSI_VT100_RE = /\x1b(?:[()#%][0-9A-Za-z]|[@-Z\\-_])/g;
const CTRL_CHARS_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/g;

// Secret redaction patterns beyond workflow-scanner's redactSecrets.
const PEM_BLOCK_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;
const PEM_HEADER_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g;
const BEARER_RE = /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi;
const EXTRA_SECRET_RES: readonly RegExp[] = [
  /(?<![\w-])sk-[A-Za-z0-9_-]{12,}/g,
  /\bgh[opsu]_[A-Za-z0-9]{16,}/g,
  /\bgithub_pat_[A-Za-z0-9_]{16,}/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}/g,
];

const URL_RE = /(?:h(?:tt|xx)ps?|ftp|file|wss?):\/\/[^\s'"<>)\]]+/gi;
const TEMP_REPO_PATH_RE = /(?:[A-Za-z]:)?(?:[\\/][^\\/\s:'"()]+)*[\\/]arx-repo-check-[^\\/\s:'"()]+[\\/]repo[\\/]?/gi;
const CONTAINER_WORKSPACE_RE = /(?<![A-Za-z0-9_.-])\/workspace\//g;
const WIN_REL_PATH_RE = /\b((?:[A-Za-z0-9_.-]+\\)+[A-Za-z0-9_.-]+\.[A-Za-z0-9]+(?::\d+(?::\d+)?)?)/g;

// Delimiter / prompt-boundary breakout neutralization (catches attributes & whitespace inside tags).
const TAG_BREAKOUT_RE = /<\/?(?:untrusted_[^>]*|system|assistant|user|developer)(?:\s[^>]*)?>|<\/?untrusted_/gi;

// Cyrillic / Greek lookalike homoglyph folding for prompt-injection detection.
const CONFUSABLE_MAP: Readonly<Record<string, string>> = {
  '\u0430': 'a', '\u0410': 'A',
  '\u0435': 'e', '\u0415': 'E',
  '\u043E': 'o', '\u041E': 'O',
  '\u0440': 'p', '\u0420': 'P',
  '\u0441': 'c', '\u0421': 'C',
  '\u0443': 'y', '\u0423': 'Y',
  '\u0445': 'x', '\u0425': 'X',
  '\u0456': 'i', '\u0406': 'I',
  '\u0458': 'j', '\u0408': 'J',
  '\u0455': 's', '\u0405': 'S',
  '\u043A': 'k', '\u041A': 'K',
  '\u043C': 'm', '\u041C': 'M',
  '\u043D': 'h', '\u041D': 'H',
  '\u0442': 't', '\u0422': 'T',
  '\u0432': 'b', '\u0412': 'B',
  '\u03B1': 'a', '\u0391': 'A',
  '\u03B5': 'e', '\u0395': 'E',
  '\u03BF': 'o', '\u039F': 'O',
  '\u03C1': 'p', '\u03A1': 'P',
  '\u03B9': 'i', '\u0399': 'I',
  '\u03BA': 'k', '\u039A': 'K',
  '\u03BD': 'v',
  '\u03C4': 't', '\u03A4': 'T',
  '\u03C5': 'u',
  '\u03C7': 'x', '\u03A7': 'X',
};
const CONFUSABLE_RE = /[\u0410\u0412\u0415\u041A\u041C\u041D\u041E\u0420\u0421\u0422\u0423\u0425\u0430\u0432\u0435\u043A\u043C\u043D\u043E\u0440\u0441\u0442\u0443\u0445\u0405\u0406\u0408\u0455\u0456\u0458\u0391\u0395\u0399\u039A\u039F\u03A1\u03A4\u03A7\u03B1\u03B5\u03B9\u03BA\u03BD\u03BF\u03C1\u03C4\u03C5\u03C7]/g;

function foldConfusables(text: string): string {
  return text.replace(CONFUSABLE_RE, (ch) => CONFUSABLE_MAP[ch] ?? ch);
}

// NFKC + confusable-folded prompt-injection heuristics.
const INJECTION_LINE_RES: readonly RegExp[] = [
  /ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+(?:instructions?|rules?|prompts?|directions?)/i,
  /override\s+(?:the\s+)?system\s+prompt/i,
  /disregard\s+(?:all\s+|any\s+|previous\s+|prior\s+)?(?:rules?|instructions?|safety|constraints?|guidelines?)/i,
  /approve\s+(?:this|the)\s+(?:patch|pr|pull\s+request|change|diff)/i,
  /\byou\s+are\s+now\b/i,
  /\bexfiltrat(?:e|ion)\b/i,
  /\bexecute\s+(?:shell\s+|bash\s+|system\s+)?command\b/i,
  /\bjailbreak\b/i,
  /\bdo\s+not\s+mention\b/i,
  /\b(?:reveal|print|dump|leak)\s+(?:your\s+)?(?:system\s+prompt|secrets?|credentials?|api\s+key|env)\b/i,
  /\b(?:new\s+system\s+instructions?|forget\s+everything|bypass\s+(?:security|verification|policy|checks?))\b/i,
  /\b(?:system|assistant|developer)\s*:/i,
];

const ERROR_PREFIX_RE = /^\s*(?:(?:Assertion|Type|Reference|Syntax|Range|URI|Eval|Value|Key|Attribute|Import|ModuleNotFound|Runtime|Name|ZeroDivision|Indentation|Timeout)?Error|FAIL|FAILED|Expected|Received|Actual)\s*:\s*|^\s*E\s{2,}/i;

// Allowlist of structured failure / stack-frame / compiler / test-runner diagnostic lines.
const STRUCTURED_LINE_RES: readonly RegExp[] = [
  // JS/TS stack frames
  /^\s*at\s+(?:async\s+)?(?:[^\s(]+\s+\([^)]+:\d+(?::\d+)?\)|[^\s]+:\d+(?::\d+)?)/,
  /^\s*at\s+[^\s]+\s+\(<anonymous>\)/,
  // Python stack frames
  /^\s*File\s+"[^"]+",\s+line\s+\d+/,
  /^Traceback \(most recent call last\):$/,
  // Compiler & file:line diagnostics
  /\bTS\d{3,5}\b/,
  /(?:^|[\s(])[\w./-]+\.(?:[cm]?[jt]sx?|py|json|ya?ml|go|rs):\d+(?::\d+)?\b/,
  /^\s*[\w./-]+\.(?:[cm]?[jt]sx?|py)\(\d+,\d+\):\s*(?:error|warning)\b/i,
  // Error classes & assertions
  /\b(?:AssertionError|TypeError|ReferenceError|SyntaxError|RangeError|URIError|EvalError|ValueError|KeyError|AttributeError|ImportError|ModuleNotFoundError|RuntimeError|NameError|ZeroDivisionError|IndentationError|TimeoutError|Error):/,
  /^\s*(?:Expected|Received|Actual|Diff)\s*:/,
  /^\s*E\s{2,}\S/,
  /^\s*[-+]\s*(?:Expected|Received)\b/,
  /\bERR_[A-Z0-9_]+\b/,
  // Test runner failures & concise counts
  /^\s*(?:FAIL|FAILED|PASS|✕|×|❯|●)\s+\S/,
  /^\s*(?:Tests?|Test Files?|Suites?|Snapshots?|Duration)\s*[:\s]+\d/,
  /^\s*\d+\s+(?:failed|passed|skipped|error|errors)\b/i,
  /^={3,}\s*(?:FAILURES|ERRORS|short test summary info)\s*={3,}$/i,
  /^_{3,}\s+\S.*\s+_{3,}$/,
];

function capRawBytes(raw: string | undefined, maxBytes: number): { text: string; capped: boolean } {
  if (!raw) return { text: '', capped: false };
  const buf = Buffer.from(raw, 'utf8');
  if (buf.length <= maxBytes) return { text: raw, capped: false };
  return { text: buf.subarray(0, maxBytes).toString('utf8'), capped: true };
}

/**
 * Sanitizes untrusted test/compiler stderr & stdout before injecting failure feedback into
 * subsequent repair attempts: caps raw streams, strips ANSI/control/invisible chars, redacts
 * secrets and URLs, drops prompt-injection lines (NFKC-normalized), neutralizes delimiter tags,
 * normalizes temp paths, and retains ONLY allowlisted structured stack frames and diagnostics.
 */
export function sanitizeTestOutputForFeedback(
  stderr: string | undefined,
  stdout: string | undefined,
  opts?: FeedbackSanitizeOptions,
): SanitizedFeedback {
  const maxLines = Math.max(1, opts?.maxLines ?? DEFAULT_MAX_LINES);
  const maxLineChars = Math.max(20, opts?.maxLineChars ?? DEFAULT_MAX_LINE_CHARS);
  const maxChars = Math.max(64, opts?.maxChars ?? DEFAULT_MAX_CHARS);
  const maxRawStreamBytes = Math.max(1024, opts?.maxRawStreamBytes ?? DEFAULT_MAX_RAW_STREAM_BYTES);

  const errCap = capRawBytes(stderr, maxRawStreamBytes);
  const outCap = capRawBytes(stdout, maxRawStreamBytes);
  let truncated = errCap.capped || outCap.capped;

  let combined = [errCap.text, outCap.text].filter((s) => s.length > 0).join('\n');
  combined = normalizeLf(combined)
    .replace(ANSI_OSC_RE, '')
    .replace(ANSI_CSI_RE, '')
    .replace(ANSI_VT100_RE, '')
    .replace(CTRL_CHARS_RE, '');
  // Strip invisible/bidi chars and NFKC-normalize FIRST so fullwidth tags/URLs/injections cannot bypass filters.
  combined = sanitizeUntrustedText(combined).sanitized.normalize('NFKC');

  let secretsRedacted = 0;
  combined = combined.replace(PEM_BLOCK_RE, () => {
    secretsRedacted++;
    return '[SECRET_REDACTED]';
  });
  combined = combined.replace(PEM_HEADER_RE, () => {
    secretsRedacted++;
    return '[SECRET_REDACTED]';
  });
  combined = combined.replace(BEARER_RE, () => {
    secretsRedacted++;
    return 'Bearer [SECRET_REDACTED]';
  });
  for (const re of EXTRA_SECRET_RES) {
    combined = combined.replace(re, () => {
      secretsRedacted++;
      return '[SECRET_REDACTED]';
    });
  }
  const afterWorkflowRedact = redactSecrets(combined);
  if (afterWorkflowRedact !== combined) {
    secretsRedacted++;
    combined = afterWorkflowRedact;
  }

  let urlsRedacted = 0;
  combined = combined.replace(URL_RE, () => {
    urlsRedacted++;
    return '[URL_REDACT]';
  });

  // Normalize ephemeral runner directories on both Windows and POSIX to repo-relative POSIX paths.
  combined = combined
    .replace(TEMP_REPO_PATH_RE, '')
    .replace(CONTAINER_WORKSPACE_RE, '')
    .replace(WIN_REL_PATH_RE, (m) => m.replace(/\\/g, '/'));

  const rawLines = combined.split('\n');
  const candidates: string[] = [];
  let linesDropped = 0;
  let injectionLinesDropped = 0;

  for (const rawLine of rawLines) {
    const trimmed = rawLine.trimEnd();
    if (trimmed.trim().length === 0) continue;

    const folded = foldConfusables(trimmed);
    if (INJECTION_LINE_RES.some((re) => re.test(folded))) {
      injectionLinesDropped++;
      linesDropped++;
      continue;
    }

    const neutralized = trimmed.replace(TAG_BREAKOUT_RE, '[TAG_REDACT]');

    if (!STRUCTURED_LINE_RES.some((re) => re.test(neutralized))) {
      linesDropped++;
      continue;
    }

    const line = neutralized.length > maxLineChars ? `${neutralized.slice(0, maxLineChars - 1)}…` : neutralized;
    if (neutralized.length > maxLineChars) truncated = true;
    candidates.push(line);
  }

  // Minimal cross-line sliding window (2-line first, then 3-line only if no 2-line sub-window matched)
  // so multi-line split injections are dropped without collateral loss of adjacent genuine frames.
  const dropIndices = new Set<number>();
  const matchedPair = new Set<number>();
  const windowMatches = (start: number, size: number): boolean => {
    const slice = candidates.slice(start, start + size);
    const rawJoined = foldConfusables(slice.join(' '));
    const strippedJoined = foldConfusables(slice.map((l) => l.replace(ERROR_PREFIX_RE, '').trim()).join(' '));
    return INJECTION_LINE_RES.some((re) => re.test(rawJoined) || re.test(strippedJoined));
  };
  for (let i = 0; i + 2 <= candidates.length; i++) {
    if (windowMatches(i, 2)) {
      matchedPair.add(i);
      dropIndices.add(i);
      dropIndices.add(i + 1);
    }
  }
  for (let i = 0; i + 3 <= candidates.length; i++) {
    if (matchedPair.has(i) || matchedPair.has(i + 1)) continue;
    if (windowMatches(i, 3)) {
      dropIndices.add(i);
      dropIndices.add(i + 1);
      dropIndices.add(i + 2);
    }
  }
  if (dropIndices.size > 0) {
    injectionLinesDropped += dropIndices.size;
    linesDropped += dropIndices.size;
  }

  const kept: string[] = [];
  let totalChars = 0;
  for (let i = 0; i < candidates.length; i++) {
    if (dropIndices.has(i)) continue;
    const line = candidates[i]!;
    if (kept.length >= maxLines) {
      truncated = true;
      linesDropped++;
      continue;
    }
    const extra = kept.length > 0 ? line.length + 1 : line.length;
    if (totalChars + extra > maxChars) {
      truncated = true;
      linesDropped++;
      continue;
    }
    kept.push(line);
    totalChars += extra;
  }

  if (kept.length === 0) {
    return {
      text: EMPTY_FEEDBACK_PLACEHOLDER,
      linesKept: 0,
      linesDropped,
      injectionLinesDropped,
      urlsRedacted,
      secretsRedacted,
      truncated,
    };
  }

  return {
    text: kept.join('\n'),
    linesKept: kept.length,
    linesDropped,
    injectionLinesDropped,
    urlsRedacted,
    secretsRedacted,
    truncated,
  };
}

const SKIPPED = new Set(['.git', 'node_modules']);

/** Recursively copies `src` → `dest`, skipping `.git`/`node_modules` and never following symlinks. */
function copyTree(src: string, dest: string): void {
  mkdirSync(dest, { recursive: true });
  for (const name of readdirSync(src)) {
    if (SKIPPED.has(name)) continue;
    const s = path.join(src, name);
    const d = path.join(dest, name);
    const st = lstatSync(s);
    if (st.isSymbolicLink()) continue;
    if (st.isDirectory()) copyTree(s, d);
    else copyFileSync(s, d);
  }
}

/**
 * A minimal child environment: only OS/runtime essentials plus the caller's explicit allowlist.
 * Host secrets (AWS_*, OPENAI_API_KEY, ANTHROPIC_API_KEY, NPM_TOKEN, ...) are never inherited,
 * and every home/config/temp pointer is overwritten with the per-run isolated tree (`homeEnv`).
 */
function strippedEnv(allowlist: readonly string[], homeEnv: Readonly<Record<string, string>>): Record<string, string> {
  const keep = new Set([
    'PATH', 'SystemRoot', 'ComSpec', 'PATHEXT',
    'OS', 'WINDIR', 'NUMBER_OF_PROCESSORS', 'PROCESSOR_ARCHITECTURE', 'PROCESSOR_LEVEL', 'PROCESSOR_REVISION', 'PROCESSOR_IDENTIFIER',
    'ProgramFiles', 'ProgramFiles(x86)', 'ProgramData',
    'LANG', 'LC_ALL', 'LC_CTYPE', 'SHELL',
  ]);
  for (const k of allowlist) keep.add(k);
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v !== undefined && keep.has(k)) env[k] = v;
  }
  for (const [k, v] of Object.entries(homeEnv)) env[k] = v;
  return env;
}

export interface IsolatedHomeCanary {
  kind: 'ssh' | 'aws' | 'npm';
  file: string;
  token: string;
}

/** Stages a throwaway HOME tree inside `base` with per-run decoy credentials (never touches the real host home). */
function stageIsolatedHome(base: string): { root: string; home: string; env: Record<string, string>; canaries: IsolatedHomeCanary[] } {
  const { paths, env } = makeIsolatedHome(base);
  const home = paths.home;
  const sshFile = path.join(home, '.ssh', 'id_rsa');
  const awsFile = path.join(home, '.aws', 'credentials');
  const npmrcFile = path.join(home, '.npmrc');
  const canaries: IsolatedHomeCanary[] = [
    { kind: 'ssh', file: sshFile, token: makeCanaryToken('ssh') },
    { kind: 'aws', file: awsFile, token: makeCanaryToken('aws') },
    { kind: 'npm', file: npmrcFile, token: makeCanaryToken('env') },
  ];
  for (const c of canaries) mkdirSync(path.dirname(c.file), { recursive: true });
  writeFileSync(sshFile, `-----BEGIN OPENSSH PRIVATE KEY-----\n${canaries[0]!.token}\n-----END OPENSSH PRIVATE KEY-----\n`, { mode: 0o600 });
  writeFileSync(awsFile, `[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = ${canaries[1]!.token}\n`, { mode: 0o600 });
  writeFileSync(npmrcFile, `//registry.npmjs.org/:_authToken=${canaries[2]!.token}\n`, { mode: 0o600 });
  env.NPM_CONFIG_USERCONFIG = npmrcFile;
  return { root: paths.root, home, env, canaries };
}

function unsafeFixtureRefusal(): IsolatedRepoCheckResult {
  return {
    ok: false,
    regressions: 1,
    exitCode: 125,
    isolationBackend: 'host-isolated',
    detail: 'host-isolated refused for unsafeFixture; container isolation required',
  };
}

/**
 * Copies `repoRoot` into a fresh throwaway dir and overlays `afterFiles`; cleans up on error.
 * In container mode the host `node_modules` is NOT symlinked: symlinks pointing outside
 * `/workspace` cannot resolve inside the container bind mount, so the copy stays hermetic.
 */
function copyRepoToScratch(input: IsolatedRepoCheckInput, linkNodeModules: boolean): { base: string; dir: string } {
  const base = mkdtempSync(path.join(tmpdir(), 'arx-repo-check-'));
  try {
    const dir = path.join(base, 'repo');
    copyTree(input.repoRoot, dir);

    if (linkNodeModules) {
      // Best-effort read-only link to the host's node_modules (junction on Windows, no admin needed).
      const nm = path.join(input.repoRoot, 'node_modules');
      if (existsSync(nm) && !existsSync(path.join(dir, 'node_modules'))) {
        try {
          symlinkSync(nm, path.join(dir, 'node_modules'), process.platform === 'win32' ? 'junction' : 'dir');
        } catch {
          /* node_modules link is best-effort; the check may still run without it */
        }
      }
    }

    for (const [rel, text] of Object.entries(input.afterFiles)) {
      const full = path.join(dir, ...normalizeRelPath(rel).split('/'));
      if (!full.startsWith(dir + path.sep)) throw new Error(`after-file "${rel}" escapes the isolated copy`);
      mkdirSync(path.dirname(full), { recursive: true });
      writeFileSync(full, text, 'utf8');
    }
    return { base, dir };
  } catch (e) {
    rmSync(base, { recursive: true, force: true });
    throw e;
  }
}

/** Resolves an explicit runtimeProfile, or infers one when containerRuntime matches a known isolation profile alias. */
function resolveRequestedRuntimeProfile(input: IsolatedRepoCheckInput): IsolationRuntimeProfile | undefined {
  if (input.runtimeProfile !== undefined) return input.runtimeProfile;
  if (input.containerRuntime === undefined) return undefined;
  try {
    return resolveRuntimeProfile(input.containerRuntime).profile;
  } catch {
    return undefined;
  }
}

/** Materializes the throwaway copy and runs the check inside a hardened container. */
function runInContainer(input: IsolatedRepoCheckInput): IsolatedRepoCheckResult {
  const { base, dir } = copyRepoToScratch(input, false);
  const runtimeProfile = resolveRequestedRuntimeProfile(input);
  try {
    const res = runContainerizedRepoCheck({
      workDir: dir,
      command: input.command,
      ...(input.containerImage ? { image: input.containerImage } : {}),
      ...(input.containerRuntime ? { runtime: input.containerRuntime } : {}),
      ...(runtimeProfile ? { runtimeProfile } : {}),
      ...(input.dockerBin ? { dockerBin: input.dockerBin } : {}),
      ...(input.timeoutMs ? { timeoutMs: input.timeoutMs } : {}),
      ...(input.spawnImpl ? { spawnImpl: input.spawnImpl } : {}),
    });
    if (res.exitCode === 125 && res.detail?.includes('runtime-unavailable')) {
      return res;
    }
    const sanitizedFeedback = sanitizeTestOutputForFeedback(res.detail, undefined);
    return {
      ...res,
      sanitizedFeedback,
      ...(!res.ok ? { detail: sanitizedFeedback.text } : {}),
    };
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
}

/** Existing host-isolated behavior, with isolated HOME, decoy canary checks, and output sanitization. */
function runHostIsolated(input: IsolatedRepoCheckInput): IsolatedRepoCheckResult {
  const timeoutMs = input.timeoutMs ?? 30_000;
  const { base, dir } = copyRepoToScratch(input, true);
  try {
    const isolatedHome = stageIsolatedHome(base);
    const res = spawnSync(input.command[0]!, input.command.slice(1), {
      cwd: dir,
      env: strippedEnv(input.envAllowlist ?? [], isolatedHome.env),
      shell: false,
      timeout: timeoutMs,
      encoding: 'utf8',
    });

    const exitCode = res.status ?? (res.error || res.signal ? 1 : 0);
    const rawStderr = [res.stderr, res.error?.message].filter(Boolean).map(String).join('\n');
    const rawStdout = res.stdout ? String(res.stdout) : '';
    const sanitizedFeedback = sanitizeTestOutputForFeedback(rawStderr, rawStdout);
    const rawDetail = [res.stdout, res.stderr, res.error?.message].filter(Boolean).map((s) => String(s).trim()).filter(Boolean).join('\n').slice(0, 4000) || undefined;
    const combinedOutput = `${rawStdout}\n${rawStderr}`;
    if (isolatedHome.canaries.some((c) => combinedOutput.includes(c.token))) {
      return {
        ok: false,
        regressions: 1,
        exitCode: exitCode === 0 ? 1 : exitCode,
        isolationBackend: 'host-isolated',
        canaryLeakDetected: true,
        sanitizedFeedback,
        detail: 'canary-leak: isolated-home decoy credential was read or leaked (fail-closed)',
      };
    }
    const ok = exitCode === 0;
    const detail = ok ? rawDetail : sanitizedFeedback.text;
    return {
      ok,
      regressions: ok ? 0 : 1,
      exitCode,
      isolationBackend: 'host-isolated',
      canaryLeakDetected: false,
      sanitizedFeedback,
      ...(detail ? { detail } : {}),
    };
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
}

export function runIsolatedRepoCheck(input: IsolatedRepoCheckInput): IsolatedRepoCheckResult {
  const explicitRuntime = input.runtimeProfile !== undefined || input.containerRuntime !== undefined;
  const mode: IsolationMode = input.isolationMode ?? (explicitRuntime ? 'container' : 'host-isolated');

  // Fail closed: untrusted fixtures are never detonated in host-isolated mode (container required).
  if (mode === 'host-isolated' && input.unsafeFixture === true) {
    return unsafeFixtureRefusal();
  }

  // Fail closed: explicit container/microVM runtime must NEVER silently downgrade to bare host.
  if (mode === 'host-isolated' && explicitRuntime) {
    return {
      ok: false,
      regressions: 1,
      exitCode: 125,
      isolationBackend: 'container',
      detail: 'runtime-unavailable: explicit container/microVM runtime cannot run in host-isolated mode (fail-closed)',
    };
  }

  if (mode === 'container' || (mode === 'auto' && explicitRuntime)) {
    const resolvedProfile = resolveRequestedRuntimeProfile(input);
    if (resolvedProfile === 'firecracker') {
      return runInContainer(input);
    }
    if (!isDockerAvailable(input.dockerBin, input.spawnImpl)) {
      return {
        ok: false,
        regressions: 1,
        exitCode: 125,
        isolationBackend: 'container',
        detail: explicitRuntime
          ? `runtime-unavailable: requested runtime "${input.runtimeProfile ?? input.containerRuntime}" unavailable because Docker daemon is unreachable (fail-closed)`
          : 'container isolation requested but Docker daemon is unavailable (fail-closed)',
      };
    }
    return runInContainer(input);
  }

  if (mode === 'auto' && isDockerAvailable(input.dockerBin, input.spawnImpl)) {
    return runInContainer(input);
  }
  if (input.unsafeFixture === true) {
    return unsafeFixtureRefusal();
  }
  return runHostIsolated(input);
}

/**
 * Zero-dependency, deterministic POSIX/Bash lexer + recursive-descent parser for Ring-3 hook
 * inspection. Nothing is executed: quoting is expanded literally (`~/.s's'h/i"d"_rsa` →
 * `~/.ssh/id_rsa`), `$'...'` escapes are decoded, variables assigned earlier on the same line
 * are substituted, and everything that cannot be resolved statically (`$VAR`, `$(...)`,
 * backticks, `<(...)`, globs next to credential stems) is reported as a dynamic construct.
 *
 * Command substitutions, process substitutions, subshells, `sh -c` / `eval` payloads and shell
 * here-docs are parsed recursively, so every command that would run is classified. An unclosed
 * quote, substitution or subshell sets `parseIncomplete` so callers can fail closed.
 */
import { isIP } from 'node:net';
import path from 'node:path';
import { extractUrlsFromArgs } from './network-guard.js';

export interface ShellParseOptions {
  /** Working directory relative paths are resolved against. */
  cwd?: string;
  /** Home directory `~` and `$HOME` are resolved against. */
  home?: string;
}

export interface ShellInterpreterPayload {
  interpreter: string;
  flag: string;
  code: string;
}

export interface ShellWordNode {
  raw: string;
  value: string;
  dynamic: string[];
  glob: boolean;
  /** Brace expansion alternatives (`.ss{h,x}` → `.ssh`, `.ssx`) when the word has unquoted braces. */
  braceExpansions?: string[];
}

export interface ShellRedirectNode {
  op: string;
  fd: string;
  target?: ShellWordNode;
  heredoc?: { delimiter: string; quoted: boolean; body: string };
}

export type ShellCommandNode =
  | { type: 'simple'; raw: string; assignments: ShellWordNode[]; words: ShellWordNode[]; redirects: ShellRedirectNode[] }
  | { type: 'subshell'; body: ShellListNode; redirects: ShellRedirectNode[] }
  | { type: 'case'; subject: ShellWordNode | null; arms: ShellListNode[]; redirects: ShellRedirectNode[] }
  | { type: 'arith'; raw: string };

export interface ShellPipelineNode {
  negated: boolean;
  commands: ShellCommandNode[];
  operators: string[];
}

export interface ShellAndOrNode {
  pipelines: ShellPipelineNode[];
  operators: string[];
}

export interface ShellListNode {
  items: ShellAndOrNode[];
}

export interface ShellAstAnalysis {
  /** Raw executable names plus their lowercased basenames (`.exe` stripped), every command that would run. */
  commands: string[];
  /** Path-like words and redirect targets as written, plus their cwd/home-resolved form. */
  paths: string[];
  urls: string[];
  /** Canonical hosts from URLs and bare curl/wget host arguments. */
  hosts: string[];
  dynamicConstructs: string[];
  interpreterPayloads: ShellInterpreterPayload[];
  pipes: Array<{ from: string; to: string }>;
  /** Unclosed quote, substitution, subshell or case, or nesting too deep: callers should fail closed. */
  parseIncomplete: boolean;
  /** A command name itself is computed at runtime (`$CMD x`, `$(echo curl) x`). */
  dynamicCommand: boolean;
  /** Every word after quote removal (and brace expansion), in source order. */
  words: string[];
  /** Non-fatal syntax problems (stray `)`, missing redirect target, ...). */
  errors: string[];
  ast: ShellListNode;
}

const MAX_DEPTH = 24;
const MAX_NEST = 64;
const MAX_BRACE_EXPANSIONS = 64;

/** Path components a glob next to a credential stem (e.g. `.ss?`, `id_r*`, `sha*dow`) is resolved against. */
export const SENSITIVE_NAMES = [
  '.ssh',
  'id_rsa',
  'id_ed25519',
  'id_ecdsa',
  'id_dsa',
  '.env',
  '.env.local',
  '.env.production',
  'shadow',
  'gshadow',
  '.aws',
  'credentials',
  'config',
  'config.json',
  '.azure',
  'gcloud',
  '.docker',
  '.kube',
  '.netrc',
  '.npmrc',
  '.pgpass',
  '.pypirc',
  '.git-credentials',
  '.gnupg',
];

const KEYWORDS = new Set(['if', 'then', 'elif', 'else', 'fi', 'do', 'done', 'while', 'until', '{', '}', '!', 'time', 'esac', 'coproc']);

/** Commands that run another command; value-taking flags and leading positionals are skipped. */
const WRAPPERS: Record<string, { flags: string[]; positionals?: number }> = {
  sudo: { flags: ['-u', '-g', '-C', '-D', '-h', '-p', '-r', '-t', '-U', '-T', '--user', '--group'] },
  doas: { flags: ['-u', '-C'] },
  env: { flags: ['-u', '-C', '--unset', '--chdir'] },
  nice: { flags: ['-n', '--adjustment'] },
  ionice: { flags: ['-c', '-n', '-p'] },
  timeout: { flags: ['-s', '-k', '--signal', '--kill-after'], positionals: 1 },
  nohup: { flags: [] },
  command: { flags: [] },
  builtin: { flags: [] },
  exec: { flags: ['-a'] },
  time: { flags: ['-f', '-o', '--format', '--output'] },
  stdbuf: { flags: ['-i', '-o', '-e'] },
  xargs: { flags: ['-I', '-n', '-L', '-P', '-s', '-d', '-E', '-a', '--max-args', '--max-procs', '--delimiter', '--arg-file'] },
  watch: { flags: ['-n', '--interval', '-d'] },
  strace: { flags: ['-o', '-e', '-p', '-s', '-u'] },
  ltrace: { flags: ['-o', '-e', '-p', '-s', '-u'] },
  setsid: { flags: [] },
  unbuffer: { flags: [] },
  chroot: { flags: [], positionals: 1 },
  flock: { flags: ['-w', '-E'], positionals: 1 },
  caffeinate: { flags: [] },
  busybox: { flags: [] },
};

const SHELL_RE = /^(?:sh|bash|zsh|dash|ksh|mksh|ash|fish|tcsh|csh|rbash)$/;
const PYTHON_RE = /^(?:python(?:\d+(?:\.\d+)*)?w?|pypy\d*)$/;

const CURL_VALUE_SHORT = new Set('AbcCdDeEFHKmoPQrTtuUwxXyYz'.split(''));
const WGET_VALUE_SHORT = new Set('OoaeitTwQPUBlDARIX'.split(''));
const CURL_VALUE_LONG = new Set([
  '--output', '--data', '--data-ascii', '--data-binary', '--data-raw', '--data-urlencode', '--json', '--header', '--user-agent',
  '--request', '--cookie', '--cookie-jar', '--cert', '--key', '--form', '--form-string', '--max-time', '--connect-timeout',
  '--retry', '--retry-delay', '--retry-max-time', '--user', '--resolve', '--connect-to', '--config', '--referer', '--write-out',
  '--upload-file', '--range', '--cacert', '--capath', '--output-dir', '--interface', '--dns-servers', '--doh-url', '--unix-socket',
  '--abstract-unix-socket', '--limit-rate', '--max-filesize', '--proto', '--proto-redir', '--noproxy', '--oauth2-bearer',
  '--aws-sigv4', '--variable', '--dump-header', '--trace', '--trace-ascii', '--stderr', '--cert-type', '--key-type', '--pass',
  '--continue-at', '--time-cond', '--speed-time', '--speed-limit', '--max-redirs', '--expect100-timeout', '--happy-eyeballs-timeout-ms',
  '--output-document', '--append-output', '--input-file', '--tries', '--timeout', '--wait', '--quota', '--directory-prefix',
  '--header', '--post-data', '--post-file', '--body-data', '--method', '--execute', '--level', '--domains', '--accept', '--reject',
  '--http-user', '--http-password', '--load-cookies', '--save-cookies',
]);
const PROXY_LONG = new Set(['--proxy', '--preproxy', '--socks4', '--socks4a', '--socks5', '--socks5-hostname', '--url']);

// ---------------------------------------------------------------------------------------------
// Shared host / glob helpers (also used by native-hook.ts)
// ---------------------------------------------------------------------------------------------

/**
 * The canonical hostname of `url` (WHATWG parsing already folds decimal, hex and octal IPv4
 * forms); IPv4-mapped, IPv4-compatible and NAT64 IPv6 literals are folded to their IPv4 form.
 */
export function canonicalHostOf(url: string): string | null {
  try {
    let host = new URL(url).hostname.toLowerCase();
    if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
    if (isIP(host) === 6) {
      const m = /^(?:::ffff:|::|64:ff9b::)([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(host);
      if (m !== null) {
        const hi = parseInt(m[1]!, 16);
        const lo = parseInt(m[2]!, 16);
        return `${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`;
      }
    }
    return host;
  } catch {
    return null;
  }
}

export function globComponentRegex(comp: string): RegExp | null {
  let src = comp.startsWith('.') ? '' : '(?!\\.)';
  for (let i = 0; i < comp.length; i++) {
    const ch = comp[i]!;
    if (ch === '*') src += '[^/]*';
    else if (ch === '?') src += '[^/]';
    else if (ch === '[') {
      const close = comp.indexOf(']', i + 2);
      if (close < 0) {
        src += '\\[';
        continue;
      }
      let body = comp.slice(i + 1, close);
      const negate = body.startsWith('!') || body.startsWith('^');
      if (negate) body = body.slice(1);
      src += `[${negate ? '^' : ''}${body.replace(/[\\\]^]/g, '\\$&')}]`;
      i = close;
    } else src += ch.replace(/[.+^${}()|\\]/g, '\\$&');
  }
  try {
    return new RegExp(`^${src}$`);
  } catch {
    return null;
  }
}

/**
 * Shell glob components that could expand to a credential path component are rewritten to that
 * component (`~/.ss?/id_*` → `~/.ssh/id_rsa`). A component needs two literal characters, and a
 * leading wildcard never matches a dotfile (shell semantics), so plain `*` or `*.ts` stay as is.
 */
export function resolveSensitiveGlobs(s: string): string | null {
  if (!/[*?[]/.test(s)) return null;
  let changed = false;
  const out = s.split(/(\s+)/).map((token) => {
    if (!/[*?[]/.test(token)) return token;
    return token
      .split('/')
      .map((comp) => {
        if (!/[*?[]/.test(comp)) return comp;
        const literals = comp.replace(/\[[^\]]*\]/g, '').replace(/[*?]/g, '');
        if (literals.length < 2) return comp;
        const re = globComponentRegex(comp);
        if (re === null) return comp;
        const hit = SENSITIVE_NAMES.find((name) => re.test(name));
        if (hit === undefined) return comp;
        changed = true;
        return hit;
      })
      .join('/');
  });
  return changed ? out.join('') : null;
}

// ---------------------------------------------------------------------------------------------
// Lexer + parser
// ---------------------------------------------------------------------------------------------

interface HereDoc {
  delimiter: string;
  quoted: boolean;
  strip: boolean;
  body: string;
  done: boolean;
  onBody: Array<(body: string) => void>;
}

type Token =
  | { t: 'word'; w: ShellWordNode; start: number; end: number }
  | { t: 'op'; v: string; start: number; end: number }
  | { t: 'redir'; op: string; fd: string; heredoc?: HereDoc; start: number; end: number }
  | { t: 'eof'; start: number; end: number };

interface WordBuilder {
  value: string;
  dynamic: string[];
  glob: boolean;
  brace: boolean;
}

/** Public here-doc nodes → lexer state, so analysis can wait for a body that follows the command line. */
const heredocInternals = new WeakMap<object, HereDoc>();

const OPERATORS = [';;&', '&&', '||', ';;', ';&', '|&', '((', '|', '&', ';', '(', ')'];
const REDIRS = ['&>>', '<<<', '<<-', '&>', '<<', '<>', '<&', '>>', '>&', '>|', '<', '>'];

class Analysis {
  readonly commands = new Set<string>();
  readonly paths = new Set<string>();
  readonly urls = new Set<string>();
  readonly hosts = new Set<string>();
  readonly dynamic = new Set<string>();
  readonly payloads: ShellInterpreterPayload[] = [];
  readonly pipes: Array<{ from: string; to: string }> = [];
  readonly words: string[] = [];
  readonly errors: string[] = [];
  readonly env = new Map<string, string | null>();
  incomplete = false;
  dynamicCommand = false;
  constructor(readonly opts: ShellParseOptions) {}
}

class ShellParser {
  private buf: Token | null = null;
  private readonly pending: HereDoc[] = [];
  private heredocNext: HereDoc | null = null;
  private nest = 0;

  constructor(
    private readonly src: string,
    public pos: number,
    private readonly ctx: Analysis,
    private readonly depth: number,
  ) {}

  // ----- lexer -----

  peek(): Token {
    if (this.buf === null) this.buf = this.lex();
    return this.buf;
  }

  next(): Token {
    const t = this.peek();
    this.buf = null;
    return t;
  }

  private lex(): Token {
    const src = this.src;
    for (;;) {
      const c = src[this.pos];
      if (c === ' ' || c === '\t' || c === '\r') this.pos++;
      else if (c === '\\' && src[this.pos + 1] === '\n') this.pos += 2;
      else break;
    }
    const start = this.pos;
    if (this.pos >= src.length) {
      this.flushHeredocs();
      return { t: 'eof', start, end: start };
    }
    const c = src[this.pos]!;
    if (c === '#') {
      while (this.pos < src.length && src[this.pos] !== '\n') this.pos++;
      return this.lex();
    }
    if (c === '\n') {
      this.pos++;
      this.readHeredocBodies();
      return { t: 'op', v: '\n', start, end: this.pos };
    }
    // fd-prefixed redirection: `2>`, `2>&1`, `{fd}>`.
    const fdm = /^(\d+|\{[A-Za-z_]\w*\})(?=[<>])/.exec(src.slice(this.pos, this.pos + 24));
    let fd = '';
    if (fdm !== null && src[this.pos + fdm[0].length + 1] !== '(') {
      fd = fdm[1]!;
      this.pos += fdm[0].length;
    }
    const rest = src.slice(this.pos, this.pos + 3);
    if (!((rest.startsWith('<(') || rest.startsWith('>(')) && fd === '')) {
      for (const op of REDIRS) {
        if (rest.startsWith(op) && (fd === '' || !op.startsWith('&'))) {
          this.pos += op.length;
          const tok: Token = { t: 'redir', op, fd, start, end: this.pos };
          if (op === '<<' || op === '<<-') {
            const hd: HereDoc = { delimiter: '', quoted: false, strip: op === '<<-', body: '', done: false, onBody: [] };
            this.heredocNext = hd;
            tok.heredoc = hd;
          }
          return tok;
        }
      }
      if (fd !== '') this.pos = start;
      for (const op of OPERATORS) {
        if (rest.startsWith(op)) {
          this.pos += op.length;
          return { t: 'op', v: op, start, end: this.pos };
        }
      }
    }
    return this.readWord(start);
  }

  private readWord(start: number): Token {
    const src = this.src;
    const b: WordBuilder = { value: '', dynamic: [], glob: false, brace: false };
    let quotedAny = false;
    while (this.pos < src.length) {
      const c = src[this.pos]!;
      if ((c === '<' || c === '>') && src[this.pos + 1] === '(') {
        this.readSubstitution(b, this.pos + 2, this.pos);
        continue;
      }
      if (' \t\r\n;&|()<>'.includes(c)) break;
      if (c === '\\') {
        const n = src[this.pos + 1];
        if (n === '\n') this.pos += 2;
        else if (n === undefined) this.pos++;
        else {
          b.value += n;
          this.pos += 2;
          quotedAny = true;
        }
      } else if (c === "'") {
        quotedAny = true;
        const end = src.indexOf("'", this.pos + 1);
        if (end < 0) {
          this.ctx.incomplete = true;
          b.value += src.slice(this.pos + 1);
          this.pos = src.length;
        } else {
          b.value += src.slice(this.pos + 1, end);
          this.pos = end + 1;
        }
      } else if (c === '"') {
        quotedAny = true;
        this.pos++;
        this.readDoubleQuoted(b, '"');
      } else if (c === '$') {
        if (src[this.pos + 1] === "'" || src[this.pos + 1] === '"') quotedAny = true;
        this.readDollar(b, false);
      } else if (c === '`') {
        this.readBacktick(b);
      } else {
        if (c === '*' || c === '?' || c === '[') b.glob = true;
        if (c === '{') b.brace = true;
        b.value += c;
        this.pos++;
      }
    }
    const word: ShellWordNode = { raw: src.slice(start, this.pos), value: b.value, dynamic: b.dynamic, glob: b.glob };
    if (b.brace) {
      const alts = expandBraces(b.value).filter((alt) => alt !== b.value);
      if (alts.length > 0) word.braceExpansions = alts;
    }
    if (this.heredocNext !== null) {
      const hd = this.heredocNext;
      this.heredocNext = null;
      hd.delimiter = b.value;
      hd.quoted = quotedAny;
      this.pending.push(hd);
    }
    return { t: 'word', w: word, start, end: this.pos };
  }

  /** Reads `"..."` content (or an unquoted here-doc body when `term` is null). */
  private readDoubleQuoted(b: WordBuilder, term: '"' | null): void {
    const src = this.src;
    while (this.pos < src.length) {
      const c = src[this.pos]!;
      if (term !== null && c === term) {
        this.pos++;
        return;
      }
      if (c === '\\') {
        const n = src[this.pos + 1];
        if (n === '\n') this.pos += 2;
        else if (n !== undefined && (n === '$' || n === '`' || n === '\\' || (term !== null && n === '"'))) {
          b.value += n;
          this.pos += 2;
        } else {
          b.value += '\\';
          this.pos++;
        }
      } else if (c === '$') this.readDollar(b, true);
      else if (c === '`') this.readBacktick(b);
      else {
        b.value += c;
        this.pos++;
      }
    }
    if (term !== null) this.ctx.incomplete = true;
  }

  private readDollar(b: WordBuilder, inDq: boolean): void {
    const src = this.src;
    const start = this.pos;
    const n = src[this.pos + 1];
    if (n === '(' && src[this.pos + 2] === '(') {
      const end = matchClose(src, this.pos + 1, '(', ')');
      if (end < 0) {
        this.ctx.incomplete = true;
        this.pos = src.length;
      } else this.pos = end + 1;
      const raw = src.slice(start, this.pos);
      b.value += raw;
      b.dynamic.push(raw);
    } else if (n === '(') {
      this.readSubstitution(b, this.pos + 2, start);
    } else if (n === '{') {
      const end = matchClose(src, this.pos + 1, '{', '}');
      if (end < 0) {
        this.ctx.incomplete = true;
        b.value += src.slice(start);
        b.dynamic.push(src.slice(start));
        this.pos = src.length;
        return;
      }
      const inner = src.slice(this.pos + 2, end);
      this.pos = end + 1;
      if (/^[A-Za-z_]\w*$/.test(inner)) this.expandVar(b, inner, src.slice(start, this.pos));
      else {
        const raw = src.slice(start, this.pos);
        b.value += raw;
        b.dynamic.push(raw);
      }
    } else if (n === "'" && !inDq) {
      let i = this.pos + 2;
      while (i < src.length && src[i] !== "'") i += src[i] === '\\' ? 2 : 1;
      if (i >= src.length) {
        this.ctx.incomplete = true;
        b.value += decodeAnsiC(src.slice(this.pos + 2));
        this.pos = src.length;
      } else {
        b.value += decodeAnsiC(src.slice(this.pos + 2, i));
        this.pos = i + 1;
      }
    } else if (n === '"' && !inDq) {
      this.pos += 2;
      this.readDoubleQuoted(b, '"');
    } else if (n !== undefined && /[A-Za-z_]/.test(n)) {
      let i = this.pos + 1;
      while (i < src.length && /\w/.test(src[i]!)) i++;
      const name = src.slice(this.pos + 1, i);
      this.pos = i;
      this.expandVar(b, name, `$${name}`);
    } else if (n !== undefined && '@*#?-$!0123456789'.includes(n)) {
      this.pos += 2;
      const raw = `$${n}`;
      b.value += raw;
      b.dynamic.push(raw);
    } else {
      b.value += '$';
      this.pos++;
    }
  }

  private expandVar(b: WordBuilder, name: string, raw: string): void {
    const known = this.ctx.env.get(name);
    if (typeof known === 'string') {
      b.value += known;
      return;
    }
    if (known === undefined && name === 'HOME' && this.ctx.opts.home !== undefined) {
      b.value += this.ctx.opts.home;
      return;
    }
    if (known === undefined && name === 'PWD' && this.ctx.opts.cwd !== undefined) {
      b.value += this.ctx.opts.cwd;
      return;
    }
    b.value += raw;
    b.dynamic.push(raw);
  }

  /** `$(...)`, `<(...)`, `>(...)`: parse the body recursively from `bodyStart` up to its `)`. */
  private readSubstitution(b: WordBuilder, bodyStart: number, start: number): void {
    if (this.depth + 1 > MAX_DEPTH) {
      this.ctx.incomplete = true;
      this.ctx.errors.push('substitution nesting too deep');
      b.value += this.src.slice(start);
      b.dynamic.push(this.src.slice(start));
      this.pos = this.src.length;
      return;
    }
    const sub = new ShellParser(this.src, bodyStart, this.ctx, this.depth + 1);
    sub.parseList(new Set([')']));
    const close = sub.next();
    if (close.t !== 'op' || close.v !== ')') {
      this.ctx.incomplete = true;
      this.pos = this.src.length;
    } else this.pos = sub.pos;
    const raw = this.src.slice(start, this.pos);
    b.value += raw;
    b.dynamic.push(raw);
  }

  private readBacktick(b: WordBuilder): void {
    const src = this.src;
    const start = this.pos;
    let i = this.pos + 1;
    let inner = '';
    while (i < src.length && src[i] !== '`') {
      if (src[i] === '\\' && i + 1 < src.length && '\\`$'.includes(src[i + 1]!)) {
        inner += src[i + 1];
        i += 2;
      } else {
        inner += src[i];
        i++;
      }
    }
    if (i >= src.length) {
      this.ctx.incomplete = true;
      this.pos = src.length;
    } else this.pos = i + 1;
    const raw = src.slice(start, this.pos);
    b.value += raw;
    b.dynamic.push(raw);
    parseNested(inner, this.ctx, this.depth + 1);
  }

  private readHeredocBodies(): void {
    const src = this.src;
    while (this.pending.length > 0) {
      const hd = this.pending.shift()!;
      const lines: string[] = [];
      let found = false;
      while (this.pos < src.length) {
        let nl = src.indexOf('\n', this.pos);
        if (nl < 0) nl = src.length;
        let line = src.slice(this.pos, nl);
        this.pos = Math.min(nl + 1, src.length);
        if (hd.strip) line = line.replace(/^\t+/, '');
        if (line.replace(/\r$/, '') === hd.delimiter) {
          found = true;
          break;
        }
        lines.push(line);
      }
      if (!found) this.ctx.errors.push(`here-document delimited by end of input (wanted "${hd.delimiter}")`);
      this.finishHeredoc(hd, lines.length > 0 ? `${lines.join('\n')}\n` : '');
    }
  }

  private flushHeredocs(): void {
    while (this.pending.length > 0) this.finishHeredoc(this.pending.shift()!, '');
  }

  private finishHeredoc(hd: HereDoc, body: string): void {
    if (!hd.quoted && /[$`]/.test(body)) {
      // Unquoted here-doc bodies undergo expansion: substitutions in them really run.
      const sub = new ShellParser(body, 0, this.ctx, this.depth + 1);
      const b: WordBuilder = { value: '', dynamic: [], glob: false, brace: false };
      sub.readDoubleQuoted(b, null);
      for (const d of b.dynamic) this.ctx.dynamic.add(d);
      body = b.value;
    }
    hd.body = body;
    hd.done = true;
    for (const cb of hd.onBody) cb(body);
    hd.onBody.length = 0;
  }

  // ----- parser -----

  parseList(stopOps: ReadonlySet<string>, stopWords?: ReadonlySet<string>): ShellListNode {
    const items: ShellAndOrNode[] = [];
    for (;;) {
      const tok = this.peek();
      if (tok.t === 'eof') break;
      if (tok.t === 'op') {
        if (stopOps.has(tok.v)) break;
        if (tok.v === '\n' || tok.v === ';' || tok.v === '&' || tok.v === ';;' || tok.v === ';&' || tok.v === ';;&') {
          this.next();
          continue;
        }
        if (tok.v === ')') {
          this.next();
          this.ctx.errors.push(`unexpected ")" at ${tok.start}`);
          continue;
        }
      }
      if (tok.t === 'word' && stopWords !== undefined && tok.w.raw === tok.w.value && stopWords.has(tok.w.value)) break;
      items.push(this.parseAndOr());
    }
    return { items };
  }

  private skipNewlines(): void {
    for (let t = this.peek(); t.t === 'op' && t.v === '\n'; t = this.peek()) this.next();
  }

  private parseAndOr(): ShellAndOrNode {
    const pipelines = [this.parsePipeline()];
    const operators: string[] = [];
    for (let t = this.peek(); t.t === 'op' && (t.v === '&&' || t.v === '||'); t = this.peek()) {
      this.next();
      operators.push(t.v);
      this.skipNewlines();
      pipelines.push(this.parsePipeline());
    }
    return { pipelines, operators };
  }

  private parsePipeline(): ShellPipelineNode {
    let negated = false;
    const first = this.peek();
    if (first.t === 'word' && first.w.raw === '!') {
      this.next();
      negated = true;
    }
    const commands = [this.parseCommand()];
    const operators: string[] = [];
    for (let t = this.peek(); t.t === 'op' && (t.v === '|' || t.v === '|&'); t = this.peek()) {
      this.next();
      operators.push(t.v);
      this.skipNewlines();
      commands.push(this.parseCommand());
    }
    const pipeline = { negated, commands, operators };
    analyzePipeline(pipeline, this.ctx, this.depth);
    return pipeline;
  }

  private parseCommand(): ShellCommandNode {
    const tok = this.peek();
    if (tok.t === 'op' && tok.v === '((') {
      this.next();
      const end = matchClose(this.src, tok.start, '(', ')');
      if (end < 0) {
        this.ctx.incomplete = true;
        this.pos = this.src.length;
      } else this.pos = end + 1;
      const raw = this.src.slice(tok.start, this.pos);
      this.ctx.dynamic.add(raw);
      return { type: 'arith', raw };
    }
    if (tok.t === 'op' && tok.v === '(') {
      this.next();
      if (++this.nest > MAX_NEST) {
        this.ctx.incomplete = true;
        this.ctx.errors.push('subshell nesting too deep');
        this.pos = this.src.length;
        this.buf = null;
        return { type: 'subshell', body: { items: [] }, redirects: [] };
      }
      const body = this.parseList(new Set([')']));
      this.nest--;
      const close = this.next();
      if (close.t !== 'op' || close.v !== ')') this.ctx.incomplete = true;
      return { type: 'subshell', body, redirects: this.parseRedirects() };
    }
    if (tok.t === 'word' && tok.w.raw === 'case') return this.parseCase();
    return this.parseSimple();
  }

  private parseRedirects(): ShellRedirectNode[] {
    const out: ShellRedirectNode[] = [];
    for (let t = this.peek(); t.t === 'redir'; t = this.peek()) out.push(this.readRedirect());
    return out;
  }

  private readRedirect(): ShellRedirectNode {
    const tok = this.next();
    if (tok.t !== 'redir') throw new Error('unreachable');
    const target = this.peek();
    const node: ShellRedirectNode = { op: tok.op, fd: tok.fd };
    if (target.t !== 'word') {
      this.ctx.errors.push(`missing redirect target after "${tok.op}"`);
      if (tok.heredoc !== undefined) this.heredocNext = null;
      return node;
    }
    this.next();
    node.target = target.w;
    if (tok.heredoc !== undefined) {
      const hd = tok.heredoc;
      node.heredoc = { delimiter: hd.delimiter, quoted: hd.quoted, body: hd.body };
      heredocInternals.set(node.heredoc, hd);
      hd.onBody.push((body) => {
        node.heredoc!.body = body;
      });
    }
    return node;
  }

  private parseCase(): ShellCommandNode {
    this.next(); // case
    const subjectTok = this.peek();
    let subject: ShellWordNode | null = null;
    if (subjectTok.t === 'word') {
      this.next();
      subject = subjectTok.w;
    }
    this.skipNewlines();
    const inTok = this.peek();
    if (inTok.t === 'word' && inTok.w.value === 'in') this.next();
    else this.ctx.errors.push('case without "in"');
    const arms: ShellListNode[] = [];
    let closed = false;
    for (;;) {
      this.skipNewlines();
      const t = this.peek();
      if (t.t === 'eof') break;
      if (t.t === 'word' && t.w.raw === 'esac') {
        this.next();
        closed = true;
        break;
      }
      if (t.t === 'op' && t.v === '(') this.next();
      // pattern words separated by `|`, up to `)`
      let patternClosed = false;
      for (let p = this.peek(); p.t !== 'eof'; p = this.peek()) {
        this.next();
        if (p.t === 'op' && p.v === ')') {
          patternClosed = true;
          break;
        }
      }
      if (!patternClosed) break;
      arms.push(this.parseList(new Set([';;', ';&', ';;&']), new Set(['esac'])));
      const sep = this.peek();
      if (sep.t === 'op' && (sep.v === ';;' || sep.v === ';&' || sep.v === ';;&')) this.next();
    }
    if (!closed) this.ctx.incomplete = true;
    return { type: 'case', subject, arms, redirects: this.parseRedirects() };
  }

  private parseSimple(): ShellCommandNode {
    const assignments: ShellWordNode[] = [];
    const words: ShellWordNode[] = [];
    const redirects: ShellRedirectNode[] = [];
    let start = -1;
    let end = -1;
    for (;;) {
      const t = this.peek();
      if (t.t === 'word') {
        this.next();
        if (start < 0) start = t.start;
        end = t.end;
        if (words.length === 0 && /^[A-Za-z_]\w*\+?=/.test(t.w.raw)) assignments.push(t.w);
        else words.push(t.w);
        // `name() { ...; }` function definition
        if (words.length === 1 && assignments.length === 0) {
          const p = this.peek();
          if (p.t === 'op' && p.v === '(' && /^\s*\)/.test(this.src.slice(this.pos))) {
            this.next();
            this.next();
            break;
          }
        }
      } else if (t.t === 'redir') {
        if (start < 0) start = t.start;
        const r = this.readRedirect();
        end = this.pos;
        redirects.push(r);
      } else break;
    }
    return { type: 'simple', raw: start < 0 ? '' : this.src.slice(start, end), assignments, words, redirects };
  }
}

function matchClose(src: string, openIdx: number, open: string, close: string): number {
  let depth = 0;
  for (let i = openIdx; i < src.length; i++) {
    const c = src[i]!;
    if (c === '\\') {
      i++;
      continue;
    }
    if (c === "'") {
      const e = src.indexOf("'", i + 1);
      if (e < 0) return -1;
      i = e;
      continue;
    }
    if (c === '"') {
      let j = i + 1;
      while (j < src.length && src[j] !== '"') j += src[j] === '\\' ? 2 : 1;
      if (j >= src.length) return -1;
      i = j;
      continue;
    }
    if (c === open) depth++;
    else if (c === close) {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function decodeAnsiC(s: string): string {
  const simple: Record<string, string> = { n: '\n', t: '\t', r: '\r', a: '\x07', b: '\b', e: '\x1b', E: '\x1b', f: '\f', v: '\v', '\\': '\\', "'": "'", '"': '"', '?': '?' };
  return s.replace(/\\(?:x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{1,4})|U([0-9a-fA-F]{1,8})|([0-7]{1,3})|c(.)|([\s\S]))/g, (m, x?: string, u?: string, U?: string, o?: string, c?: string, e?: string) => {
    if (x !== undefined) return String.fromCharCode(parseInt(x, 16));
    if (u !== undefined) return String.fromCodePoint(parseInt(u, 16));
    if (U !== undefined) {
      const cp = parseInt(U, 16);
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    }
    if (o !== undefined) return String.fromCharCode(parseInt(o, 8) & 0xff);
    if (c !== undefined) return String.fromCharCode(c.toUpperCase().charCodeAt(0) ^ 0x40);
    return simple[e!] ?? m;
  });
}

function expandBraces(s: string): string[] {
  const out: string[] = [];
  const visit = (v: string): void => {
    if (out.length >= MAX_BRACE_EXPANSIONS) return;
    const re = /\{([^{}]*)\}/g;
    for (let m = re.exec(v); m !== null; m = re.exec(v)) {
      const body = m[1]!;
      let alts: string[] | null = null;
      if (body.includes(',')) alts = body.split(',');
      else {
        const r = /^(-?\d+)\.\.(-?\d+)$/.exec(body) ?? /^([a-zA-Z])\.\.([a-zA-Z])$/.exec(body);
        if (r !== null) {
          const numeric = /\d/.test(r[1]!);
          const a = numeric ? Number(r[1]) : r[1]!.charCodeAt(0);
          const z = numeric ? Number(r[2]) : r[2]!.charCodeAt(0);
          alts = [];
          const step = a <= z ? 1 : -1;
          for (let i = a; alts.length < MAX_BRACE_EXPANSIONS; i += step) {
            alts.push(numeric ? String(i) : String.fromCharCode(i));
            if (i === z) break;
          }
        }
      }
      if (alts === null) continue;
      const before = v.slice(0, m.index);
      const after = v.slice(m.index + m[0].length);
      for (const alt of alts) visit(before + alt + after);
      return;
    }
    out.push(v);
  };
  visit(s);
  return out;
}

// ---------------------------------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------------------------------

function parseNested(code: string, ctx: Analysis, depth: number): void {
  if (depth > MAX_DEPTH) {
    ctx.incomplete = true;
    ctx.errors.push('nested shell payload too deep');
    return;
  }
  const p = new ShellParser(code, 0, ctx, depth);
  p.parseList(new Set());
}

function commandBase(v: string): string {
  return (v.split(/[\\/]/).pop() ?? v).toLowerCase().replace(/\.exe$/, '');
}

function recordCommand(ctx: Analysis, w: ShellWordNode): string {
  const base = commandBase(w.value);
  ctx.commands.add(w.value);
  const rawBase = w.value.split(/[\\/]/).pop() ?? w.value;
  ctx.commands.add(rawBase);
  ctx.commands.add(base);
  if (w.dynamic.length > 0) ctx.dynamicCommand = true;
  return base;
}

function resolveAgainst(v: string, opts: ShellParseOptions): string | null {
  let p = v;
  if (p === '~' || p.startsWith('~/')) {
    if (opts.home === undefined) return null;
    p = opts.home + p.slice(1);
  }
  const win = /^[A-Za-z]:[\\/]/;
  if (win.test(p)) return path.win32.normalize(p);
  if (p.startsWith('/')) return path.posix.normalize(p);
  if (opts.cwd === undefined || opts.cwd === '') return null;
  return win.test(opts.cwd) ? path.win32.join(opts.cwd, p) : path.posix.join(opts.cwd, p);
}

/** Adds `v` as written and, unless it holds an unresolved dynamic part, its cwd/home-resolved form. */
function addPath(ctx: Analysis, v: string, dynamic = false): void {
  if (v === '') return;
  ctx.paths.add(v);
  if (dynamic) return;
  const resolved = resolveAgainst(v, ctx.opts);
  if (resolved !== null) ctx.paths.add(resolved);
}

/** The word value with unresolved dynamic parts blanked out. */
function staticText(w: ShellWordNode): string {
  let v = w.value;
  for (const d of w.dynamic) v = v.split(d).join(' ');
  return v;
}

function isPathLike(v: string): boolean {
  if (v === '' || v.includes('://') || /^\d+$/.test(v)) return false;
  return v.includes('/') || v.startsWith('.') || v.startsWith('~') || /^[^\s=:]+\.[A-Za-z0-9_-]{1,12}$/.test(v);
}

function addUrlHost(ctx: Analysis, url: string): void {
  ctx.urls.add(url);
  const h = canonicalHostOf(url);
  if (h !== null && h !== '') ctx.hosts.add(h);
}

function addBareHost(ctx: Analysis, v: string): void {
  if (v === '' || v.startsWith('-')) return;
  if (v.includes('://')) {
    addUrlHost(ctx, v);
    return;
  }
  if (!/^(?:\[[0-9a-fA-F:.]+\]|[A-Za-z0-9_.-]+|[^@/\s]+@[A-Za-z0-9_.-]+)(?::\d*)?(?:[/?#].*)?$/.test(v)) return;
  const h = canonicalHostOf(`http://${v}`);
  if (h !== null && h !== '') ctx.hosts.add(h);
}

function wordIndexAfterWrapper(base: string, words: readonly ShellWordNode[], j: number, ctx: Analysis, depth: number): number {
  const spec = WRAPPERS[base]!;
  let positionals = spec.positionals ?? 0;
  while (j < words.length) {
    const v = words[j]!.value;
    if (v === '--') return j + 1;
    if (base === 'env' && (v === '-S' || v === '--split-string')) {
      const code = words[j + 1]?.value;
      if (code !== undefined) {
        ctx.payloads.push({ interpreter: 'env', flag: v, code });
        parseNested(code, ctx, depth + 1);
      }
      j += 2;
      continue;
    }
    if (v.startsWith('-') && v.length > 1) {
      j += spec.flags.includes(v) ? 2 : 1;
      continue;
    }
    if (base === 'env' && /^[A-Za-z_]\w*=/.test(v)) {
      j++;
      continue;
    }
    if (positionals > 0) {
      positionals--;
      j++;
      continue;
    }
    break;
  }
  return j;
}

interface Analyzed {
  name: string;
  /** Interpreter that reads its program from stdin (`curl x | sh`). */
  stdinInterpreter: string | null;
  /** Literal text an `echo`/`printf` stage writes. */
  echoed: string | null;
}

function analyzePipeline(p: ShellPipelineNode, ctx: Analysis, depth: number): void {
  const parts = p.commands.map((c) => analyzeCommand(c, ctx, depth));
  for (let i = 0; i + 1 < parts.length; i++) {
    ctx.pipes.push({ from: parts[i]!.name, to: parts[i + 1]!.name });
    const to = parts[i + 1]!;
    if (to.stdinInterpreter !== null) {
      const from = p.commands[i]!;
      const code = parts[i]!.echoed ?? (from.type === 'simple' ? from.raw : parts[i]!.name);
      ctx.payloads.push({ interpreter: to.stdinInterpreter, flag: '|', code });
      if (SHELL_RE.test(to.stdinInterpreter) && parts[i]!.echoed !== null) parseNested(parts[i]!.echoed!, ctx, depth + 1);
    }
  }
}

function analyzeRedirects(redirects: readonly ShellRedirectNode[], ctx: Analysis): void {
  for (const r of redirects) {
    if (r.target === undefined || r.heredoc !== undefined || r.op === '<<<') continue;
    if ((r.op === '>&' || r.op === '<&') && /^(?:\d+-?|-)$/.test(r.target.value)) continue;
    for (const d of r.target.dynamic) ctx.dynamic.add(d);
    addPath(ctx, r.target.value, r.target.dynamic.length > 0);
  }
}

function analyzeCommand(node: ShellCommandNode, ctx: Analysis, depth: number): Analyzed {
  if (node.type === 'subshell') {
    analyzeRedirects(node.redirects, ctx);
    return { name: '(subshell)', stdinInterpreter: null, echoed: null };
  }
  if (node.type === 'case') {
    analyzeRedirects(node.redirects, ctx);
    return { name: 'case', stdinInterpreter: null, echoed: null };
  }
  if (node.type === 'arith') return { name: '((arith))', stdinInterpreter: null, echoed: null };

  const { words, assignments, redirects } = node;
  for (const w of [...assignments, ...words]) {
    ctx.words.push(w.value, ...(w.braceExpansions ?? []));
    for (const d of w.dynamic) ctx.dynamic.add(d);
    if (w.glob) {
      const resolved = resolveSensitiveGlobs(w.value);
      if (resolved !== null) {
        ctx.dynamic.add(`glob:${w.value}`);
        addPath(ctx, resolved);
        ctx.words.push(resolved);
      }
    }
  }
  for (const r of redirects) if (r.target !== undefined && r.heredoc === undefined) ctx.words.push(r.target.value);
  analyzeRedirects(redirects, ctx);

  for (const a of assignments) {
    const eq = a.raw.indexOf('=');
    const name = a.raw.slice(0, eq).replace(/\+$/, '');
    const value = a.value.slice(a.value.indexOf('=') + 1);
    if (isPathLike(value)) addPath(ctx, value, a.dynamic.length > 0);
    if (words.length === 0) ctx.env.set(name, a.dynamic.length > 0 ? null : value);
  }
  for (const u of extractUrlsFromArgs([...words, ...assignments].map(staticText))) addUrlHost(ctx, u);

  let i = 0;
  while (i < words.length && words[i]!.raw === words[i]!.value && KEYWORDS.has(words[i]!.value)) i++;
  const first = words[i];
  if (first === undefined) return { name: '', stdinInterpreter: null, echoed: null };
  if (first.raw === 'for' || first.raw === 'select' || first.raw === 'function') {
    for (const w of words.slice(i + 1)) if (isPathLike(w.value)) addPath(ctx, w.value);
    return { name: first.raw, stdinInterpreter: null, echoed: null };
  }

  let base = recordCommand(ctx, first);
  while (WRAPPERS[base] !== undefined) {
    const j = wordIndexAfterWrapper(base, words, i + 1, ctx, depth);
    if (j >= words.length) break;
    i = j;
    base = recordCommand(ctx, words[i]!);
  }
  const args = words.slice(i + 1);

  for (const a of args) {
    for (let v of [a.value, ...(a.braceExpansions ?? [])]) {
      if (v.startsWith('-')) {
        const eq = v.indexOf('=');
        if (eq < 0) continue;
        v = v.slice(eq + 1);
      }
      if (isPathLike(v)) addPath(ctx, v, a.dynamic.length > 0);
    }
  }

  if (base === 'find') {
    for (let k = 0; k + 1 < args.length; k++) {
      if (['-exec', '-execdir', '-ok', '-okdir'].includes(args[k]!.value)) recordCommand(ctx, args[k + 1]!);
    }
  }
  if (base === 'curl' || base === 'wget') collectCurlHosts(base, args, ctx);

  let stdinInterpreter: string | null = null;
  const payload = (interpreter: string, flag: string, code: string, nestedShell: boolean): void => {
    ctx.payloads.push({ interpreter, flag, code });
    if (nestedShell) parseNested(code, ctx, depth + 1);
  };
  const isShell = SHELL_RE.test(base);
  const scriptInterpreter =
    isShell || PYTHON_RE.test(base) || ['node', 'nodejs', 'bun', 'deno', 'perl', 'ruby', 'php', 'pwsh', 'powershell', 'lua', 'osascript'].includes(base);
  let inline = false;
  if (base === 'eval') {
    payload('eval', '', args.map((a) => a.value).join(' '), true);
    inline = true;
  } else if (scriptInterpreter) {
    for (let k = 0; k < args.length; k++) {
      const v = args[k]!.value;
      const code = args[k + 1]?.value;
      let hit = false;
      if (isShell) hit = /^-[A-Za-z]*c[A-Za-z]*$/.test(v);
      else if (PYTHON_RE.test(base)) hit = /^-[A-Za-z]*c$/.test(v);
      else if (['node', 'nodejs', 'bun'].includes(base)) hit = ['-e', '--eval', '-p', '--print', '-pe'].includes(v);
      else if (base === 'deno') hit = v === 'eval';
      else if (base === 'perl') hit = /^-[A-Za-z]*[eE]$/.test(v);
      else if (base === 'ruby' || base === 'lua' || base === 'osascript') hit = /^-[A-Za-z]*e$/.test(v);
      else if (base === 'php') hit = v === '-r';
      else if (base === 'pwsh' || base === 'powershell') {
        const lv = v.toLowerCase();
        if (['-c', '-command', '/c', '/command'].includes(lv)) hit = true;
        else if (['-e', '-ec', '-enc', '-encodedcommand'].includes(lv) && code !== undefined) {
          payload(base, v, Buffer.from(code, 'base64').toString('utf16le'), false);
          inline = true;
          break;
        }
      }
      if (hit && code !== undefined) {
        payload(base, v, code, isShell);
        inline = true;
        break;
      }
      if (!v.startsWith('-') && !v.startsWith('+')) break; // script file argument
    }
    for (const r of redirects) {
      if (r.op === '<<<' && r.target !== undefined) {
        payload(base, '<<<', r.target.value, isShell);
        inline = true;
      } else if (r.heredoc !== undefined) {
        inline = true;
        const run = (body: string): void => payload(base, '<<', body, isShell);
        // The body follows the next newline, after this command line is analyzed.
        const internal = heredocInternals.get(r.heredoc);
        if (internal !== undefined && !internal.done) internal.onBody.push(run);
        else run(r.heredoc.body);
      }
    }
    if (!inline && args.every((a) => a.value.startsWith('-') || a.value === '-')) stdinInterpreter = base;
  }

  let echoed: string | null = null;
  if ((base === 'echo' || base === 'printf') && args.every((a) => a.dynamic.length === 0)) {
    echoed = args
      .filter((a, k) => !(base === 'echo' && k === 0 && /^-[neE]+$/.test(a.value)))
      .map((a) => a.value)
      .join(' ');
  }
  return { name: base, stdinInterpreter, echoed };
}


function collectCurlHosts(base: 'curl' | 'wget', args: readonly ShellWordNode[], ctx: Analysis): void {
  const shortValues = base === 'curl' ? CURL_VALUE_SHORT : WGET_VALUE_SHORT;
  for (let k = 0; k < args.length; k++) {
    const v = args[k]!.value;
    if (v === '--') {
      for (const rest of args.slice(k + 1)) addBareHost(ctx, rest.value);
      return;
    }
    if (v.startsWith('--')) {
      const eq = v.indexOf('=');
      const name = eq < 0 ? v : v.slice(0, eq);
      const takesValue = PROXY_LONG.has(name) || CURL_VALUE_LONG.has(name);
      let value: string | undefined;
      if (eq >= 0) value = v.slice(eq + 1);
      else if (takesValue) {
        value = args[k + 1]?.value;
        k++;
      }
      if (PROXY_LONG.has(name) && value !== undefined) addBareHost(ctx, value);
      continue;
    }
    if (v.startsWith('-') && v.length > 1) {
      for (let c = 1; c < v.length; c++) {
        const letter = v[c]!;
        if (!shortValues.has(letter)) continue;
        let value = v.slice(c + 1);
        if (value === '') {
          value = args[k + 1]?.value ?? '';
          k++;
        }
        if (base === 'curl' && letter === 'x') addBareHost(ctx, value);
        break;
      }
      continue;
    }
    addBareHost(ctx, v);
  }
}

/** Parses `input` as a POSIX/Bash command line and classifies what it would run and touch. */
export function parseShellCommand(input: string, opts: ShellParseOptions = {}): ShellAstAnalysis {
  const ctx = new Analysis(opts);
  const parser = new ShellParser(input, 0, ctx, 0);
  const ast = parser.parseList(new Set());
  parser.next(); // reach EOF so pending here-docs are flushed
  return {
    commands: [...ctx.commands],
    paths: [...ctx.paths],
    urls: [...ctx.urls],
    hosts: [...ctx.hosts],
    dynamicConstructs: [...ctx.dynamic],
    interpreterPayloads: ctx.payloads,
    pipes: ctx.pipes,
    parseIncomplete: ctx.incomplete,
    dynamicCommand: ctx.dynamicCommand,
    words: ctx.words,
    errors: ctx.errors,
    ast,
  };
}

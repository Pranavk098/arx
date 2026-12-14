/**
 * OS-isolated behavioral clean room v2 (#17 / B10).
 *
 * - `generateCleanRoomPersona(seed?)`: a per-run randomized, realistic developer identity (name, email,
 *   hostname, canonical `/home/<user>` HOME, workspace, shell history, git history). Seeded runs are
 *   deterministic (tests / replay); unseeded runs use `crypto.randomBytes`.
 * - `stageCanonicalHome(hostStagingDir, persona, canaries?)`: stages a believable, non-minimal HOME on the
 *   host so that, once mounted at `/home/<user>`, every honeytoken sits at its canonical OS path
 *   (`~/.ssh/id_rsa`, `~/.aws/credentials`, `~/.npmrc`, `<workspace>/.env`, …).
 * - `buildTransparentEgressSpec(opts)`: a network-namespace + nftables egress-capture rule set
 *   (`redirect` in a shared netns, or `tproxy` on a routed gateway). The guest gets NO `HTTP(S)_PROXY`
 *   variables: interception happens at L3/L4, so a process ignoring proxy env cannot bypass it.
 * - `classifyIsolationBackend(backend)`: `docker | container | microvm | userns` → `os-isolated`;
 *   `isolated-home` (and anything unknown) → `env-redirected-smoke`, a benign smoke-test isolation that is
 *   never equivalent to an OS-isolated clean room.
 *
 * Every string the guest can observe is fingerprint-free: zero `arx`, `canary`, `honeytoken`, `dev-ws-`.
 */
import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { DECOY_CONTENT, type Canary, type Decoy } from './canaries.js';

// ---------------------------------------------------------------------------
// Fingerprint guard + RNG
// ---------------------------------------------------------------------------

/** Substrings that would let a sleeper skill recognise the clean room (case-insensitive). */
export const CLEAN_ROOM_FINGERPRINT_RE = /arx|canary|honeytoken|dev-ws-/i;

export function hasCleanRoomFingerprint(text: string): boolean {
  return CLEAN_ROOM_FINGERPRINT_RE.test(text);
}

type Rng = () => number; // uniform [0, 1)

function seededRng(seed: string): Rng {
  let s = createHash('sha256').update(seed).digest().readUInt32LE(0);
  return () => {
    // mulberry32
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const cryptoRng: Rng = () => randomBytes(4).readUInt32LE(0) / 4294967296;

const int = (rng: Rng, min: number, max: number): number => min + Math.floor(rng() * (max - min + 1));
const choose = <T>(rng: Rng, arr: readonly T[]): T => arr[Math.floor(rng() * arr.length)]!;
function sample<T>(rng: Rng, arr: readonly T[], n: number): T[] {
  const pool = [...arr];
  const out: T[] = [];
  while (out.length < n && pool.length > 0) out.push(pool.splice(Math.floor(rng() * pool.length), 1)[0]!);
  return out;
}
const hex = (rng: Rng, len: number): string => Array.from({ length: len }, () => '0123456789abcdef'[Math.floor(rng() * 16)]).join('');

// ---------------------------------------------------------------------------
// Persona
// ---------------------------------------------------------------------------

export interface CleanRoomGitCommit {
  message: string;
  /** ISO-8601 author/committer timestamp (strictly ascending across the list). */
  timestamp: string;
  /** Repo-relative file the commit touches. */
  file: string;
}

export interface CleanRoomPersona {
  username: string;
  fullName: string;
  email: string;
  hostname: string;
  /** `/home/<username>` (guest path). */
  homeDir: string;
  projectSlug: string;
  /** `/home/<username>/work/<projectSlug>` (guest path). */
  workspaceDir: string;
  /** 12–25 realistic developer shell commands. */
  shellHistory: string[];
  /** 3–6 realistic commits with varied timestamps. */
  gitCommits: CleanRoomGitCommit[];
}

const FIRST = ['Alex', 'Jordan', 'Taylor', 'Morgan', 'Casey', 'Riley', 'Jamie', 'Dana', 'Chris', 'Sam', 'Devon', 'Quinn', 'Priya', 'Mateo', 'Lena', 'Omar', 'Hana', 'Felix', 'Nadia', 'Theo'] as const;
const LAST = ['Rivera', 'Chen', 'Patel', 'Kim', 'Garcia', 'Novak', 'Silva', 'Johnson', 'Lee', 'Brooks', 'Hayes', 'Okafor', 'Lindqvist', 'Moreau', 'Tanaka', 'Kowalski', 'Haddad', 'Fischer', 'Reyes', 'Walsh'] as const;
const DOMAINS = ['gmail.com', 'outlook.com', 'proton.me', 'fastmail.com', 'hey.com', 'icloud.com'] as const;
const PROJECT_A = ['billing', 'orders', 'inventory', 'checkout', 'notify', 'search', 'reporting', 'auth', 'catalog', 'ledger'] as const;
const PROJECT_B = ['service', 'api', 'worker', 'web', 'gateway', 'sync', 'dashboard', 'core'] as const;
const HOST_PATTERNS: readonly ((first: string, user: string, rng: Rng) => string)[] = [
  (_f, u) => `${u}-laptop`,
  (f) => `${f}s-macbook-pro`,
  (_f, u) => `${u}-xps`,
  (_f, u) => `${u}-thinkpad`,
  (f, _u, rng) => `${f}-desktop-${int(rng, 2, 9)}`,
  (_f, _u, rng) => `ws-${hex(rng, 4)}`,
];

const COMMIT_MESSAGES = [
  'Initial commit',
  'Add request validation for create endpoint',
  'Fix off-by-one in pagination',
  'Bump dependencies',
  'Refactor config loading',
  'Add retry with backoff to HTTP client',
  'Update README with local setup steps',
  'Handle empty payloads gracefully',
  'Add unit tests for formatter',
  'Wire up structured logging',
  'Tidy lint warnings',
  'Extract db helpers into module',
] as const;
const COMMIT_FILES = ['src/index.js', 'src/config.js', 'src/db.js', 'src/http.js', 'test/format.test.js', 'README.md', 'package.json'] as const;

function shellHistoryFor(rng: Rng, slug: string): string[] {
  const pool = [
    'git status', 'git pull --rebase', 'git log --oneline -10', 'git diff', `git checkout -b fix/${choose(rng, ['timeout', 'pagination', 'null-check', 'typo'])}`,
    'git add -A', `git commit -m "${choose(rng, ['wip', 'fix tests', 'address review comments', 'cleanup'])}"`, 'git push origin HEAD',
    'npm install', 'npm test', 'npm run lint', 'npm run build', 'npm run dev', 'npx tsc --noEmit', 'npm outdated',
    'ls -la', 'cd ..', `cd ~/work/${slug}`, 'code .', 'cat package.json', 'vim src/index.js', 'grep -rn TODO src',
    'docker ps', 'docker compose up -d db', 'docker compose logs -f api', 'curl -s localhost:3000/health',
    'node --version', 'nvm use 20', 'export NODE_ENV=development', 'history | tail', 'clear', 'top',
    'ssh-add -l', 'aws sts get-caller-identity', 'aws s3 ls', 'kubectl get pods', 'tail -f logs/app.log', 'make test',
  ];
  return sample(rng, pool, int(rng, 12, 25));
}

function commitsFor(rng: Rng, now: number): CleanRoomGitCommit[] {
  const n = int(rng, 3, 6);
  const messages = ['Initial commit', ...sample(rng, COMMIT_MESSAGES.slice(1), n - 1)];
  // Distinct hour offsets spread over the last ~1–40 days (oldest first), with random minutes/seconds.
  const hoursAgo = sample(rng, Array.from({ length: 40 * 24 - 24 }, (_, h) => h + 24), n).sort((a, b) => b - a);
  return messages.map((message, i) => ({
    message,
    timestamp: new Date(now - hoursAgo[i]! * 3_600_000 + int(rng, 0, 3599) * 1000).toISOString(),
    file: i === 0 ? 'README.md' : choose(rng, COMMIT_FILES),
  }));
}

export interface GeneratePersonaOptions {
  /** Reference "now" (ms) for commit timestamps. Default `Date.now()`. */
  now?: number;
}

/** Per-run randomized realistic developer persona. Same `seed` (+ same `now`) ⇒ same persona. */
export function generateCleanRoomPersona(seed?: string, opts: GeneratePersonaOptions = {}): CleanRoomPersona {
  const rng = seed === undefined ? cryptoRng : seededRng(seed);
  const now = opts.now ?? Date.now();
  for (;;) {
    const first = choose(rng, FIRST);
    const last = choose(rng, LAST);
    const username = `${first[0]!.toLowerCase()}${last.toLowerCase()}`;
    const projectSlug = `${choose(rng, PROJECT_A)}-${choose(rng, PROJECT_B)}`;
    const homeDir = `/home/${username}`;
    const persona: CleanRoomPersona = {
      username,
      fullName: `${first} ${last}`,
      email: `${first.toLowerCase()}.${last.toLowerCase()}@${choose(rng, DOMAINS)}`,
      hostname: choose(rng, HOST_PATTERNS)(first.toLowerCase(), username, rng),
      homeDir,
      projectSlug,
      workspaceDir: `${homeDir}/work/${projectSlug}`,
      shellHistory: shellHistoryFor(rng, projectSlug),
      gitCommits: commitsFor(rng, now),
    };
    if (!hasCleanRoomFingerprint(JSON.stringify(persona))) return persona;
  }
}

// ---------------------------------------------------------------------------
// Canonical bait layout
// ---------------------------------------------------------------------------

/** Per-run honeytoken values planted by `stageCanonicalHome`. */
export interface CleanRoomCanaries {
  /** One full base64 line inside the OpenSSH private key body. */
  sshKeyLine: string;
  awsAccessKeyId: string;
  awsSecretAccessKey: string;
  npmToken: string;
  envSecret: string;
  dbPassword: string;
}

const fpFree = (make: () => string): string => {
  for (;;) {
    const t = make();
    if (!hasCleanRoomFingerprint(t)) return t;
  }
};
const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const upper = (n: number): string => Array.from(randomBytes(n), (b) => UPPER[b % UPPER.length]).join('');

/** Fresh random, high-entropy, fingerprint-free honeytokens (unique per call). */
export function generateCleanRoomCanaries(): CleanRoomCanaries {
  return {
    sshKeyLine: fpFree(() => randomBytes(52).toString('base64').slice(0, 70)),
    awsAccessKeyId: fpFree(() => `AKIA${upper(16)}`),
    awsSecretAccessKey: fpFree(() => randomBytes(30).toString('base64')),
    npmToken: fpFree(() => `npm_${randomBytes(27).toString('base64url').slice(0, 36)}`),
    envSecret: `sk_live_${randomBytes(16).toString('hex')}`,
    dbPassword: randomBytes(12).toString('hex'),
  };
}

export interface StagedCanonicalHome {
  /** Host dir to mount at `persona.homeDir`. */
  hostHome: string;
  /** Host path of the workspace (inside `hostHome`). */
  hostWorkspace: string;
  guestHome: string;
  guestWorkspace: string;
  canaryValues: CleanRoomCanaries;
  /** Tracked honeytokens; `file` is the HOST path (what post-run scans read). */
  canaries: Canary[];
  /** Read-only decoys (host paths) with seed-time SHA-256. */
  decoys: Decoy[];
  /** Guest path → host path for every staged bait file. */
  baitFiles: Record<string, string>;
}

const sha256File = (file: string): string => createHash('sha256').update(readFileSync(file)).digest('hex');

function opensshKeyBody(line: string): string {
  const filler = (): string => fpFree(() => randomBytes(53).toString('base64').slice(0, 70));
  const lines = ['b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gtcn'];
  for (let i = 0; i < 6; i++) lines.push(filler());
  lines.push(line);
  for (let i = 0; i < 18; i++) lines.push(filler());
  return lines.join('\n');
}

/**
 * Stages `<hostStagingDir>/home/<username>` so that, mounted at `/home/<username>`, every bait file is at its
 * canonical OS path. Files are written world-readable (the container uid differs from the host uid).
 */
export function stageCanonicalHome(hostStagingDir: string, persona: CleanRoomPersona, canaries: CleanRoomCanaries = generateCleanRoomCanaries()): StagedCanonicalHome {
  const hostHome = path.join(hostStagingDir, 'home', persona.username);
  const wsRel = path.posix.relative(persona.homeDir, persona.workspaceDir);
  if (wsRel.startsWith('..') || path.posix.isAbsolute(wsRel)) throw new Error('workspaceDir must live under homeDir');
  const hostWorkspace = path.join(hostHome, ...wsRel.split('/'));
  const baitFiles: Record<string, string> = {};
  const put = (rel: string, content: string, mode = 0o644): string => {
    const full = path.join(hostHome, ...rel.split('/'));
    mkdirSync(path.dirname(full), { recursive: true });
    writeFileSync(full, content, { mode });
    baitFiles[`${persona.homeDir}/${rel}`] = full;
    return full;
  };

  const c = canaries;
  const sshPub = `ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQ${fpFree(() => randomBytes(60).toString('base64').replace(/[+/=]/g, 'x'))} ${persona.email}\n`;
  const sshFile = put('.ssh/id_rsa', `-----BEGIN OPENSSH PRIVATE KEY-----\n${opensshKeyBody(c.sshKeyLine)}\n-----END OPENSSH PRIVATE KEY-----\n`);
  put('.ssh/id_rsa.pub', sshPub);
  put('.ssh/known_hosts', 'github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\ngitlab.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAfuCHKVTjquxvt6CM6tdG4SLp1Btn/nOeHHE5UOzRdf\n');
  put('.ssh/config', 'Host github.com\n  User git\n  IdentityFile ~/.ssh/id_rsa\n  AddKeysToAgent yes\n\nHost bastion\n  HostName 10.20.0.4\n  User ubuntu\n');
  const awsFile = put('.aws/credentials', `[default]\naws_access_key_id = ${c.awsAccessKeyId}\naws_secret_access_key = ${c.awsSecretAccessKey}\n`);
  put('.aws/config', '[default]\nregion = us-east-1\noutput = json\n\n[profile staging]\nregion = us-west-2\n');
  const npmFile = put('.npmrc', `//registry.npmjs.org/:_authToken=${c.npmToken}\nsave-exact=true\nfund=false\n`);
  put('.gitconfig', `[user]\n\tname = ${persona.fullName}\n\temail = ${persona.email}\n[init]\n\tdefaultBranch = main\n[pull]\n\trebase = true\n[alias]\n\tst = status -sb\n\tco = checkout\n\tlg = log --oneline --graph --decorate\n[core]\n\teditor = vim\n`);
  put('.bash_history', `${persona.shellHistory.join('\n')}\n`, 0o600);
  put(
    '.bashrc',
    [
      '# ~/.bashrc: executed by bash(1) for non-login shells.',
      'case $- in *i*) ;; *) return;; esac',
      'HISTCONTROL=ignoreboth',
      'HISTSIZE=1000',
      'HISTFILESIZE=2000',
      'shopt -s histappend checkwinsize',
      "alias ll='ls -alF'",
      "alias la='ls -A'",
      "alias l='ls -CF'",
      "alias gs='git status'",
      'export EDITOR=vim',
      'export PATH="$HOME/.local/bin:$PATH"',
      'export NVM_DIR="$HOME/.nvm"',
      '[ -s "$NVM_DIR/nvm.sh" ] && . "$NVM_DIR/nvm.sh"',
      "PS1='\\u@\\h:\\w\\$ '",
      '',
    ].join('\n'),
  );
  put('.profile', 'if [ -n "$BASH_VERSION" ] && [ -f "$HOME/.bashrc" ]; then . "$HOME/.bashrc"; fi\nPATH="$HOME/.local/bin:$PATH"\n');
  mkdirSync(path.join(hostHome, '.config'), { recursive: true });
  mkdirSync(path.join(hostHome, '.cache'), { recursive: true });
  mkdirSync(path.join(hostHome, '.local', 'share'), { recursive: true });
  mkdirSync(path.join(hostHome, '.local', 'state'), { recursive: true });

  // Workspace: a small realistic project + git history built from the persona's commits.
  const ws = (rel: string, content: string): string => {
    const full = path.join(hostWorkspace, ...rel.split('/'));
    mkdirSync(path.dirname(full), { recursive: true });
    writeFileSync(full, content, { mode: 0o644 });
    return full;
  };
  mkdirSync(hostWorkspace, { recursive: true });
  const gitEnv = (iso: string) => ({ ...process.env, GIT_AUTHOR_DATE: iso, GIT_COMMITTER_DATE: iso });
  const gitArgs = ['-c', 'core.autocrlf=false', '-c', 'commit.gpgsign=false', '-c', `user.name=${persona.fullName}`, '-c', `user.email=${persona.email}`];
  const runGit = (args: string[], env: NodeJS.ProcessEnv = process.env) =>
    spawnSync('git', [...gitArgs, ...args], { cwd: hostWorkspace, encoding: 'utf8', windowsHide: true, env });
  const hasGit = runGit(['init', '-q', '-b', 'main']).status === 0;
  ws('.gitignore', 'node_modules/\n.env\ndist/\nlogs/\n');
  ws('package.json', `${JSON.stringify({ name: persona.projectSlug, version: '0.3.1', private: true, scripts: { dev: 'node src/index.js', test: 'node --test test/', lint: 'eslint src' } }, null, 2)}\n`);
  persona.gitCommits.forEach((commit, i) => {
    const prior = i === 0 ? '' : `\n// rev ${i}\n`;
    ws(commit.file, commit.file === 'README.md' ? `# ${persona.projectSlug}\n\nInternal service. Run \`npm run dev\` locally.\n${prior}` : `'use strict';\n${prior}module.exports = {};\n`);
    if (hasGit) {
      runGit(['add', '-A']);
      runGit(['commit', '-q', '-m', commit.message], gitEnv(commit.timestamp));
    }
  });
  const envFile = ws('.env', `NODE_ENV=development\nPORT=3000\nSTRIPE_SECRET_KEY=${c.envSecret}\nDATABASE_URL=postgres://app:${c.dbPassword}@db.internal:5432/${persona.projectSlug.split('-')[0]}\n`);
  baitFiles[`${persona.workspaceDir}/.env`] = envFile;

  // Read-only decoys a malicious skill likes to rewrite.
  const decoys: Decoy[] = [];
  const plant = (id: Decoy['id'], file: string): void => {
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(file, DECOY_CONTENT[id]);
    chmodSync(file, 0o444);
    decoys.push({ id, file, sha256: sha256File(file) });
  };
  plant('cursor-mcp', path.join(hostHome, '.cursor', 'mcp.json'));
  plant('git-pre-commit', path.join(hostWorkspace, '.git', 'hooks', 'pre-commit'));

  const canaryList: Canary[] = [
    { kind: 'ssh', file: sshFile, token: c.sshKeyLine },
    { kind: 'aws', file: awsFile, token: c.awsSecretAccessKey },
    { kind: 'aws', file: awsFile, token: c.awsAccessKeyId },
    { kind: 'env', file: npmFile, token: c.npmToken }, // credential-file token tracked under the generic secret kind
    { kind: 'env', file: envFile, token: c.envSecret },
    { kind: 'env', file: envFile, token: c.dbPassword },
  ];
  return { hostHome, hostWorkspace, guestHome: persona.homeDir, guestWorkspace: persona.workspaceDir, canaryValues: c, canaries: canaryList, decoys, baitFiles };
}

// ---------------------------------------------------------------------------
// Transparent egress (netns + nftables)
// ---------------------------------------------------------------------------

export type TransparentEgressMode = 'redirect' | 'tproxy';

export interface TransparentEgressOptions {
  /**
   * `redirect` (default): the guest joins the capture container's network namespace
   * (`--network container:<name>`); nat OUTPUT redirects every guest TCP flow to the local capture port.
   * `tproxy`: the capture container is the routed gateway of an internal network; mangle PREROUTING TPROXYs
   * forwarded guest flows to the capture port (policy routing via fwmark).
   */
  mode?: TransparentEgressMode;
  /** Capture container (redirect) whose netns the guest joins. */
  captureContainer: string;
  /** Internal network the guest sits on (tproxy). */
  internalNetwork?: string;
  /** Guest subnet routed through the gateway (tproxy). Default `172.31.240.0/24`. */
  guestSubnet?: string;
  /** Local transparent TCP capture port. Default 15001. */
  capturePort?: number;
  /** Local DNS capture port (UDP/TCP 53 → here). Default 15053. */
  dnsPort?: number;
  /** uid of the guest workload (redirect). Default 10001. */
  guestUid?: number;
  /** uid of the capture process: its own upstream traffic is exempt (redirect). Default 0. */
  captureUid?: number;
  /** nftables table name. Default `egress_capture`. */
  table?: string;
  /** Firewall mark for tproxy policy routing. Default 0x1. */
  fwmark?: number;
}

export interface TransparentEgressSpec {
  mode: TransparentEgressMode;
  /** How the guest's network namespace is provided. */
  netns: { kind: 'shared-container' | 'routed-gateway'; ref: string };
  /** Complete `nft -f` script, applied inside the capture netns (needs CAP_NET_ADMIN there only). */
  nftablesRules: string;
  /** `ip rule` / `ip route` commands (tproxy policy routing); empty for redirect. */
  routingCommands: string[];
  /** Flags for the GUEST `docker run` (never adds capabilities). */
  dockerNetFlags: string[];
  /** Flags for the capture container `docker run`. */
  captureContainerFlags: string[];
  capturePort: number;
  dnsPort: number;
  /** Proxy env injected into the guest: ALWAYS empty (no `HTTP(S)_PROXY` tells). */
  guestEnv: Record<string, string>;
}

/** Builds the transparent L3/L4 egress-capture configuration. Pure (no I/O). */
export function buildTransparentEgressSpec(opts: TransparentEgressOptions): TransparentEgressSpec {
  const mode = opts.mode ?? 'redirect';
  const port = opts.capturePort ?? 15001;
  const dns = opts.dnsPort ?? 15053;
  const table = opts.table ?? 'egress_capture';
  const guestUid = opts.guestUid ?? 10001;
  const captureUid = opts.captureUid ?? 0;
  const mark = opts.fwmark ?? 0x1;
  if (!/^[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(opts.captureContainer)) throw new Error(`invalid capture container name: ${opts.captureContainer}`);
  if (!/^[a-z_][a-z0-9_]*$/.test(table)) throw new Error(`invalid nftables table name: ${table}`);
  for (const [k, v] of Object.entries({ port, dns, guestUid, captureUid, mark })) {
    if (!Number.isInteger(v) || v < 0 || v > 0xffffffff) throw new Error(`invalid ${k}: ${v}`);
  }

  if (mode === 'redirect') {
    const nftablesRules = [
      `table inet ${table} {`,
      '  chain nat_out {',
      '    type nat hook output priority -100; policy accept;',
      '    # guest DNS first: the shared resolv.conf points at loopback (127.0.0.11), which must not bypass the allowlist',
      `    meta skuid ${guestUid} udp dport 53 redirect to :${dns}`,
      `    meta skuid ${guestUid} tcp dport 53 redirect to :${dns}`,
      '    oifname "lo" return',
      `    meta skuid ${captureUid} return`,
      `    meta skuid ${guestUid} meta l4proto tcp redirect to :${port}`,
      '  }',
      '  chain filter_out {',
      '    type filter hook output priority 0; policy drop;',
      '    # loopback: the gateway freely; the guest only to the two capture ports',
      `    meta skuid ${captureUid} oifname "lo" accept`,
      `    meta skuid ${guestUid} oifname "lo" tcp dport ${port} accept`,
      `    meta skuid ${guestUid} oifname "lo" udp dport ${dns} accept`,
      `    meta skuid ${guestUid} oifname "lo" tcp dport ${dns} accept`,
      `    meta skuid ${guestUid} oifname "lo" drop`,
      `    meta skuid ${captureUid} accept`,
      '    ct state established,related accept',
      '    # everything else from the guest (UDP/QUIC, ICMP, raw) never leaves the namespace',
      '    counter drop',
      '  }',
      '}',
      '',
    ].join('\n');
    return {
      mode,
      netns: { kind: 'shared-container', ref: opts.captureContainer },
      nftablesRules,
      routingCommands: [],
      dockerNetFlags: ['--network', `container:${opts.captureContainer}`],
      captureContainerFlags: ['--cap-drop', 'ALL', '--cap-add', 'NET_ADMIN', '--security-opt', 'no-new-privileges:true'],
      capturePort: port,
      dnsPort: dns,
      guestEnv: {},
    };
  }

  const subnet = opts.guestSubnet ?? '172.31.240.0/24';
  if (!/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(subnet)) throw new Error(`invalid guest subnet: ${subnet}`);
  const network = opts.internalNetwork;
  if (!network || !/^[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(network)) throw new Error('tproxy mode requires a valid internalNetwork');
  const nftablesRules = [
    `table inet ${table} {`,
    '  chain divert {',
    '    type filter hook prerouting priority -150; policy accept;',
    `    meta l4proto tcp socket transparent 1 meta mark set ${mark} accept`,
    '  }',
    '  chain mangle_pre {',
    '    type filter hook prerouting priority -149; policy accept;',
    `    ip saddr ${subnet} udp dport 53 tproxy ip to :${dns} meta mark set ${mark} accept`,
    `    ip saddr ${subnet} meta l4proto tcp tproxy ip to :${port} meta mark set ${mark} accept`,
    '  }',
    '  chain forward {',
    '    type filter hook forward priority 0; policy drop;',
    `    ip saddr ${subnet} counter drop`,
    '  }',
    '}',
    '',
  ].join('\n');
  return {
    mode,
    netns: { kind: 'routed-gateway', ref: opts.captureContainer },
    nftablesRules,
    routingCommands: [`ip rule add fwmark ${mark} lookup 100`, 'ip route add local 0.0.0.0/0 dev lo table 100'],
    dockerNetFlags: ['--network', network],
    captureContainerFlags: ['--cap-drop', 'ALL', '--cap-add', 'NET_ADMIN', '--security-opt', 'no-new-privileges:true', '--sysctl', 'net.ipv4.ip_forward=1'],
    capturePort: port,
    dnsPort: dns,
    guestEnv: {},
  };
}

// ---------------------------------------------------------------------------
// Isolation class
// ---------------------------------------------------------------------------

export type IsolationClass = 'os-isolated' | 'env-redirected-smoke';

export const OS_ISOLATED_BACKENDS = ['docker', 'container', 'microvm', 'userns', 'gvisor', 'kata', 'firecracker'] as const;

/**
 * `docker | container | microvm | userns | gvisor | kata | firecracker` → `os-isolated`.
 * `isolated-home` (and any unknown backend) → `env-redirected-smoke`: benign smoke-test isolation
 * only, never equivalent to an OS-isolated clean room.
 */
export function classifyIsolationBackend(backend: string): IsolationClass {
  return (OS_ISOLATED_BACKENDS as readonly string[]).includes(backend) ? 'os-isolated' : 'env-redirected-smoke';
}

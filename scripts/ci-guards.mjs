#!/usr/bin/env node
/**
 * ARX CI invariant guards. Exits 1 on any violation.
 *
 *   1. legal-wording  (ADR-004, I-5): no warranty/certification claims in packages/*\/src.
 *      Comment-only lines are allowed (they may explain the ban); test files are skipped.
 *   2. cloud-sdk-leak (SYSTEM-BUILD-ARCHITECTURE §0.2): core packages never import or
 *      depend on cloud SDKs or dockerode.
 *   3. ir-boundary    (I-1): packages other than `ir` consume IR only via the `@arx-sec/ir`
 *      entrypoint — no deep/relative imports into packages/ir, no redefined IR contracts.
 *   4. dependabot-toolchain-majors (L-013): no Dependabot npm group covering toolchain deps
 *      imported by shipped code (typescript, @types/node) may allow major updates.
 *
 * Usage: node scripts/ci-guards.mjs [--root <repoRoot>]
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const FORBIDDEN_PHRASES = [
  'HIPAA-certified',
  'SOC 2 certified',
  'SOC2 certified',
  'guaranteed compliant',
  'legally certified',
];

export const CORE_PACKAGES = [
  'adapters',
  'attest',
  'cedar-proxy',
  'cli',
  'control-registry',
  'enterprise-sinks',
  'eval-engine',
  'hardener',
  'ir',
  'mcp-ingest',
  'oscal-export',
  'remediation-harness',
  'sandbox',
  'static-gate',
  'verifier-kernel',
  'workflow-scanner',
];

export const FORBIDDEN_MODULE_RE = /^(?:@aws-sdk\/|@google-cloud\/|@azure\/|@opentelemetry\/|dockerode$|pg$)/;

const SOURCE_EXT = new Set(['.ts', '.mts', '.cts', '.tsx', '.js', '.mjs', '.cjs', '.jsx', '.json', '.md', '.rego', '.yaml', '.yml']);
const CODE_EXT = new Set(['.ts', '.mts', '.cts', '.tsx', '.js', '.mjs', '.cjs', '.jsx']);
const TEST_FILE_RE = /\.(test|spec)\.[cm]?[jt]sx?$/;
const IR_CONTRACT_NAMES = 'CapabilityIR|PolicyPack|EvalTask|DeltaScorecard|HardeningPatch|AttestationBundle|AssetSnapshot|ScopeDecision|PopulationManifest|ObservationRecord';
const IR_REDEFINITION_RE = new RegExp(
  `\\b(?:(?:const|let|var)\\s+(?:${IR_CONTRACT_NAMES})Schema\\s*=|(?:interface|type)\\s+(?:${IR_CONTRACT_NAMES})\\b\\s*[={<])`,
);
const IMPORT_SPEC_RE = /(?:\bfrom\s*|\bimport\s*\(\s*|\brequire\s*\(\s*|^\s*import\s+)['"]([^'"]+)['"]/gm;

const phraseRes = FORBIDDEN_PHRASES.map((p) => ({
  phrase: p,
  re: new RegExp(p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/[\s-]+/g, '[\\s-]*'), 'gi'),
}));

// README-only direct prohibition/negation: the cue must immediately govern the phrase
// (within a short preceding window), so "no config and is HIPAA certified" or
// "Not only fast: SOC 2 certified" are still violations.
const README_NEGATION_WINDOW = 24;
const README_DIRECT_NEGATION_RE =
  /(?:^|[^A-Za-z0-9])(?:not|never|no|nor|without|avoid|forbids?|forbidden|prohibits?|prohibited|bans?|banned|cannot|can't|don't|do\s+not|does\s+not|must\s+not|shall\s+not|refuses?|refused|rejects?|rejected|disallows?|disallowed)(?:\s+(?:a\s+|an\s+|the\s+)?(?:claims?|claiming|uses?|using|writes?|writing|says?|saying|asserts?|asserting|states?|stating|makes?|making|emits?|emitting|presents?|presenting|calls?|calling|describes?|describing|labels?|labeling|marks?|marking|warrants?|warranting))?\s*$/i;

function directlyNegatedInReadme(line, matchIndex) {
  const raw = line
    .slice(Math.max(0, matchIndex - README_NEGATION_WINDOW), matchIndex)
    .replace(/['"`“‘’]+$/u, '')
    .trimEnd();
  return README_DIRECT_NEGATION_RE.test(raw);
}

function walk(dir, out = []) {
  if (!existsSync(dir)) return out;
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name === 'dist' || name.startsWith('.')) continue;
    const full = path.join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else out.push(full);
  }
  return out;
}

function listPackages(root) {
  const pkgs = path.join(root, 'packages');
  if (!existsSync(pkgs)) return [];
  return readdirSync(pkgs).filter((n) => statSync(path.join(pkgs, n)).isDirectory());
}

const isCommentLine = (line) => /^\s*(?:\/\/|\/\*|\*|#|<!--)/.test(line);
const rel = (root, f) => path.relative(root, f).split(path.sep).join('/');

function wordingViolations(line, source, { allowProhibition = false } = {}) {
  const violations = [];
  for (const { phrase, re } of phraseRes) {
    re.lastIndex = 0;
    let match;
    while ((match = re.exec(line)) !== null) {
      if (!(allowProhibition && directlyNegatedInReadme(line, match.index))) {
        violations.push(`${source}: forbidden warranty wording "${phrase}"`);
      }
      if (match[0].length === 0) re.lastIndex += 1;
    }
  }
  return violations;
}

export function checkLegalWording(root) {
  const violations = [];
  for (const pkg of listPackages(root)) {
    for (const file of walk(path.join(root, 'packages', pkg, 'src'))) {
      if (!SOURCE_EXT.has(path.extname(file)) || TEST_FILE_RE.test(file)) continue;
      readFileSync(file, 'utf8').split(/\r?\n/).forEach((line, i) => {
        if (isCommentLine(line)) return;
        violations.push(...wordingViolations(line, `${rel(root, file)}:${i + 1}`));
      });
    }
    const manifest = path.join(root, 'packages', pkg, 'package.json');
    if (existsSync(manifest)) {
      try {
        const json = JSON.parse(readFileSync(manifest, 'utf8'));
        if (typeof json.description === 'string') {
          violations.push(...wordingViolations(json.description, `${rel(root, manifest)}: description`));
        }
      } catch {
        // Malformed manifests are outside this guard; package tooling reports them.
      }
    }
  }
  const readme = path.join(root, 'README.md');
  if (existsSync(readme)) {
    readFileSync(readme, 'utf8').split(/\r?\n/).forEach((line, i) => {
      violations.push(...wordingViolations(line, `${rel(root, readme)}:${i + 1}`, { allowProhibition: true }));
    });
  }
  return violations;
}

function importsOf(text) {
  return [...text.matchAll(IMPORT_SPEC_RE)].map((m) => m[1]);
}

function hasWorkspaceManifest(root) {
  const manifest = path.join(root, 'package.json');
  if (!existsSync(manifest)) return false;
  try {
    const json = JSON.parse(readFileSync(manifest, 'utf8'));
    return Array.isArray(json.workspaces) && json.workspaces.includes('packages/*');
  } catch {
    return false;
  }
}

// Tiny fake-repo fixtures (<=3 package dirs, no workspace manifest) are treated as partial,
// so only real workspace roots / full package inventories enforce the complete 16-package set.
function isFullWorkspace(root, actual = listPackages(root)) {
  return hasWorkspaceManifest(root) || actual.length > 3;
}

export function checkPackageInventory(root) {
  const violations = [];
  const packagesDir = path.join(root, 'packages');
  const actual = existsSync(packagesDir) ? listPackages(root) : [];
  for (const pkg of actual) {
    if (!CORE_PACKAGES.includes(pkg)) {
      violations.push(`packages/${pkg}: unexpected package directory — register it in CORE_PACKAGES so guards cover it`);
    }
  }
  if (isFullWorkspace(root, actual)) {
    for (const pkg of CORE_PACKAGES) {
      if (!actual.includes(pkg)) violations.push(`packages/${pkg}: listed in CORE_PACKAGES but directory is missing`);
    }
  }
  return violations;
}

export function checkCloudSdkLeak(root) {
  const violations = [];
  const actual = listPackages(root);
  const full = isFullWorkspace(root, actual);
  // Full workspace roots scan every package dir (all 16 + any unexpected); partial fixtures
  // keep the legacy sandbox carve-out unless the workspace manifest is present.
  const scan = actual.filter((pkg) => full || pkg !== 'sandbox');
  for (const pkg of scan) {
    const dir = path.join(root, 'packages', pkg);
    const manifest = path.join(dir, 'package.json');
    if (existsSync(manifest)) {
      const json = JSON.parse(readFileSync(manifest, 'utf8'));
      for (const field of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']) {
        for (const dep of Object.keys(json[field] ?? {})) {
          if (FORBIDDEN_MODULE_RE.test(dep)) violations.push(`${rel(root, manifest)}: ${field} declares forbidden "${dep}"`);
        }
      }
    }
    for (const file of walk(path.join(dir, 'src'))) {
      if (!CODE_EXT.has(path.extname(file))) continue;
      for (const spec of importsOf(readFileSync(file, 'utf8'))) {
        if (FORBIDDEN_MODULE_RE.test(spec)) violations.push(`${rel(root, file)}: core package imports forbidden "${spec}"`);
      }
    }
  }
  return violations;
}

export function checkIrBoundary(root) {
  const violations = [];
  for (const pkg of listPackages(root)) {
    if (pkg === 'ir') continue;
    const pkgDir = path.join(root, 'packages', pkg);
    for (const file of walk(pkgDir)) {
      if (!CODE_EXT.has(path.extname(file))) continue;
      const text = readFileSync(file, 'utf8');
      for (const spec of importsOf(text)) {
        if (/^@arx-sec\/ir\/(?!schemas\/)/.test(spec)) {
          violations.push(`${rel(root, file)}: deep import "${spec}" — import from "@arx-sec/ir"`);
        } else if (spec.startsWith('.')) {
          const target = path.resolve(path.dirname(file), spec);
          if (target === path.join(root, 'packages', 'ir') || target.startsWith(path.join(root, 'packages', 'ir') + path.sep)) {
            violations.push(`${rel(root, file)}: relative import "${spec}" reaches into packages/ir — import from "@arx-sec/ir"`);
          }
        }
      }
      text.split(/\r?\n/).forEach((line, i) => {
        if (!isCommentLine(line) && IR_REDEFINITION_RE.test(line)) {
          violations.push(`${rel(root, file)}:${i + 1}: redefines an IR contract — import it from "@arx-sec/ir"`);
        }
      });
    }
  }
  return violations;
}

export const TOOLCHAIN_PROTECTED_DEPS = ['typescript', '@types/node'];

const unquote = (s) => s.replace(/^['"]|['"]$/g, '');

function flowList(value) {
  const m = /^\[(.*)\]$/.exec(value.trim());
  if (!m) return null;
  return m[1].split(',').map((s) => unquote(s.trim())).filter(Boolean);
}

// Minimal indent-based parser for the dependabot.yml subset: for every npm ecosystem entry,
// each group's name, `patterns` and `update-types`, plus each `ignore` entry's
// `dependency-name` and `update-types` (block or flow lists). List values stay null when
// omitted — which matters, because Dependabot then defaults to allowing majors (groups) or
// ignoring all updates (ignore entries).
export function parseDependabotConfig(text) {
  const lines = text
    .split(/\r?\n/)
    .map((raw) => ({ indent: raw.length - raw.trimStart().length, text: raw.trim() }))
    .filter((l) => l.text !== '' && !l.text.startsWith('#'));
  const config = { groups: [], ignores: [], npmEntry: false };
  let ecosystem = null;
  let blockKind = null; // 'groups' | 'ignore'
  let blockIndent = -1;
  let childIndent = -1;
  let current = null;
  let section = null;
  const resetBlock = () => {
    blockKind = null;
    blockIndent = childIndent = -1;
    current = null;
    section = null;
  };
  const startList = (key, value) => {
    section = key;
    if (value !== undefined && value.trim() !== '') {
      const parsed = flowList(value);
      if (parsed) current[section] = parsed;
      section = null;
    }
  };
  for (const { indent, text } of lines) {
    const eco = /^-\s+package-ecosystem:\s*(.+)$/.exec(text);
    if (eco) {
      config.npmEntry = config.npmEntry || unquote(eco[1]) === 'npm';
      ecosystem = unquote(eco[1]);
      resetBlock();
      continue;
    }
    if (ecosystem !== 'npm') continue;
    if (blockIndent >= 0 && indent <= blockIndent) resetBlock();
    const item = /^-\s+(.+)$/.exec(text);
    const bare = item ? item[1] : text;
    const key = /^(("[^"]*"|'[^']*'|[^:\s][^:]*)):(?:\s+(.*))?$/.exec(bare);
    if (key && !blockKind && key[3] === undefined && (key[1] === 'groups' || key[1] === 'ignore')) {
      blockKind = key[1];
      blockIndent = indent;
      current = null;
      section = null;
      continue;
    }
    if (!blockKind) continue;
    if (key && indent > blockIndent) {
      if (childIndent < 0) childIndent = indent;
      if (indent === childIndent) {
        if (blockKind === 'groups') {
          current = { name: unquote(key[1]), patterns: [], updateTypes: null };
          config.groups.push(current);
          section = null;
        } else if (item && key[1] === 'dependency-name') {
          current = { name: unquote(key[3] ?? ''), updateTypes: null };
          config.ignores.push(current);
          section = null;
        } else if (item) {
          current = { name: unquote(key[1]), updateTypes: null };
          config.ignores.push(current);
          section = null;
        } else {
          section = null; // non-item key at entry level — not a valid ignore entry
        }
        continue;
      }
      const name = unquote(key[1]);
      if (!current) {
        section = null;
      } else if (blockKind === 'groups' && name === 'patterns') {
        startList('patterns', key[3]);
      } else if (name === 'update-types') {
        startList('updateTypes', key[3]);
      } else if (blockKind === 'ignore' && name === 'dependency-name') {
        current.name = unquote(key[3] ?? '');
        section = null;
      } else {
        section = null; // unrelated deeper key (e.g. exclude-patterns)
      }
      continue;
    }
    if (item && !key) {
      // Plain scalar list item: a list value when a section is open, otherwise a
      // bare-name ignore entry ("- some-dep" ignores all updates for that dep).
      if (section && current) {
        if (current[section] === null) current[section] = [];
        current[section].push(unquote(bare));
      } else if (blockKind === 'ignore' && !section) {
        current = { name: unquote(bare), updateTypes: null };
        config.ignores.push(current);
      }
      continue;
    }
  }
  return config;
}

// L-013: toolchain deps whose API is imported by shipped code must never get automated
// major updates. groups.*.update-types alone does NOT stop individual major PRs, so the
// npm ignore: block must also ignore version-update:semver-major for every protected dep.
export function checkDependabotToolchainMajors(root) {
  const file = path.join(root, '.github', 'dependabot.yml');
  if (!existsSync(file)) return [];
  const config = parseDependabotConfig(readFileSync(file, 'utf8'));
  const violations = [];
  for (const group of config.groups) {
    const covered = group.patterns.filter((p) => p === '*' || TOOLCHAIN_PROTECTED_DEPS.includes(p));
    if (covered.length > 0 && (group.updateTypes === null || group.updateTypes.includes('major'))) {
      violations.push(`.github/dependabot.yml: npm group "${group.name}" covers ${covered.map((p) => `"${p}"`).join(', ')} and allows major updates — pin update-types: ["minor", "patch"]`);
    }
  }
  if (config.npmEntry) {
    for (const dep of TOOLCHAIN_PROTECTED_DEPS) {
      const matching = config.ignores.filter((e) => e.name === dep || e.name === '*');
      const blocksMajor = matching.some((e) => e.updateTypes === null || e.updateTypes.includes('version-update:semver-major'));
      if (matching.length === 0) {
        violations.push(`.github/dependabot.yml: npm ignore block is missing "${dep}" — add dependency-name "${dep}" with update-types ["version-update:semver-major"] (groups.update-types alone does not stop individual major PRs)`);
      } else if (!blocksMajor) {
        violations.push(`.github/dependabot.yml: npm ignore entry for "${dep}" lacks "version-update:semver-major" — majors still open individual PRs`);
      }
    }
  }
  return violations;
}

export function runGuards(root) {
  return {
    'legal-wording': checkLegalWording(root),
    'package-inventory': checkPackageInventory(root),
    'cloud-sdk-leak': checkCloudSdkLeak(root),
    'ir-boundary': checkIrBoundary(root),
    'dependabot-toolchain-majors': checkDependabotToolchainMajors(root),
  };
}

function main() {
  const args = process.argv.slice(2);
  const i = args.indexOf('--root');
  const root = path.resolve(i >= 0 && args[i + 1] ? args[i + 1] : path.join(path.dirname(fileURLToPath(import.meta.url)), '..'));
  const results = runGuards(root);
  let failed = 0;
  for (const [guard, violations] of Object.entries(results)) {
    if (violations.length === 0) {
      console.log(`ok   ${guard}`);
    } else {
      failed += violations.length;
      console.error(`FAIL ${guard} (${violations.length})`);
      for (const v of violations) console.error(`  - ${v}`);
    }
  }
  if (failed > 0) {
    console.error(`ci-guards: ${failed} violation(s)`);
    process.exit(1);
  }
  console.log('ci-guards: all invariants hold');
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();

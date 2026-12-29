#!/usr/bin/env node
/**
 * ARX deployment validator. Checks that deploy/** is complete, parses, and keeps its
 * security-hardening invariants. Node built-ins only. Exit code 0 when every check passes.
 *
 *   files      every required chart, Terraform and mirroring file exists and parses
 *   helm       workload hardening, tokenless service account, default-deny egress, TLS-only ingress
 *   values     private VPC defaults and the air-gapped override
 *   terraform  Object Lock / retention lock / immutability policy, key rotation, private networks
 *   airgap     mirror manifest matches the workspace packages
 *   wording    no forbidden warranty wording anywhere under deploy/
 *   hclfmt     canonical HCL layout (2-space nesting, aligned `=`) so `terraform fmt -check` passes
 *   cleanroom  deploy/docker/clean-room/ (when present): non-root uid, setpriv drop, no /opt/arx tells
 *
 * When helm or terraform is on PATH the same invariants are also checked on the rendered
 * release and on `terraform fmt -check`; otherwise those checks are reported as skipped.
 * With --strict any skipped check fails the run (CI installs helm and terraform).
 *
 * Usage: node deploy/validate-deploy.mjs [--root <repo root>] [--verbose] [--strict]
 */
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { FORBIDDEN_PHRASES } from '../scripts/ci-guards.mjs';

const args = process.argv.slice(2);
const rootArg = args.indexOf('--root');
const ROOT = path.resolve(rootArg >= 0 ? args[rootArg + 1] : path.join(path.dirname(fileURLToPath(import.meta.url)), '..'));
const DEPLOY = path.join(ROOT, 'deploy');
const CHART = path.join(DEPLOY, 'helm', 'arx');
const ARX_VERSION = JSON.parse(readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;
const VERBOSE = args.includes('--verbose');
const STRICT = args.includes('--strict');

const HELM_FILES = [
  'Chart.yaml', 'values.yaml', 'values-airgap.yaml',
  'templates/_helpers.tpl', 'templates/serviceaccount.yaml', 'templates/deployment-control-plane.yaml',
  'templates/deployment-egress-proxy.yaml', 'templates/service.yaml', 'templates/ingress.yaml',
  'templates/networkpolicy.yaml', 'templates/pvc-data.yaml', 'templates/poddisruptionbudget.yaml', 'templates/hpa.yaml',
];
const TERRAFORM_MODULES = ['aws', 'gcp', 'azure'];
const PUBLIC_REGISTRIES = ['docker.io', 'ghcr.io', 'gcr.io', 'quay.io', 'registry.k8s.io', 'public.ecr.aws', 'mcr.microsoft.com'];
const PUBLIC_CIDRS = ['0.0.0.0/0', '::/0'];

// ---------------------------------------------------------------------------------------------
// Reporting
// ---------------------------------------------------------------------------------------------

const results = [];
const check = (ok, group, name, detail = '') => results.push({ ok: Boolean(ok), group, name, detail });
const skip = (group, name) => results.push({ ok: true, skip: true, group, name, detail: '' });
const checkEqual = (actual, expected, group, name) => check(
  JSON.stringify(actual) === JSON.stringify(expected), group, name,
  `expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`,
);

// ---------------------------------------------------------------------------------------------
// Minimal YAML reader: block mappings and sequences, scalars, single-line [] and {}.
// It covers what this chart uses and is not a general YAML implementation.
// ---------------------------------------------------------------------------------------------

function stripComment(line) {
  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) {
      if (c === quote) quote = null;
    } else if (c === '"' || c === "'") quote = c;
    else if (c === '#' && (i === 0 || line[i - 1] === ' ')) return line.slice(0, i);
  }
  return line;
}

function splitFlow(s) {
  const parts = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < s.length; i++) {
    if (s[i] === '[' || s[i] === '{') depth++;
    else if (s[i] === ']' || s[i] === '}') depth--;
    else if (s[i] === ',' && depth === 0) {
      parts.push(s.slice(start, i));
      start = i + 1;
    }
  }
  if (s.slice(start).trim()) parts.push(s.slice(start));
  return parts;
}

function scalar(raw) {
  const s = raw.trim();
  if (s === '' || s === '~' || s === 'null') return null;
  if (s.startsWith('[') && s.endsWith(']')) return splitFlow(s.slice(1, -1)).map(scalar);
  if (s.startsWith('{') && s.endsWith('}')) {
    return Object.fromEntries(splitFlow(s.slice(1, -1)).map((p) => {
      const i = p.indexOf(':');
      return [p.slice(0, i).trim(), scalar(p.slice(i + 1))];
    }));
  }
  if (/^"(.*)"$/.test(s) || /^'(.*)'$/.test(s)) return s.slice(1, -1);
  if (s === 'true') return true;
  if (s === 'false') return false;
  if (/^-?\d+$/.test(s)) return Number(s);
  return s;
}

const isItem = (text) => text === '-' || text.startsWith('- ');
const isMappingLine = (text) => /^("[^"]*"|'[^']*'|[^\s:"#][^:]*):(\s|$)/.test(text);

function parseBlock(lines, i, indent) {
  const sequence = isItem(lines[i].text);
  const out = sequence ? [] : {};
  while (i < lines.length && lines[i].indent === indent) {
    const { text } = lines[i];
    if (sequence ? !isItem(text) : !isMappingLine(text)) break;
    i++;
    if (sequence) {
      const rest = text.slice(1).trim();
      if (rest === '' || isMappingLine(rest)) {
        const sub = rest ? [{ indent: indent + 2, text: rest }] : [];
        while (i < lines.length && lines[i].indent > indent) sub.push(lines[i++]);
        out.push(sub.length ? parseBlock(sub, 0, sub[0].indent)[0] : null);
      } else {
        out.push(scalar(rest));
      }
    } else {
      const m = /^("[^"]*"|'[^']*'|[^\s:"#][^:]*):(?:\s+(.*))?$/.exec(text);
      if (!m) throw new SyntaxError(`cannot read line "${text}"`);
      const value = m[2];
      if (value !== undefined && value.trim() !== '') {
        out[scalar(m[1])] = scalar(value);
      } else if (i < lines.length && lines[i].indent > indent) {
        [out[scalar(m[1])], i] = parseBlock(lines, i, lines[i].indent);
      } else {
        out[scalar(m[1])] = null;
      }
    }
  }
  return [out, i];
}

/** Parses a multi-document YAML text into an array of objects. */
function parseYaml(text) {
  const lines = text.split(/\r?\n/).map(stripComment)
    .map((raw) => ({ indent: raw.length - raw.trimStart().length, text: raw.trim() }))
    .filter((l) => l.text !== '');
  const docs = [];
  let chunk = [];
  const flush = () => {
    if (chunk.length) docs.push(parseBlock(chunk, 0, chunk[0].indent)[0]);
    chunk = [];
  };
  for (const line of lines) {
    if (line.text === '---') flush();
    else chunk.push(line);
  }
  flush();
  return docs;
}

/** Parses a Helm template: template-only lines are dropped, inline expressions become "TPL". */
function parseTemplate(text) {
  const masked = text.split(/\r?\n/).map((line) => {
    const bare = stripComment(line);
    if (/^\s*\{\{[\s\S]*\}\}\s*$/.test(bare)) return '';
    return bare.replace(/\{\{\s*include "arx\.(?:fullname|name)" \.\s*\}\}/g, '<release>').replace(/\{\{[\s\S]*?\}\}/g, 'TPL');
  });
  return parseYaml(masked.join('\n'));
}

// ---------------------------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------------------------

const read = (rel) => readFileSync(path.join(DEPLOY, rel), 'utf8');
const rel = (abs) => path.relative(DEPLOY, abs).split(path.sep).join('/');

function walk(dir, out = []) {
  for (const name of readdirSync(dir)) {
    if (name === '.terraform' || name.startsWith('.terraform.') || name === 'node_modules') continue;
    const full = path.join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else out.push(full);
  }
  return out;
}

function leafPaths(obj, prefix = '') {
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) return [prefix];
  return Object.entries(obj).flatMap(([k, v]) => leafPaths(v, prefix ? `${prefix}.${k}` : k));
}
const getPath = (obj, dotted) => dotted.split('.').reduce((o, k) => (o === null || o === undefined ? undefined : o[k]), obj);

/** RFC 1918 (IPv4) or unique-local fc00::/7 (IPv6) in CIDR notation. Anything else counts as public. */
function isPrivateCidr(cidr) {
  if (typeof cidr !== 'string') return false;
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(cidr);
  if (m) {
    const [a, b, c, d] = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
    if ([a, b, c, d].some((o) => o > 255) || Number(m[5]) > 32) return false;
    return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
  }
  const [address, bits] = cidr.toLowerCase().split('/');
  return /^\d{1,3}$/.test(bits ?? '') && /^[0-9a-f:]+$/.test(address) && /^f[cd]/.test(address.split(':')[0].padEnd(4, '0'));
}

/** Removes HCL line comments (outside strings) so they cannot satisfy a content check. */
function hclCode(text) {
  return text.replace(/\/\*[\s\S]*?\*\//g, '').split(/\r?\n/).map((line) => {
    let quote = null;
    for (let i = 0; i < line.length; i++) {
      const c = line[i];
      if (quote) {
        if (c === quote && line[i - 1] !== '\\') quote = null;
      } else if (c === '"' || c === "'") quote = c;
      else if (c === '#' || (c === '/' && line[i + 1] === '/')) return line.slice(0, i);
    }
    return line;
  }).join('\n');
}

/** Index just past the closing double quote that starts at `from`, or the end of the text. */
function endOfString(text, from) {
  for (let i = from + 1; i < text.length; i++) {
    if (text[i] === '\\') i++;
    else if (text[i] === '"') return i + 1;
  }
  return text.length;
}

/** Body of the first `{ ... }` block that follows a header match, braces in strings excluded. */
function hclBlock(code, headerRe) {
  const m = headerRe.exec(code);
  if (!m) return null;
  const start = code.indexOf('{', m.index);
  let depth = 0;
  for (let i = start; i < code.length; i++) {
    if (code[i] === '"') i = endOfString(code, i) - 1;
    else if (code[i] === '{') depth++;
    else if (code[i] === '}' && --depth === 0) return code.slice(start + 1, i);
  }
  return null;
}

function balanced(code) {
  const stack = [];
  const pairs = { '}': '{', ']': '[', ')': '(' };
  for (let i = 0; i < code.length; i++) {
    const c = code[i];
    if (c === '"') i = endOfString(code, i) - 1;
    else if ('{[('.includes(c)) stack.push(c);
    else if (pairs[c] && stack.pop() !== pairs[c]) return false;
  }
  return stack.length === 0;
}

/**
 * Static approximation of `terraform fmt`: LF endings, no tabs or trailing blanks, two spaces per
 * open bracket line, and `=` aligned one space past the longest key across each run of consecutive
 * single-line attributes at the same depth. Returns the offending `line: reason` strings.
 */
function hclFormatIssues(text) {
  const issues = [];
  if (process.platform !== 'win32' && text.includes('\r')) issues.push('CRLF line endings');
  const normalized = text.replace(/\r\n/g, '\n');
  if (!normalized.endsWith('\n') || normalized.endsWith('\n\n')) issues.push('file must end with exactly one newline');
  const lines = normalized.split('\n');
  const stack = [];
  let heredoc = null;
  let group = [];
  const flush = () => {
    if (group.length > 1) {
      const width = Math.max(...group.map((g) => g.key.length));
      for (const g of group) if (g.eq !== g.indent + width + 1) issues.push(`${g.n}: "=" not aligned with its neighbours`);
    } else if (group.length === 1 && group[0].eq !== group[0].indent + group[0].key.length + 1) {
      issues.push(`${group[0].n}: expected exactly one space before "="`);
    }
    group = [];
  };
  lines.forEach((line, i) => {
    const n = i + 1;
    if (heredoc) {
      if (line.trim() === heredoc) heredoc = null;
      return;
    }
    if (/[ \t]+$/.test(line)) issues.push(`${n}: trailing whitespace`);
    if (/^\s*\t/.test(line)) issues.push(`${n}: tab indentation`);
    const body = line.trim();
    if (body === '') {
      flush();
      return;
    }
    let lead = 0;
    while (lead < body.length && '}])'.includes(body[lead])) {
      stack.pop();
      lead++;
    }
    const level = new Set(stack).size;
    const indent = line.length - line.trimStart().length;
    if (indent !== level * 2) issues.push(`${n}: indent ${indent}, expected ${level * 2}`);
    const code = hclCode(body);
    for (let j = lead; j < code.length; j++) {
      const c = code[j];
      if (c === '"') j = endOfString(code, j) - 1;
      else if ('{[('.includes(c)) stack.push(n);
      else if ('}])'.includes(c)) stack.pop();
    }
    const doc = /<<-?([A-Z_]+)\s*$/.exec(code);
    if (doc) heredoc = doc[1];
    const attr = /^("[^"]*"|[\w-]+)(\s*)=(?!=)(\s*)/.exec(code);
    const singleLine = new Set(stack).size === level && !stack.includes(n);
    if (attr && singleLine && !doc) {
      if (attr[3] !== ' ') issues.push(`${n}: expected exactly one space after "="`);
      group.push({ n, key: attr[1], indent, eq: indent + attr[1].length + attr[2].length });
    } else {
      flush();
    }
  });
  flush();
  return issues;
}

const run = (cmd, argv) => spawnSync(cmd, argv, { encoding: 'utf8' });
const toolStatus = (r) => (r.error ? 'missing' : r.status);

// ---------------------------------------------------------------------------------------------
// Object-level invariants, applied to the static templates and to a rendered release
// ---------------------------------------------------------------------------------------------

function containerHardened(sc) {
  return sc?.runAsNonRoot === true && sc?.readOnlyRootFilesystem === true && sc?.allowPrivilegeEscalation === false
    && Array.isArray(sc?.capabilities?.drop) && sc.capabilities.drop.includes('ALL') && sc?.privileged !== true;
}

function checkWorkloads(docs, group, rendered) {
  for (const d of docs.filter((doc) => doc.kind === 'Deployment')) {
    const pod = d.spec?.template?.spec ?? {};
    const name = d.metadata?.name ?? '(unnamed)';
    check(pod.automountServiceAccountToken === false && typeof pod.serviceAccountName === 'string', group, `deployment "${name}": tokenless pod`);
    check('securityContext' in pod, group, `deployment "${name}": pod-level securityContext present`);
    if (rendered) {
      const ps = pod.securityContext ?? {};
      check(ps.runAsNonRoot === true && ps.runAsUser === 10001 && ps.fsGroup === 10001 && ps.seccompProfile?.type === 'RuntimeDefault',
        group, `deployment "${name}": pod runs as uid 10001 without root, RuntimeDefault seccomp`);
    }
    for (const c of [...(pod.containers ?? []), ...(pod.initContainers ?? [])]) {
      check(containerHardened(c.securityContext), group, `container "${c.name}" in "${name}": non-root, read-only rootfs, no privilege escalation, drop ALL`);
    }
  }
}

function checkServiceAccount(docs, group) {
  const accounts = docs.filter((doc) => doc.kind === 'ServiceAccount');
  check(accounts.length === 1 && accounts[0].automountServiceAccountToken === false, group, 'ServiceAccount does not mount its token');
}

/** The environment apps/control-plane/src/main.ts reads, and where its database lives. */
function checkControlPlaneEnv(docs, group, rendered) {
  const deployment = docs.find((doc) => doc.kind === 'Deployment' && String(doc.metadata?.name).endsWith('control-plane'));
  const pod = deployment?.spec?.template?.spec ?? {};
  const container = pod.containers?.[0] ?? {};
  const env = Object.fromEntries((container.env ?? []).filter((e) => e && typeof e === 'object').map((e) => [e.name, e.value]));
  const dataVolume = (pod.volumes ?? []).find((v) => v?.name === 'data');
  const dataMount = (container.volumeMounts ?? []).find((m) => m?.name === 'data');
  const onClaim = Boolean(dataVolume && 'persistentVolumeClaim' in dataVolume && dataMount);
  check(onClaim && (!rendered || path.dirname(env.ARX_CP_DB ?? '') === dataMount?.mountPath), group,
    'control-plane: SQLite file is on the data PersistentVolumeClaim');
  check(env.ARX_CP_HOST === '0.0.0.0' && typeof env.ARX_CP_DB === 'string' && typeof env.ARX_CP_PORT === 'string', group,
    'control-plane: ARX_CP_DB, ARX_CP_PORT and bind address 0.0.0.0 for the Service and probes');
  check((container.envFrom ?? []).some((s) => s?.secretRef?.name), group, 'control-plane: session secret comes from a Secret');
  check(container.readinessProbe?.httpGet?.path === '/healthz' && container.livenessProbe?.httpGet?.path === '/healthz', group, 'control-plane: liveness and readiness probes on /healthz');
  check(deployment?.spec?.strategy?.type === 'Recreate', group, 'control-plane: strategy Recreate (one writer on a ReadWriteOnce volume)');
}

function checkNetworkPolicies(docs, group, airGapped) {
  const policies = docs.filter((doc) => doc.kind === 'NetworkPolicy');
  for (const suffix of ['sandbox-egress', 'control-plane-egress', 'egress-proxy-egress']) {
    const policy = policies.find((d) => String(d.metadata?.name).endsWith(suffix) && d.spec?.policyTypes?.includes('Egress'));
    const rules = policy?.spec?.egress ?? [];
    check(Boolean(policy) && rules.length > 0 && rules.every((r) => Array.isArray(r.to) && r.to.length > 0),
      group, `NetworkPolicy "${suffix}": egress default-deny with an explicit allow list`);
    check(rules[0]?.ports?.some((port) => port.port === 53 && port.protocol === 'UDP') === true,
      group, `NetworkPolicy "${suffix}": first egress rule is cluster DNS`);
  }
  const egressRules = policies.flatMap((d) => (d.spec?.egress ?? []).map((r) => ({ policy: d.metadata?.name, to: r.to ?? [] })));
  const cidrs = egressRules.flatMap((r) => r.to.map((t) => t.ipBlock?.cidr).filter(Boolean));
  const publicPolicies = egressRules.filter((r) => r.to.some((t) => PUBLIC_CIDRS.includes(t.ipBlock?.cidr))).map((r) => r.policy);
  const ok = airGapped
    ? cidrs.length > 0 && cidrs.every(isPrivateCidr) && publicPolicies.length === 0
    : publicPolicies.every((name) => String(name).endsWith('egress-proxy-egress'));
  check(ok, group, airGapped ? 'air-gapped egress reaches only private ranges and no public CIDR' : 'only the egress-proxy policy names a public CIDR',
    `ipBlock CIDRs: ${JSON.stringify(cidrs)}`);
  return policies;
}

// ---------------------------------------------------------------------------------------------
// 1. Files exist and parse
// ---------------------------------------------------------------------------------------------

const missing = HELM_FILES.filter((f) => !existsSync(path.join(CHART, f)));
for (const m of TERRAFORM_MODULES) {
  for (const f of ['main.tf', 'variables.tf', 'outputs.tf']) if (!existsSync(path.join(DEPLOY, 'terraform', m, f))) missing.push(`terraform/${m}/${f}`);
}
for (const f of ['airgap/mirror-manifest.json', 'airgap/README.md']) if (!existsSync(path.join(DEPLOY, f))) missing.push(f);
check(missing.length === 0, 'files', `${HELM_FILES.length + TERRAFORM_MODULES.length * 3 + 2} required files present`, `missing: ${missing.join(', ')}`);
if (missing.length) {
  for (const r of results) console.log(`${r.ok ? 'ok  ' : 'FAIL'} ${r.group.padEnd(9)} ${r.name} ${r.detail}`);
  process.exit(1);
}

const chart = parseYaml(read('helm/arx/Chart.yaml'))[0];
check(chart?.name === 'arx' && chart?.version === ARX_VERSION && String(chart?.appVersion) === ARX_VERSION && chart?.apiVersion === 'v2', 'files',
  `Chart.yaml: arx ${ARX_VERSION}, appVersion ${ARX_VERSION} (apiVersion v2)`, JSON.stringify(chart));

let values;
let airgap;
try {
  values = parseYaml(read('helm/arx/values.yaml'))[0];
  airgap = parseYaml(read('helm/arx/values-airgap.yaml'))[0];
  check(values && airgap && !Array.isArray(values) && !Array.isArray(airgap), 'files', 'values.yaml and values-airgap.yaml parse');
} catch (e) {
  check(false, 'files', 'values.yaml and values-airgap.yaml parse', e.message);
}

const templateDocs = {};
for (const f of HELM_FILES.filter((f) => f.startsWith('templates/') && f.endsWith('.yaml'))) {
  const text = read(`helm/arx/${f}`);
  const opens = (text.match(/\{\{-?\s*(?:if|range|with|define)\b/g) ?? []).length;
  const closes = (text.match(/\{\{-?\s*end\b/g) ?? []).length;
  check(opens === closes, 'files', `${f}: template control structures balance`, `${opens} opened, ${closes} closed`);
  try {
    templateDocs[f] = parseTemplate(text);
    check(templateDocs[f].length > 0, 'files', `${f}: parses as YAML after template expressions`);
  } catch (e) {
    check(false, 'files', `${f}: parses as YAML after template expressions`, e.message);
  }
}
const helpers = read('helm/arx/templates/_helpers.tpl');
for (const name of ['name', 'fullname', 'chart', 'selectorLabels', 'labels', 'serviceAccountName', 'image', 'validateAirGap']) {
  check(helpers.includes(`define "arx.${name}"`), 'files', `_helpers.tpl defines "arx.${name}"`);
}

const terraform = {};
for (const m of TERRAFORM_MODULES) {
  let code = '';
  try {
    code = ['main.tf', 'variables.tf', 'outputs.tf'].map((f) => hclCode(read(`terraform/${m}/${f}`))).join('\n');
    check(balanced(code), 'files', `terraform/${m}: braces, brackets and parentheses balance`);
  } catch (e) {
    check(false, 'files', `terraform/${m}: reads`, e.message);
  }
  terraform[m] = code;
}

let manifest;
try {
  manifest = JSON.parse(read('airgap/mirror-manifest.json'));
  check(true, 'files', 'airgap/mirror-manifest.json parses');
} catch (e) {
  check(false, 'files', 'airgap/mirror-manifest.json parses', e.message);
}

// ---------------------------------------------------------------------------------------------
// 2. Helm templates (static)
// ---------------------------------------------------------------------------------------------

if (values) {
  const staticDocs = Object.values(templateDocs).flat();
  for (const [file, docs] of Object.entries(templateDocs)) {
    checkWorkloads(docs, 'helm', false);
    for (const d of docs.filter((doc) => doc.kind === 'Deployment')) {
      check(read(`helm/arx/${file}`).includes('toYaml .Values.podSecurityContext'), 'helm', `deployment "${d.metadata.name}": pod securityContext comes from values.podSecurityContext`);
    }
  }
  checkServiceAccount(staticDocs, 'helm');
  const names = staticDocs.filter((d) => d.kind === 'Deployment').map((d) => d.metadata.name);
  check(names.some((n) => n.endsWith('control-plane')) && names.some((n) => n.endsWith('egress-proxy')), 'helm', 'control-plane and egress-proxy Deployments exist', JSON.stringify(names));
  checkControlPlaneEnv(staticDocs, 'helm', false);

  const npText = read('helm/arx/templates/networkpolicy.yaml');
  check(PUBLIC_CIDRS.every((c) => !npText.includes(c)), 'helm', 'networkpolicy.yaml names no public CIDR');
  check(npText.includes('range .Values.networkPolicy.allowedCidrs') && npText.includes('range .Values.egressProxy.egressCidrs'), 'helm',
    'networkpolicy.yaml takes ipBlock ranges only from networkPolicy.allowedCidrs and egressProxy.egressCidrs');
  checkNetworkPolicies(templateDocs['templates/networkpolicy.yaml'], 'helm', false);

  const ingress = templateDocs['templates/ingress.yaml'].find((d) => d.kind === 'Ingress');
  check(Array.isArray(ingress?.spec?.tls) && read('helm/arx/templates/ingress.yaml').includes('ingress.tls is required'), 'helm', 'ingress: TLS block required, render fails without it');
  const pvc = templateDocs['templates/pvc-data.yaml'].find((d) => d.kind === 'PersistentVolumeClaim');
  check(pvc?.metadata?.annotations?.['helm.sh/resource-policy'] === 'keep', 'helm', 'data claim survives helm uninstall');
  check(templateDocs['templates/poddisruptionbudget.yaml'].some((d) => d.kind === 'PodDisruptionBudget'), 'helm', 'PodDisruptionBudget present');
  check(templateDocs['templates/hpa.yaml'].some((d) => d.kind === 'HorizontalPodAutoscaler' && d.spec?.scaleTargetRef?.kind === 'Deployment'), 'helm', 'HorizontalPodAutoscaler targets the Deployment');
}

// ---------------------------------------------------------------------------------------------
// 3. Values
// ---------------------------------------------------------------------------------------------

if (values && airgap) {
  const ps = values.podSecurityContext ?? {};
  check(ps.runAsNonRoot === true && ps.runAsUser === 10001 && ps.runAsGroup === 10001 && ps.seccompProfile?.type === 'RuntimeDefault', 'values',
    'podSecurityContext: non-root uid 10001, RuntimeDefault seccomp');
  check(values.resources?.limits?.cpu && values.resources?.limits?.memory && values.resources?.requests?.memory, 'values', 'resources set requests and limits');
  check(/^\d+(Gi|Mi)$/.test(values.persistence?.size ?? ''), 'values', 'persistence.size is set', String(values.persistence?.size));
  check(values.networkPolicy?.airGapped === false, 'values', 'values.yaml: networkPolicy.airGapped is false');
  check(Array.isArray(values.egressProxy?.allowHosts) && values.egressProxy.allowHosts.length > 0, 'values', 'values.yaml: egressProxy.allowHosts names the inference hosts');
  check(typeof values.baa?.endpoint === 'string' && typeof values.worm?.enabled === 'boolean', 'values', 'baa.endpoint and worm.enabled present');
  check(typeof values.image?.registry === 'string' && values.image.registry !== '', 'values', 'image.registry present');

  const unknown = leafPaths(airgap).filter((p) => getPath(values, p) === undefined);
  check(unknown.length === 0, 'values', 'values-airgap.yaml overrides only keys that exist in values.yaml', unknown.join(', '));
  check(airgap.networkPolicy?.airGapped === true, 'values', 'values-airgap.yaml: networkPolicy.airGapped is true');
  check(Array.isArray(airgap.egressProxy?.allowHosts) && airgap.egressProxy.allowHosts.length === 0, 'values', 'values-airgap.yaml: egressProxy.allowHosts is empty');
  check(Array.isArray(airgap.egressProxy?.egressCidrs) && airgap.egressProxy.egressCidrs.length === 0, 'values', 'values-airgap.yaml: egressProxy.egressCidrs is empty');
  check(airgap.baa?.endpoint === '', 'values', 'values-airgap.yaml: no outbound inference endpoint');
  check(Array.isArray(airgap.imagePullSecrets) && airgap.imagePullSecrets.length > 0, 'values', 'values-airgap.yaml: imagePullSecrets for the internal registry');
  const registries = [airgap.image?.registry, airgap.egressProxy?.image?.registry];
  check(registries.every((r) => typeof r === 'string' && r !== '' && !PUBLIC_REGISTRIES.includes(r)), 'values', 'values-airgap.yaml: internal image registries only', registries.join(', '));
  const cidrs = airgap.networkPolicy?.allowedCidrs;
  check(Array.isArray(cidrs) && cidrs.length > 0 && cidrs.every(isPrivateCidr), 'values', 'values-airgap.yaml: allowedCidrs are RFC 1918 or unique-local ranges', JSON.stringify(cidrs));
  check(PUBLIC_CIDRS.every((c) => !read('helm/arx/values-airgap.yaml').includes(c)), 'values', 'values-airgap.yaml names no public CIDR');
}

// ---------------------------------------------------------------------------------------------
// 4. Terraform
// ---------------------------------------------------------------------------------------------

{
  const aws = terraform.aws;
  check(/object_lock_enabled\s*=\s*(?:"Enabled"|true)/.test(aws), 'terraform', 'aws: S3 Object Lock enabled');
  check(/mode\s*=\s*"COMPLIANCE"/.test(aws), 'terraform', 'aws: default retention mode COMPLIANCE');
  check(/enable_key_rotation\s*=\s*true/.test(aws), 'terraform', 'aws: KMS key rotation enabled');
  check(/resource\s+"aws_kms_key"/.test(aws) && /resource\s+"aws_s3_bucket_object_lock_configuration"/.test(aws), 'terraform', 'aws: KMS key and Object Lock resources present');
  const rolePolicy = hclBlock(aws, /data\s+"aws_iam_policy_document"\s+"control_plane"\s*\{/);
  check(rolePolicy !== null && !/"\*"/.test(rolePolicy), 'terraform', 'aws: control plane IAM policy grants no wildcard action or resource');
  check(/map_public_ip_on_launch\s*=\s*false/.test(aws) && /resource\s+"aws_vpc_endpoint"/.test(aws), 'terraform', 'aws: private subnets and VPC endpoints');
  check(!/aws_internet_gateway|aws_nat_gateway|resource\s+"aws_route"/.test(aws), 'terraform', 'aws: no internet gateway, NAT gateway or route');

  const gcp = terraform.gcp;
  const retention = hclBlock(gcp, /retention_policy\s*\{/);
  check(retention !== null && /is_locked\s*=\s*true/.test(retention) && /retention_period\s*=/.test(retention), 'terraform', 'gcp: GCS retention policy locked');
  const key = hclBlock(gcp, /resource\s+"google_kms_crypto_key"\s+"[^"]+"\s*\{/);
  check(key !== null && /rotation_period\s*=/.test(key), 'terraform', 'gcp: KMS crypto key rotates');
  check(/resource\s+"google_service_networking_connection"/.test(gcp) && /servicenetworking\.googleapis\.com/.test(gcp), 'terraform', 'gcp: Vertex AI private service access');
  check(/private_ip_google_access\s*=\s*true/.test(gcp) && !/resource\s+"google_compute_router_nat"/.test(gcp), 'terraform', 'gcp: Private Google Access and no Cloud NAT');

  const azure = terraform.azure;
  check(/purge_protection_enabled\s*=\s*true/.test(azure), 'terraform', 'azure: Key Vault purge protection enabled');
  const immutability = hclBlock(azure, /resource\s+"azurerm_storage_(?:container|account)_immutability_policy"\s+"[^"]+"\s*\{/);
  check(immutability !== null && /locked\s*=\s*true/.test(immutability), 'terraform', 'azure: storage immutability policy locked');
  check(/resource\s+"azurerm_private_endpoint"/.test(azure), 'terraform', 'azure: private endpoint present');
  check(/resource\s+"azurerm_key_vault"/.test(azure), 'terraform', 'azure: Key Vault present');
  const storage = hclBlock(azure, /resource\s+"azurerm_storage_account"\s+"[^"]+"\s*\{/);
  check(storage !== null && /public_network_access_enabled\s*=\s*false/.test(storage), 'terraform', 'azure: storage account has no public network access');
  check(/destination_address_prefix\s*=\s*"Internet"/.test(azure), 'terraform', 'azure: outbound Internet access denied');

  for (const m of TERRAFORM_MODULES) {
    check(PUBLIC_CIDRS.every((c) => !terraform[m].includes(c)), 'terraform', `${m}: no public CIDR in the configuration`);
  }
}

for (const m of TERRAFORM_MODULES) {
  const dir = path.join(DEPLOY, 'terraform', m);
  const issues = readdirSync(dir).filter((f) => f.endsWith('.tf'))
    .flatMap((f) => hclFormatIssues(readFileSync(path.join(dir, f), 'utf8')).map((issue) => `${f}:${issue}`));
  check(issues.length === 0, 'hclfmt', `terraform/${m}: canonical HCL formatting (2-space nesting, aligned "=")`, issues.slice(0, 10).join('; '));
}

// ---------------------------------------------------------------------------------------------
// 4b. Clean-room image (only when deploy/docker/clean-room/ exists)
// ---------------------------------------------------------------------------------------------

const CLEAN_ROOM = path.join(DEPLOY, 'docker', 'clean-room');
if (existsSync(CLEAN_ROOM)) {
  const files = ['Dockerfile', 'entrypoint.sh', 'transparent-proxy.mjs'];
  const absent = files.filter((f) => !existsSync(path.join(CLEAN_ROOM, f)));
  check(absent.length === 0, 'cleanroom', `docker/clean-room: ${files.join(', ')} present`, `missing: ${absent.join(', ')}`);
  const text = Object.fromEntries(files.filter((f) => !absent.includes(f)).map((f) => [f, readFileSync(path.join(CLEAN_ROOM, f), 'utf8')]));
  if (text.Dockerfile !== undefined) {
    const code = text.Dockerfile.split(/\r?\n/).filter((l) => !/^\s*#/.test(l)).join('\n');
    const uids = [...code.matchAll(/(?:useradd|adduser)\b[^\n]*?(?:--uid|-u)[ =](\d+)/g)].map((m) => Number(m[1]));
    const users = [...code.matchAll(/^\s*USER\s+(\S+)/gm)].map((m) => m[1].split(':')[0]);
    check(uids.length > 0 && uids.every((u) => u >= 1000), 'cleanroom', 'Dockerfile: creates a dedicated non-root uid (>= 1000)', `uids: ${JSON.stringify(uids)}`);
    check(users.every((u) => u !== 'root' && u !== '0'), 'cleanroom', 'Dockerfile: never switches to USER root', `USER: ${JSON.stringify(users)}`);
  }
  if (text['entrypoint.sh'] !== undefined) {
    const ep = text['entrypoint.sh'];
    const drop = /\bsetpriv\b[^\n]*--reuid[ =](\S+)/.exec(ep);
    check(drop !== null && !['0', 'root'].includes(drop[1]) && /--clear-groups|--init-groups|--groups/.test(ep) && /--no-new-privs/.test(ep),
      'cleanroom', 'entrypoint.sh: drops to a non-root uid via setpriv (--reuid, groups reset, --no-new-privs)', drop ? `reuid ${drop[1]}` : 'no setpriv --reuid');
  }
  if (text['transparent-proxy.mjs'] !== undefined) {
    const syntax = spawnSync(process.execPath, ['--check', path.join(CLEAN_ROOM, 'transparent-proxy.mjs')], { encoding: 'utf8' });
    check(syntax.status === 0, 'cleanroom', 'transparent-proxy.mjs: parses (node --check)', (syntax.stderr || '').trim().split('\n')[0]);
  }
  const tells = Object.entries(text).filter(([, t]) => t.includes('/opt/arx')).map(([f]) => f);
  check(tells.length === 0, 'cleanroom', 'no /opt/arx path tells in the clean-room image sources', tells.join(', '));
}

// ---------------------------------------------------------------------------------------------
// 5. Mirror manifest against the workspace packages
// ---------------------------------------------------------------------------------------------

if (manifest) {
  check(manifest.arxVersion === ARX_VERSION, 'airgap', `mirror-manifest.json: arxVersion ${ARX_VERSION}`);
  const images = (manifest.images ?? []).map((i) => i.image);
  checkEqual(images, [`arx/control-plane:${ARX_VERSION}`, 'arx/clean-room:v1'], 'airgap', 'mirror-manifest.json: pinned images');
  check((manifest.images ?? []).every((i) => Array.isArray(i.verify) && i.verify.length > 0), 'airgap', 'mirror-manifest.json: every image has verification commands');
  const packages = manifest.packages ?? [];
  const bad = packages.filter((p) => p.tarball !== `${p.name.replace('@', '').replace('/', '-')}-${p.version}.tgz`);
  check(packages.length >= 16 && bad.length === 0, 'airgap', `mirror-manifest.json: ${packages.length} @arx-sec tarballs with npm file names`, bad.map((p) => p.tarball).join(', '));
  const pkgDir = path.join(ROOT, 'packages');
  if (existsSync(pkgDir)) {
    const workspace = readdirSync(pkgDir)
      .filter((d) => statSync(path.join(pkgDir, d)).isDirectory() && existsSync(path.join(pkgDir, d, 'package.json')))
      .map((d) => JSON.parse(readFileSync(path.join(pkgDir, d, 'package.json'), 'utf8')));
    const byName = new Map(workspace.map((p) => [p.name, p.version]));
    check(packages.length === workspace.length && packages.every((p) => byName.get(p.name) === p.version),
      'airgap', 'mirror-manifest.json: tarballs match packages/*/package.json', workspace.map((p) => `${p.name}@${p.version}`).join(', '));
  } else {
    skip('airgap', 'tarballs match packages/*/package.json (no packages/ directory next to deploy/)');
  }
  check(Array.isArray(manifest.verification?.commands) && manifest.verification.commands.length > 0, 'airgap', 'mirror-manifest.json: verification commands listed');
}

// ---------------------------------------------------------------------------------------------
// 6. Wording
// ---------------------------------------------------------------------------------------------

const phraseRes = FORBIDDEN_PHRASES.map((p) => ({
  phrase: p,
  re: new RegExp(p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/[\s-]+/g, '[\\s-]*'), 'i'),
}));
const wording = [];
for (const file of walk(DEPLOY)) {
  if (/\.(?:tf|hcl|json|ya?ml|tpl|md|mjs|txt)$/i.test(file) || file.endsWith('.gitignore')) {
    readFileSync(file, 'utf8').split(/\r?\n/).forEach((line, i) => {
      for (const { phrase, re } of phraseRes) if (re.test(line)) wording.push(`${rel(file)}:${i + 1}: "${phrase}"`);
    });
  }
}
check(wording.length === 0, 'wording', `no forbidden warranty wording in ${walk(DEPLOY).length} files under deploy/`, wording.join('; '));

// ---------------------------------------------------------------------------------------------
// 7. Rendered release and formatting, when the tools are installed
// ---------------------------------------------------------------------------------------------

const helm = run('helm', ['version']);
const helmState = toolStatus(helm);
if (helmState === 0) {
  for (const [label, extra] of [['defaults', []], ['air-gap', ['-f', path.join(CHART, 'values-airgap.yaml')]]]) {
    const lint = run('helm', ['lint', CHART, ...extra]);
    check(lint.status === 0, 'render', `helm lint (${label})`, (lint.stderr || lint.stdout || '').trim().split('\n').at(-1));
    const rendered = run('helm', ['template', 'arx', CHART, ...extra]);
    let docs = [];
    try {
      docs = rendered.status === 0 ? parseYaml(rendered.stdout) : [];
      check(rendered.status === 0 && docs.length > 0, 'render', `helm template (${label}) renders ${docs.length} objects`, rendered.stderr.trim());
    } catch (e) {
      check(false, 'render', `helm template (${label}) renders`, e.message);
    }
    checkWorkloads(docs, 'render', true);
    checkServiceAccount(docs, 'render');
    checkControlPlaneEnv(docs, 'render', true);
    checkNetworkPolicies(docs, 'render', label === 'air-gap');
    if (label === 'air-gap') {
      const images = docs.filter((d) => d.kind === 'Deployment').flatMap((d) => d.spec.template.spec.containers.map((c) => c.image));
      check(images.length > 0 && images.every((img) => typeof img === 'string' && !PUBLIC_REGISTRIES.some((r) => img.startsWith(`${r}/`))),
        'render', 'helm template (air-gap): images come from the internal registry', images.join(', '));
    }
  }
} else {
  skip('render', 'rendered-release checks (helm not found on PATH)');
}

const terraformBin = run('terraform', ['version']);
if (toolStatus(terraformBin) === 0) {
  for (const m of TERRAFORM_MODULES) {
    const fmt = run('terraform', ['fmt', '-check', path.join(DEPLOY, 'terraform', m)]);
    check(fmt.status === 0, 'format', `terraform/${m}: terraform fmt -check`, fmt.stdout.trim());
  }
} else {
  skip('format', 'terraform fmt checks (terraform not found on PATH)');
}

// ---------------------------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------------------------

let failed = 0;
let passed = 0;
let current = '';
const skipped = [];
for (const r of results) {
  if (r.skip) {
    skipped.push({ group: r.group, name: r.name });
    continue;
  }
  if (r.group !== current) {
    current = r.group;
    console.log(`\n[${current}]`);
  }
  console.log(`${r.ok ? 'ok  ' : 'FAIL'} ${r.name}${!r.ok || VERBOSE ? (r.detail ? `  ${r.detail}` : '') : ''}`);
  if (r.ok) passed++;
  else failed++;
}
if (skipped.length) {
  console.log('\n[skipped]');
  for (const { group, name } of skipped) console.log(`skip ${group.padEnd(9)} ${name}`);
}
const hint = skipped.some((s) => s.group === 'render' || s.group === 'format') ? ' (install helm and terraform to run the skipped checks)' : '';
console.log(`\nvalidate-deploy: ${passed} passed, ${failed} failed, ${skipped.length} skipped${hint}`);
if (STRICT && skipped.length > 0) {
  console.error(`validate-deploy --strict: ${skipped.length} check(s) skipped; strict mode requires every check to run (install helm and terraform)`);
  process.exit(1);
}
process.exit(failed === 0 ? 0 : 1);

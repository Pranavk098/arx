#!/usr/bin/env node
/**
 * ARX offline CycloneDX 1.6 SBOM generator (pure Node 24 ESM, zero external deps).
 *
 * Reads the monorepo manifests + package-lock.json and emits a deterministic
 * CycloneDX 1.6 JSON document covering every workspace (packages/* + apps/*) plus
 * the full direct & transitive dependency graph, with SHA-512 integrity hashes and
 * SPDX license metadata taken from package-lock.json.
 *
 * Usage:
 *   node scripts/generate-sbom.mjs --out sbom.json   # write file + print summary
 *   node scripts/generate-sbom.mjs --stdout          # write JSON to stdout
 *   node scripts/generate-sbom.mjs                   # validate + print summary only
 */
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const SPEC_VERSION = '1.6';
export const SPDX_ID_RE = /^[A-Za-z0-9.+-]+$/;
const SRI_ALG = { sha1: 'SHA-1', sha256: 'SHA-256', sha384: 'SHA-384', sha512: 'SHA-512' };

const repoRoot = () => path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function readJson(p) {
  return JSON.parse(readFileSync(p, 'utf8'));
}

function listWorkspaces(root) {
  const out = [];
  for (const dir of ['packages', 'apps']) {
    const base = path.join(root, dir);
    if (!existsSync(base)) continue;
    for (const name of readdirSync(base)) {
      const full = path.join(base, name);
      if (!statSync(full).isDirectory()) continue;
      const manifest = path.join(full, 'package.json');
      if (existsSync(manifest)) out.push({ dir, manifest });
    }
  }
  return out;
}

/** pkg:npm purl; the scope '@' is percent-encoded per the purl spec. */
export function npmPurl(name, version) {
  const seg = name.startsWith('@') ? `%40${name.slice(1)}` : name;
  return `pkg:npm/${seg}@${version}`;
}

function licensesOf(license) {
  if (!license) return undefined;
  if (license === 'UNLICENSED' || !SPDX_ID_RE.test(license)) return [{ license: { name: license } }];
  return [{ license: { id: license } }];
}

function hashesOf(integrity) {
  if (!integrity) return undefined;
  const m = /^(sha\d+)-(.+)$/.exec(integrity);
  if (!m) return undefined;
  return [{ alg: SRI_ALG[m[1]] ?? m[1].toUpperCase(), content: m[2] }];
}

function deterministicUuid(seed) {
  const b = Buffer.from(createHash('sha256').update(seed).digest('hex').slice(0, 32), 'hex');
  b[6] = (b[6] & 0x0f) | 0x80;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = b.toString('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

/** Deep-sort object keys for byte-stable serialization. */
function sortValue(value) {
  if (Array.isArray(value)) return value.map(sortValue);
  if (value && typeof value === 'object') {
    const out = {};
    for (const k of Object.keys(value).sort()) out[k] = sortValue(value[k]);
    return out;
  }
  return value;
}

export function generateSbom(root = repoRoot()) {
  const rootPkg = readJson(path.join(root, 'package.json'));
  const lock = readJson(path.join(root, 'package-lock.json'));
  const lockPackages = lock.packages ?? {};

  const rootRef = npmPurl(rootPkg.name, rootPkg.version);
  const metadataComponent = {
    type: 'application',
    'bom-ref': rootRef,
    name: rootPkg.name,
    version: rootPkg.version,
    purl: rootRef,
    licenses: licensesOf(rootPkg.license),
  };

  // Workspace components (packages/* + apps/*) from their own manifests.
  const workspaces = listWorkspaces(root).map(({ manifest }) => {
    const pkg = readJson(manifest);
    const ref = npmPurl(pkg.name, pkg.version);
    return {
      pkg,
      component: {
        type: 'library',
        'bom-ref': ref,
        name: pkg.name,
        version: pkg.version,
        purl: ref,
        licenses: licensesOf(pkg.license),
      },
    };
  });
  workspaces.sort((a, b) => a.component['bom-ref'].localeCompare(b.component['bom-ref']));

  // External dependencies: node_modules/* entries carrying an integrity hash (link entries do not).
  const externals = [];
  for (const [key, entry] of Object.entries(lockPackages)) {
    if (!key.startsWith('node_modules/') || !entry.integrity) continue;
    const name = key.split('node_modules/').pop();
    const ref = npmPurl(name, entry.version);
    const component = {
      type: 'library',
      'bom-ref': ref,
      name,
      version: entry.version,
      purl: ref,
    };
    const hashes = hashesOf(entry.integrity);
    if (hashes) component.hashes = hashes;
    const licenses = licensesOf(entry.license);
    if (licenses) component.licenses = licenses;
    externals.push({ key, entry, component });
  }
  externals.sort((a, b) => a.component['bom-ref'].localeCompare(b.component['bom-ref']));

  const components = [...workspaces.map((w) => w.component), ...externals.map((e) => e.component)];

  // name -> bom-ref for dependency resolution.
  const byName = new Map();
  for (const w of workspaces) byName.set(w.component.name, w.component['bom-ref']);
  for (const e of externals) if (!byName.has(e.component.name)) byName.set(e.component.name, e.component['bom-ref']);

  const depRefs = (names) =>
    [...new Set(names.map((n) => byName.get(n)).filter(Boolean))].sort();

  const dependencies = [];

  // Root depends on its workspace members and its own devDependencies.
  const rootDependsOn = [
    ...workspaces.map((w) => w.component['bom-ref']),
    ...depRefs(Object.keys(rootPkg.devDependencies ?? {})),
  ].sort();
  if (rootDependsOn.length > 0) dependencies.push({ ref: rootRef, dependsOn: rootDependsOn });

  for (const w of workspaces) {
    const names = [...Object.keys(w.pkg.dependencies ?? {}), ...Object.keys(w.pkg.devDependencies ?? {})];
    const dependsOn = depRefs(names);
    if (dependsOn.length > 0) dependencies.push({ ref: w.component['bom-ref'], dependsOn });
  }

  for (const e of externals) {
    const names = [
      ...Object.keys(e.entry.dependencies ?? {}),
      ...Object.keys(e.entry.optionalDependencies ?? {}),
      ...Object.keys(e.entry.peerDependencies ?? {}),
      ...Object.keys(e.entry.devDependencies ?? {}),
    ];
    const dependsOn = depRefs(names);
    if (dependsOn.length > 0) dependencies.push({ ref: e.component['bom-ref'], dependsOn });
  }
  dependencies.sort((a, b) => a.ref.localeCompare(b.ref));

  const bom = {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: SPEC_VERSION,
    serialNumber: `urn:uuid:${deterministicUuid(components.map((c) => `${c.name}@${c.version}`).sort().join(','))}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: {
        components: [{ type: 'application', name: 'arx', version: rootPkg.version }],
      },
      component: metadataComponent,
    },
    components,
    dependencies,
  };

  return { bom, workspaceCount: workspaces.length, externalCount: externals.length };
}

/** Structural self-validation; returns a list of error strings (empty == valid). */
export function validateBom(bom) {
  const errors = [];
  if (bom.bomFormat !== 'CycloneDX') errors.push(`bomFormat must be "CycloneDX", got "${bom.bomFormat}"`);
  if (bom.specVersion !== SPEC_VERSION) errors.push(`specVersion must be "${SPEC_VERSION}", got "${bom.specVersion}"`);
  if (bom.version !== 1) errors.push(`version must be 1, got ${bom.version}`);
  if (!/^urn:uuid:[0-9a-f-]{36}$/i.test(bom.serialNumber ?? '')) errors.push(`serialNumber must be a urn:uuid, got "${bom.serialNumber}"`);
  if (!bom.metadata?.component?.name || !bom.metadata.component.version) {
    errors.push('metadata.component must carry a name and version');
  }
  if (!Array.isArray(bom.components)) errors.push('components must be an array');

  const refs = new Set();
  for (const c of bom.components ?? []) {
    if (!c['bom-ref']) errors.push(`component missing bom-ref: ${c.name ?? '<unnamed>'}`);
    if (refs.has(c['bom-ref'])) errors.push(`duplicate bom-ref "${c['bom-ref']}"`);
    if (c['bom-ref']) refs.add(c['bom-ref']);
    if (!c.name || !c.version) errors.push(`component ${c['bom-ref']} must carry name and version`);
    if (!/^pkg:npm\//.test(c.purl ?? '')) errors.push(`component ${c['bom-ref']} has invalid purl "${c.purl}"`);
    for (const h of c.hashes ?? []) {
      if (!h.alg || !h.content) errors.push(`component ${c['bom-ref']} has a malformed hash`);
    }
  }

  const known = new Set([bom.metadata?.component?.['bom-ref'], ...refs].filter(Boolean));
  for (const d of bom.dependencies ?? []) {
    if (!known.has(d.ref)) errors.push(`dependency ref "${d.ref}" does not resolve to a component`);
    for (const t of d.dependsOn ?? []) if (!known.has(t)) errors.push(`dependency "${d.ref}" -> "${t}" does not resolve`);
  }
  return errors;
}

function main() {
  const args = process.argv.slice(2);
  let out = null;
  let stdout = false;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--out') out = args[++i];
    else if (args[i] === '--stdout') stdout = true;
  }

  const { bom, workspaceCount, externalCount } = generateSbom();
  const errors = validateBom(bom);
  if (errors.length > 0) {
    console.error(`FAIL sbom (${errors.length})`);
    for (const e of errors) console.error(`  - ${e}`);
    process.exit(1);
  }

  const json = `${JSON.stringify(sortValue(bom), null, 2)}\n`;
  if (out) {
    writeFileSync(path.resolve(out), json, 'utf8');
    console.log(`ok   sbom: CycloneDX ${SPEC_VERSION}, ${workspaceCount} workspace(s) + ${externalCount} dependency(ies) = ${bom.components.length} component(s)`);
    console.log(`wrote ${path.resolve(out)}`);
  } else if (stdout) {
    process.stdout.write(json);
  } else {
    console.log(`ok   sbom: CycloneDX ${SPEC_VERSION}, ${workspaceCount} workspace(s) + ${externalCount} dependency(ies) = ${bom.components.length} component(s)`);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();

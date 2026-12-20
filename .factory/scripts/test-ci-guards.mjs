#!/usr/bin/env node
/**
 * Deterministic regression checks for scripts/ci-guards.mjs (H1-GUARDS-F2 bounce 1).
 * Pure Node 24, zero dependencies, Windows/Linux CRLF-safe.
 *
 * Usage: node .factory/scripts/test-ci-guards.mjs
 */
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const guards = await import(pathToFileURL(path.join(REPO_ROOT, 'scripts', 'ci-guards.mjs')).href);

let assertions = 0;
const ok = (cond, msg) => {
  assert.ok(cond, msg);
  assertions += 1;
};
const eq = (actual, expected, msg) => {
  assert.deepEqual(actual, expected, msg);
  assertions += 1;
};

function write(root, rel, text) {
  const abs = path.join(root, ...rel.split('/'));
  mkdirSync(path.dirname(abs), { recursive: true });
  writeFileSync(abs, text, 'utf8');
}

function makeWorkspaceRepo() {
  const root = mkdtempSync(path.join(os.tmpdir(), 'arx-ci-guards-test-'));
  write(root, 'package.json', JSON.stringify({ private: true, workspaces: ['packages/*'] }));
  for (const pkg of guards.CORE_PACKAGES) {
    write(
      root,
      `packages/${pkg}/package.json`,
      JSON.stringify({ name: `@arx-sec/${pkg}`, description: 'Clean package description.' }),
    );
    mkdirSync(path.join(root, 'packages', pkg, 'src'), { recursive: true });
  }
  return root;
}

const root = makeWorkspaceRepo();
try {
  // Clean full 16-package workspace passes every guard.
  eq(guards.checkPackageInventory(root), [], 'clean workspace inventory should pass');
  eq(guards.checkCloudSdkLeak(root), [], 'clean workspace cloud-SDK guard should pass');
  eq(guards.checkLegalWording(root), [], 'clean workspace wording guard should pass');

  // Reproduced README bypasses MUST FAIL.
  write(root, 'README.md', 'Works with no config and is HIPAA certified.\r\n');
  let violations = guards.checkLegalWording(root);
  ok(
    violations.some((v) => /README\.md:1:.*HIPAA-certified/.test(v)),
    'bypass 1 ("no config and is HIPAA certified") must fail',
  );

  write(root, 'README.md', 'Not only fast: SOC 2 certified\r\n');
  violations = guards.checkLegalWording(root);
  ok(
    violations.some((v) => /README\.md:1:.*SOC 2 certified/.test(v)),
    'bypass 2 ("Not only fast: SOC 2 certified") must fail',
  );

  // Direct prohibition/negation prose directly governing the phrase in README MUST PASS.
  write(
    root,
    'README.md',
    [
      "Never claim 'HIPAA-certified'.",
      'This release is not SOC 2 certified.',
      "Do not use 'guaranteed compliant' in copy.",
      'ARX does not claim legally certified status.',
    ].join('\r\n') + '\r\n',
  );
  eq(guards.checkLegalWording(root), [], 'legitimate README prohibition prose should pass');

  // package src: ZERO negation exemptions on non-comment lines (strict as main).
  write(root, 'packages/ir/src/neg.ts', "export const s = 'not HIPAA-certified';\n");
  violations = guards.checkLegalWording(root);
  ok(
    violations.some((v) => /packages\/ir\/src\/neg\.ts:1:.*HIPAA-certified/.test(v)),
    'src non-comment phrase must fail even with preceding negation',
  );

  // Comment-only explanation lines remain allowed.
  write(
    root,
    'packages/ir/src/neg.ts',
    "// Never claim 'HIPAA-certified' (ADR-004)\n/* SOC 2 certified is banned */\nexport const ok = 1;\n",
  );
  eq(guards.checkLegalWording(root), [], 'comment-only explanation lines should pass');

  // package.json description: ZERO negation exemptions.
  write(
    root,
    'packages/ir/package.json',
    JSON.stringify({ name: '@arx-sec/ir', description: 'Not SOC 2 certified — no false claims.' }),
  );
  violations = guards.checkLegalWording(root);
  ok(
    violations.some((v) => /packages\/ir\/package\.json: description:.*SOC 2 certified/.test(v)),
    'package description must fail even with preceding negation',
  );
  write(
    root,
    'packages/ir/package.json',
    JSON.stringify({ name: '@arx-sec/ir', description: 'Clean package description.' }),
  );
  eq(guards.checkLegalWording(root), [], 'clean package description should pass');

  // Inventory: missing listed package fails, unexpected 17th package fails.
  rmSync(path.join(root, 'packages', 'cli'), { recursive: true, force: true });
  violations = guards.checkPackageInventory(root);
  ok(violations.some((v) => /packages\/cli:.*missing/.test(v)), 'missing listed package must fail');
  write(
    root,
    'packages/cli/package.json',
    JSON.stringify({ name: '@arx-sec/cli', description: 'Clean package description.' }),
  );
  mkdirSync(path.join(root, 'packages', 'cli', 'src'), { recursive: true });
  eq(guards.checkPackageInventory(root), [], 'restored 16 packages should pass');
  mkdirSync(path.join(root, 'packages', 'stack-compiler', 'src'), { recursive: true });
  violations = guards.checkPackageInventory(root);
  ok(
    violations.some((v) => /packages\/stack-compiler:.*unexpected/.test(v)),
    'unexpected 17th package directory must fail',
  );
  rmSync(path.join(root, 'packages', 'stack-compiler'), { recursive: true, force: true });
  eq(guards.checkPackageInventory(root), [], 'removing 17th package should pass');

  // Cloud/DB/OTel SDK ban across all 16 packages: manifests and src.
  const forbidden = [
    '@aws-sdk/client-s3',
    '@google-cloud/storage',
    '@azure/identity',
    '@opentelemetry/api',
    'dockerode',
    'pg',
  ];
  write(
    root,
    'packages/cli/package.json',
    JSON.stringify({
      name: '@arx-sec/cli',
      description: 'Clean package description.',
      dependencies: Object.fromEntries(forbidden.map((m) => [m, '1.0.0'])),
    }),
  );
  violations = guards.checkCloudSdkLeak(root);
  for (const mod of forbidden) {
    ok(
      violations.some((v) => v.includes(`declares forbidden "${mod}"`)),
      `manifest dependency ${mod} must fail`,
    );
  }
  write(
    root,
    'packages/cli/package.json',
    JSON.stringify({ name: '@arx-sec/cli', description: 'Clean package description.' }),
  );
  write(
    root,
    'packages/sandbox/src/bad.ts',
    [
      "import s3 from '@aws-sdk/client-s3';",
      "import gcs from '@google-cloud/storage';",
      "import azure from '@azure/identity';",
      "import otel from '@opentelemetry/api';",
      "import docker from 'dockerode';",
      "const pg = require('pg');",
    ].join('\n') + '\n',
  );
  violations = guards.checkCloudSdkLeak(root);
  for (const mod of forbidden) {
    ok(
      violations.some((v) => /packages\/sandbox\/src\/bad\.ts/.test(v) && v.includes(`forbidden "${mod}"`)),
      `src import ${mod} in sandbox must fail`,
    );
  }
  rmSync(path.join(root, 'packages', 'sandbox', 'src', 'bad.ts'), { force: true });
  eq(guards.checkCloudSdkLeak(root), [], 'clean workspace after cloud-SDK checks should pass');

  // Live repository sanity (16 real packages, clean README/descriptions/src).
  eq(guards.checkPackageInventory(REPO_ROOT), [], 'live repo inventory should pass');
  eq(guards.checkCloudSdkLeak(REPO_ROOT), [], 'live repo cloud-SDK guard should pass');
  eq(guards.checkLegalWording(REPO_ROOT), [], 'live repo wording guard should pass');

  console.log(`ok test-ci-guards (${assertions} assertions)`);
} finally {
  rmSync(root, { recursive: true, force: true });
}

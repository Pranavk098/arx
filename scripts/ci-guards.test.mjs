#!/usr/bin/env node
/**
 * Regression checks for the dependabot-toolchain-majors guard in scripts/ci-guards.mjs (L-013).
 * Pure Node 24, zero dependencies, Windows/Linux CRLF-safe.
 *
 * Usage: node scripts/ci-guards.test.mjs
 */
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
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

function makeRoot() {
  const root = mkdtempSync(path.join(os.tmpdir(), 'arx-dependabot-guard-test-'));
  mkdirSync(path.join(root, '.github'), { recursive: true });
  return root;
}

function write(root, text) {
  writeFileSync(path.join(root, '.github', 'dependabot.yml'), text, 'utf8');
}

const GROUPS = `version: 2
updates:
  - package-ecosystem: npm
    directory: "/"
    schedule:
      interval: weekly
    open-pull-requests-limit: 5
    labels:
      - dependencies
    groups:
      dev-tooling:
        patterns:
          - "typescript"
          - "tsx"
          - "vitest"
          - "@types/node"
        update-types:
          - "minor"
          - "patch"
      runtime-minor-patch:
        patterns:
          - "*"
        update-types:
          - "minor"
          - "patch"
`;

const IGNORE_BLOCK = `    ignore:
      - dependency-name: "typescript"
        update-types:
          - "version-update:semver-major"
      - dependency-name: "@types/node"
        update-types:
          - "version-update:semver-major"
`;

const FULL_BLOCK = `${GROUPS}${IGNORE_BLOCK}
  - package-ecosystem: github-actions
    directory: "/"
    schedule:
      interval: weekly
    groups:
      actions-minor-patch:
        patterns:
          - "*"
        update-types:
          - "minor"
          - "patch"
`;

// Groups-only: dev-tooling pinned to minor+patch but NO ignore block — individual major
// PRs still happen (Dependabot PRs #67-#71 precedent), so this MUST FAIL for both deps.
const root = makeRoot();
try {
  // Missing .github/dependabot.yml passes (nothing to enforce).
  eq(guards.checkDependabotToolchainMajors(root), [], 'missing dependabot.yml should pass');

  // Groups-only config (no ignore block) MUST FAIL for both typescript and @types/node.
  write(root, `${GROUPS}`);
  let violations = guards.checkDependabotToolchainMajors(root);
  eq(violations.length, 2, 'groups-only config should fail once per protected dep');
  ok(
    violations.some((v) => v.includes('npm ignore block is missing "typescript"')),
    'groups-only config must name typescript as unignored',
  );
  ok(
    violations.some((v) => v.includes('npm ignore block is missing "@types/node"')),
    'groups-only config must name @types/node as unignored',
  );

  // Ignore block covering only typescript MUST FAIL for the missing @types/node.
  write(
    root,
    `${GROUPS}    ignore:
      - dependency-name: "typescript"
        update-types:
          - "version-update:semver-major"
`,
  );
  violations = guards.checkDependabotToolchainMajors(root);
  eq(violations.length, 1, 'partial ignore block should fail only for the missing dep');
  ok(
    violations[0].includes('npm ignore block is missing "@types/node"'),
    'partial ignore block must name @types/node',
  );

  // Ignore entries with only version-update:semver-minor (no semver-major) MUST FAIL.
  write(
    root,
    `${GROUPS}    ignore:
      - dependency-name: "typescript"
        update-types:
          - "version-update:semver-minor"
      - dependency-name: "@types/node"
        update-types:
          - "version-update:semver-minor"
`,
  );
  violations = guards.checkDependabotToolchainMajors(root);
  eq(violations.length, 2, 'semver-minor-only ignore entries should fail for both deps');
  ok(
    violations.every((v) => v.includes('lacks "version-update:semver-major"')),
    'semver-minor-only entries must be reported as lacking semver-major',
  );

  // Groups minor/patch + ignore semver-major (block lists) MUST PASS.
  write(root, FULL_BLOCK);
  eq(guards.checkDependabotToolchainMajors(root), [], 'fixed config with block-list ignore should pass');

  // Same fixed config with flow-list ignore entries MUST PASS too.
  write(
    root,
    `${GROUPS}    ignore:
      - dependency-name: "typescript"
        update-types: ["version-update:semver-major"]
      - dependency-name: "@types/node"
        update-types: ["version-update:semver-major"]
`,
  );
  eq(guards.checkDependabotToolchainMajors(root), [], 'fixed config with flow-list ignore should pass');

  // An ignore entry with NO update-types ignores all updates (incl. majors) — MUST PASS.
  write(
    root,
    `${GROUPS}    ignore:
      - dependency-name: "typescript"
      - dependency-name: "@types/node"
`,
  );
  eq(guards.checkDependabotToolchainMajors(root), [], 'ignore entries without update-types should pass');

  // CRLF-safe (L-001): the fully fixed config with \r\n line endings must still pass.
  write(root, FULL_BLOCK.replace(/\n/g, '\r\n'));
  eq(guards.checkDependabotToolchainMajors(root), [], 'CRLF fixed config should pass');

  // Groups allowing majors still fail even with a complete ignore block (defense in depth).
  write(
    root,
    FULL_BLOCK.replace(
      `      dev-tooling:
        patterns:
          - "typescript"
          - "tsx"
          - "vitest"
          - "@types/node"
        update-types:
          - "minor"
          - "patch"`,
      `      dev-tooling:
        patterns:
          - "typescript"
          - "tsx"
          - "vitest"
          - "@types/node"`,
    ),
  );
  violations = guards.checkDependabotToolchainMajors(root);
  eq(violations.length, 1, 'dev-tooling without update-types should fail even with ignore present');
  ok(
    violations[0].includes('npm group "dev-tooling"'),
    'group violation must name dev-tooling',
  );

  // Wildcard npm patterns cover typescript/@types/node too: wildcard without update-types MUST FAIL.
  write(
    root,
    `version: 2
updates:
  - package-ecosystem: npm
    directory: "/"
    groups:
      everything:
        patterns:
          - "*"
`,
  );
  violations = guards.checkDependabotToolchainMajors(root);
  eq(violations.length, 3, 'wildcard group without update-types and no ignore should fail (1 group + 2 ignore)');
  ok(
    violations.some((v) => v.includes('npm group "everything" covers "*"')),
    'wildcard group must be named in the group violation',
  );

  // Groups whose patterns never cover the toolchain deps still need the ignore block.
  write(
    root,
    `version: 2
updates:
  - package-ecosystem: npm
    directory: "/"
    groups:
      unrelated:
        patterns:
          - "left-pad"
        update-types:
          - "major"
`,
  );
  violations = guards.checkDependabotToolchainMajors(root);
  eq(violations.length, 2, 'unrelated patterns pass the group check but ignore is still required');
  ok(
    violations.every((v) => v.includes('npm ignore block is missing')),
    'unrelated-pattern config must report only ignore violations',
  );

  // The github-actions wildcard group does not cover npm deps and must not fail by itself.
  write(
    root,
    `version: 2
updates:
  - package-ecosystem: github-actions
    directory: "/"
    groups:
      actions-all:
        patterns:
          - "*"
`,
  );
  eq(guards.checkDependabotToolchainMajors(root), [], 'github-actions-only config should pass');

  // Live repository sanity: the guarded .github/dependabot.yml must pass.
  eq(guards.checkDependabotToolchainMajors(REPO_ROOT), [], 'live repo dependabot.yml should pass');
  eq(guards.runGuards(REPO_ROOT)['dependabot-toolchain-majors'], [], 'live repo runGuards should pass');

  console.log(`ok ci-guards.test (${assertions} assertions)`);
} finally {
  rmSync(root, { recursive: true, force: true });
}

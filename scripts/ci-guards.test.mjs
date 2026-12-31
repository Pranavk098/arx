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

// Replica of the pre-PR #65 config: dev-tooling has NO update-types (Dependabot then
// defaults to allowing majors), runtime-minor-patch pins minor+patch.
const UNFILTERED = `version: 2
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
      runtime-minor-patch:
        patterns:
          - "*"
        update-types:
          - "minor"
          - "patch"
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

const root = makeRoot();
try {
  // Missing .github/dependabot.yml passes (nothing to enforce).
  eq(guards.checkDependabotToolchainMajors(root), [], 'missing dependabot.yml should pass');

  // The current unfiltered dev-tooling config (update-types omitted) MUST FAIL.
  write(root, UNFILTERED);
  let violations = guards.checkDependabotToolchainMajors(root);
  eq(violations.length, 1, 'unfiltered dev-tooling should produce exactly one violation');
  ok(
    /npm group "dev-tooling" covers "typescript", "@types\/node" and allows major updates/.test(violations[0]),
    'unfiltered dev-tooling must be named in the violation',
  );

  // Explicit major in update-types for typescript/@types/node MUST FAIL.
  write(
    root,
    `${UNFILTERED.replace(
      '      runtime-minor-patch:',
      `        update-types:
          - "major"
          - "minor"
      runtime-minor-patch:`,
    )}`,
  );
  violations = guards.checkDependabotToolchainMajors(root);
  eq(violations.length, 1, 'dev-tooling with update-types [major, minor] should fail');
  ok(
    /npm group "dev-tooling" .* allows major updates/.test(violations[0]),
    'dev-tooling with explicit major must fail',
  );

  // Flow-style update-types ["major"] also MUST FAIL.
  write(
    root,
    UNFILTERED.replace(
      '      runtime-minor-patch:',
      '        update-types: ["major"]\n      runtime-minor-patch:',
    ),
  );
  eq(guards.checkDependabotToolchainMajors(root).length, 1, 'flow-style update-types [major] should fail');

  // The fixed config with update-types ["minor", "patch"] MUST PASS.
  write(
    root,
    UNFILTERED.replace(
      '      runtime-minor-patch:',
      '        update-types:\n          - "minor"\n          - "patch"\n      runtime-minor-patch:',
    ),
  );
  eq(guards.checkDependabotToolchainMajors(root), [], 'fixed dev-tooling with minor+patch should pass');

  // CRLF-safe (L-001): the fixed config with \r\n line endings must still pass.
  write(
    root,
    UNFILTERED.replace(
      '      runtime-minor-patch:',
      '        update-types:\n          - "minor"\n          - "patch"\n      runtime-minor-patch:',
    ).replace(/\n/g, '\r\n'),
  );
  eq(guards.checkDependabotToolchainMajors(root), [], 'CRLF fixed config should pass');

  // Wildcard patterns cover typescript/@types/node too: wildcard without update-types MUST FAIL.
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
  eq(violations.length, 1, 'wildcard npm group without update-types should fail');
  ok(
    /npm group "everything" covers "\*" and allows major updates/.test(violations[0]),
    'wildcard group must be named in the violation',
  );

  // Groups whose patterns never cover the toolchain deps pass even without update-types.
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
  eq(guards.checkDependabotToolchainMajors(root), [], 'unrelated patterns should pass even with major');

  // The github-actions wildcard group does not cover npm deps and must not fail.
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
  eq(guards.checkDependabotToolchainMajors(root), [], 'github-actions wildcard group should pass');

  // Live repository sanity: the guarded .github/dependabot.yml must pass.
  eq(guards.checkDependabotToolchainMajors(REPO_ROOT), [], 'live repo dependabot.yml should pass');
  eq(guards.runGuards(REPO_ROOT)['dependabot-toolchain-majors'], [], 'live repo runGuards should pass');

  console.log(`ok ci-guards.test (${assertions} assertions)`);
} finally {
  rmSync(root, { recursive: true, force: true });
}

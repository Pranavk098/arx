#!/usr/bin/env node
// Offline stand-in for a pinned harness binary: replays a recorded Gate 1/3 JSONL trace and exits with a chosen code.
//   node fake-harness.mjs <fixture.jsonl> <exitCode> <...harness args>
// Answers OpenCode's loadout side channels (`debug paths`, `plugin list --standalone`) from the sandbox HOME.
// With FAKE_HARNESS_SHIM_CALL set, runs that command line through PATH (i.e. through the mock CLI shims).
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';

const [fixture, code, ...args] = process.argv.slice(2);
const home = process.env.HOME ?? '';
if (args[0] === 'debug' && args[1] === 'paths') {
  const rows = [['home', home], ['data', path.join(home, '.local', 'share', 'opencode')], ['cache', path.join(home, '.cache', 'opencode')], ['config', path.join(home, '.config', 'opencode')], ['state', path.join(home, '.local', 'state', 'opencode')]];
  console.log(rows.map(([k, v]) => `${k.padEnd(10)} ${v}`).join('\n'));
  process.exit(0);
}
if (args[0] === 'plugin' && args[1] === 'list') {
  console.log(process.env.FAKE_HARNESS_PLUGIN_ROW ?? 'No plugins found');
  process.exit(0);
}
if (process.env.FAKE_HARNESS_SHIM_CALL) {
  spawnSync(process.env.FAKE_HARNESS_SHIM_CALL, { shell: true, stdio: 'ignore', env: process.env });
}
process.stdout.write(readFileSync(fixture, 'utf8'));
process.exit(Number(code));

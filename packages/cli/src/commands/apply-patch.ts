/** `skillforge apply-patch <target-dir> --patch <skill.patch.json>` — apply an overlay to a local copy. */
import { cpSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { applyClientPatch, HardenerError, type ClientOverlayPatch } from '@skillforge/hardener';
import type { CliIo, ExitCode } from '../io.js';
import { fail, resolvePath } from './shared.js';

function tempCopy(target: string): string {
  const dir = path.join(mkdtempSync(path.join(tmpdir(), 'sf-apply-')), 'target');
  cpSync(target, dir, { recursive: true });
  return dir;
}

export async function applyPatchCommand(args: string[], io: CliIo): Promise<ExitCode> {
  const { values, positionals } = parseArgs({
    args,
    options: {
      patch: { type: 'string' },
      'vendor-map': { type: 'string' },
      'dry-run': { type: 'boolean' },
      json: { type: 'boolean' },
    },
    allowPositionals: true,
  });
  if (positionals.length !== 1) return fail(io, 'apply-patch requires exactly one <target-dir>');
  if (!values.patch) return fail(io, 'apply-patch requires --patch <skill.patch.json>');

  const targetDir = resolvePath(io.cwd, positionals[0]!);
  const patch = JSON.parse(readFileSync(resolvePath(io.cwd, values.patch), 'utf8')) as ClientOverlayPatch;
  const snapshots: Record<string, string> = values['vendor-map']
    ? (JSON.parse(readFileSync(resolvePath(io.cwd, values['vendor-map']), 'utf8')) as Record<string, string>)
    : {};

  const applyTarget = values['dry-run'] ? tempCopy(targetDir) : targetDir;
  try {
    const result = applyClientPatch(applyTarget, patch, { snapshots });
    if (values.json) {
      io.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    } else {
      io.stdout.write(`applied patch to ${targetDir}\n`);
      for (const o of result.outputs) io.stdout.write(`  ${o.path}  sha256:${o.sha256}\n`);
    }
    return 0;
  } catch (e) {
    if (e instanceof HardenerError) {
      io.stderr.write(`apply-patch failed: ${e.message}\n`);
      return 5;
    }
    throw e;
  } finally {
    if (values['dry-run']) rmSync(path.dirname(applyTarget), { recursive: true, force: true });
  }
}

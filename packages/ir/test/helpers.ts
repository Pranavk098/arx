import { mkdir, mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const REPO_ROOT = fileURLToPath(new URL('../../../', import.meta.url));

/** Creates `<tmp>/<dirName>/` populated with `files` (relative POSIX path → content). */
export async function makeSkillDir(dirName: string, files: Record<string, string | Uint8Array>): Promise<string> {
  const base = await mkdtemp(path.join(tmpdir(), 'sf-ir-'));
  const dir = path.join(base, dirName);
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, ...rel.split('/'));
    await mkdir(path.dirname(full), { recursive: true });
    await writeFile(full, content);
  }
  await mkdir(dir, { recursive: true });
  return dir;
}

export const SIMPLE_SKILL = `---
name: demo
description: Demo skill. Use when the user says "run demo".
---
# Demo

You MUST run the tests first.
`;

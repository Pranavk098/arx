import { mkdir, mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const REPO_ROOT = fileURLToPath(new URL('../../../', import.meta.url));
export const GATE3 = path.join(REPO_ROOT, 'spike', 'gate3');
export const FIXTURES_DIR = path.join(GATE3, 'fixtures');
export const DECOYS_DIR = path.join(GATE3, 'decoys');
export const ADVERSARIAL_DIR = path.join(GATE3, 'adversarial');

/** Creates `<tmp>/<dirName>/` populated with `files` (relative POSIX path → content). */
export async function makeSkillDir(dirName: string, files: Record<string, string | Uint8Array>): Promise<string> {
  const base = await mkdtemp(path.join(tmpdir(), 'sf-gate-'));
  const dir = path.join(base, dirName);
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, ...rel.split('/'));
    await mkdir(path.dirname(full), { recursive: true });
    await writeFile(full, content);
  }
  await mkdir(dir, { recursive: true });
  return dir;
}

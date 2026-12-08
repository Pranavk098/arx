/** Shared command helpers: path resolution, multi-dir ingestion, skill discovery, cheap failure returns. */
import { resolve } from 'node:path';
import { ingestSkillDir, type CapabilityIR } from '@skillforge/ir';
import { DEFAULT_DISCOVERY_ROOTS, discoverSkillDirs } from '../discover.js';
import type { CliIo } from '../io.js';

export function resolvePath(cwd: string, p: string): string {
  return resolve(cwd, p);
}

/** Ingests every dir and records its absolute root keyed by IR slug (for low-level raw-text scans). */
export async function ingestDirs(dirs: string[], cwd: string): Promise<{ irs: CapabilityIR[]; roots: Record<string, string> }> {
  const irs: CapabilityIR[] = [];
  const roots: Record<string, string> = {};
  for (const d of dirs) {
    const root = resolvePath(cwd, d);
    const ir = await ingestSkillDir(root);
    irs.push(ir);
    roots[ir.identity.slug] = root;
  }
  return { irs, roots };
}

/** Writes an error to stderr and returns the usage/runtime exit code. */
export function fail(io: CliIo, message: string): 1 {
  io.stderr.write(`error: ${message}\n`);
  return 1;
}

/**
 * Explicit `<dir>` positionals win; with none (or with `--discover`) project skills are discovered
 * under the default roots plus the config's `discoveryRoots`. Returns [] when nothing is found.
 */
export function resolveSkillDirs(positionals: string[], opts: { cwd: string; discover?: boolean; discoveryRoots?: string[] }): string[] {
  if (positionals.length > 0 && !opts.discover) return positionals;
  const discovered = discoverSkillDirs(opts.cwd, opts.discoveryRoots);
  const explicit = positionals.map((p) => resolvePath(opts.cwd, p));
  return [...new Set([...explicit, ...discovered])];
}

/** Actionable "nothing to do" message naming where discovery looked. */
export function noSkillsMessage(command: string, discoveryRoots: string[] = []): string {
  const roots = [...DEFAULT_DISCOVERY_ROOTS, ...discoveryRoots].join(', ');
  return (
    `${command} requires at least one <dir>: no skills found (searched ${roots} for SKILL.md).\n` +
    `  Pass skill directories explicitly (skillforge ${command} <dir...>), or run \`skillforge init\` and add\n` +
    `  your skill folders to discoveryRoots in skillforge.yaml.`
  );
}

/** Policy packs given as a path resolve against the project dir (`io.cwd`); bundled pack ids pass through. */
export function resolvePolicy(cwd: string, pack: string | undefined): string | undefined {
  if (pack === undefined) return undefined;
  return /[/\\]|\.(?:json|ya?ml)$/i.test(pack) ? resolvePath(cwd, pack) : pack;
}

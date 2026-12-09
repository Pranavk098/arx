/**
 * `arx controls <list|promote|verify>` — inspect, customer-promote/sign, and offline-verify
 * Ed25519 regulatory control catalogs.
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import {
  ControlCatalogSchema,
  generateCatalogKeyPair,
  loadDraftReferenceCatalog,
  promoteAndSignCatalog,
  SignedControlCatalogSchema,
  verifyControlCatalog,
  type ControlCatalog,
  type ControlRecord,
} from '@arx-sec/control-registry';
import type { CliIo, ExitCode } from '../io.js';
import { fail, resolvePath } from './shared.js';

function loadCatalogControls(catalogPath: string | undefined, cwd: string): { catalog: ControlCatalog; signed: boolean } {
  if (!catalogPath) return { catalog: loadDraftReferenceCatalog(), signed: false };
  const raw: unknown = JSON.parse(readFileSync(resolvePath(cwd, catalogPath), 'utf8'));
  const signed = SignedControlCatalogSchema.safeParse(raw);
  if (signed.success) return { catalog: signed.data.catalog, signed: true };
  return { catalog: ControlCatalogSchema.parse(raw), signed: false };
}

export async function controlsCommand(args: string[], io: CliIo): Promise<ExitCode> {
  const sub = args[0];
  if (!sub || sub === '--help' || sub === '-h') {
    io.stdout.write(
      'Usage:\n' +
        '  arx controls list [--catalog <file.json>] [--framework <name>] [--rule <ruleId>] [--json]\n' +
        '  arx controls promote --reviewer-id <id> --reviewer-role <role> [--catalog <draft.json>] [--key <priv.pem> | --generate-key] [--key-id <id>] --out <dir> [--json]\n' +
        '  arx controls verify <signed-catalog.json> --pubkey <public.pem> [--json]\n',
    );
    return 0;
  }

  if (sub === 'list') {
    const { values } = parseArgs({
      args: args.slice(1),
      options: {
        catalog: { type: 'string' },
        framework: { type: 'string' },
        rule: { type: 'string' },
        json: { type: 'boolean' },
      },
    });
    const { catalog, signed } = loadCatalogControls(values.catalog, io.cwd);
    let controls: ControlRecord[] = catalog.controls;
    if (values.framework) {
      const needle = values.framework.toLowerCase();
      controls = controls.filter((c) => c.framework.toLowerCase().includes(needle));
    }
    if (values.rule) {
      controls = controls.filter((c) => c.verifiableChecks.includes(values.rule!));
    }
    if (values.json) {
      io.stdout.write(`${JSON.stringify({ catalogId: catalog.catalogId, signed, count: controls.length, controls }, null, 2)}\n`);
    } else {
      io.stdout.write(`ARX control catalog: ${catalog.catalogId} (${signed ? 'signed' : 'reference draft'}, ${controls.length} control(s))\n`);
      for (const c of controls) {
        io.stdout.write(`  ${c.controlId.padEnd(24)} [${c.reviewStatus}] ${c.framework} (${c.clauseRef}) — ${c.agency}\n`);
      }
    }
    return 0;
  }

  if (sub === 'promote') {
    const { values } = parseArgs({
      args: args.slice(1),
      options: {
        catalog: { type: 'string' },
        'reviewer-id': { type: 'string' },
        'reviewer-role': { type: 'string' },
        key: { type: 'string' },
        'key-id': { type: 'string' },
        'generate-key': { type: 'boolean' },
        out: { type: 'string' },
        json: { type: 'boolean' },
      },
    });
    if (!values['reviewer-id'] || !values['reviewer-role']) {
      return fail(io, 'controls promote requires --reviewer-id <id> and --reviewer-role <role>');
    }
    if (!values.key && !values['generate-key']) {
      return fail(io, 'controls promote requires either --key <private.pem> or --generate-key');
    }
    const draft = values.catalog
      ? ControlCatalogSchema.parse(JSON.parse(readFileSync(resolvePath(io.cwd, values.catalog), 'utf8')))
      : loadDraftReferenceCatalog();

    const outDir = resolvePath(io.cwd, values.out ?? '.arx/controls');
    mkdirSync(outDir, { recursive: true });

    let privateKey: string;
    let publicKeyPath: string | null = null;
    if (values['generate-key']) {
      const kp = generateCatalogKeyPair();
      privateKey = kp.privateKey;
      publicKeyPath = path.join(outDir, 'catalog.pub.pem');
      writeFileSync(publicKeyPath, kp.publicKey);
    } else {
      privateKey = readFileSync(resolvePath(io.cwd, values.key!), 'utf8');
    }

    const signed = promoteAndSignCatalog(draft, {
      reviewer: { id: values['reviewer-id'], role: values['reviewer-role'] },
      privateKey,
      keyId: values['key-id'] ?? `reviewer:${values['reviewer-id']}`,
    });
    const outPath = path.join(outDir, 'arx-controls.signed.json');
    writeFileSync(outPath, `${JSON.stringify(signed, null, 2)}\n`);

    if (values.json) {
      io.stdout.write(`${JSON.stringify({ signedCatalogPath: outPath, publicKeyPath, canonicalSha256: signed.canonicalSha256, controlCount: signed.catalog.controls.length }, null, 2)}\n`);
    } else {
      io.stdout.write(`Promoted and signed ${signed.catalog.controls.length} control(s) -> ${outPath}\n`);
      io.stdout.write(`  canonical sha256: ${signed.canonicalSha256}\n`);
      if (publicKeyPath) io.stdout.write(`  public key:       ${publicKeyPath}\n`);
    }
    return 0;
  }

  if (sub === 'verify') {
    const { values, positionals } = parseArgs({
      args: args.slice(1),
      options: {
        pubkey: { type: 'string' },
        json: { type: 'boolean' },
      },
      allowPositionals: true,
    });
    if (positionals.length !== 1) return fail(io, 'controls verify requires <signed-catalog.json>');
    if (!values.pubkey) return fail(io, 'controls verify requires --pubkey <public.pem>');

    const catalogPath = resolvePath(io.cwd, positionals[0]!);
    const raw: unknown = JSON.parse(readFileSync(catalogPath, 'utf8'));
    const pubKey = readFileSync(resolvePath(io.cwd, values.pubkey), 'utf8');
    const ok = verifyControlCatalog(raw, pubKey);
    const exitCode: ExitCode = ok ? 0 : 5;

    if (values.json) {
      io.stdout.write(`${JSON.stringify({ ok, exitCode, catalogPath }, null, 2)}\n`);
    } else if (ok) {
      io.stdout.write(`VERIFIED control catalog (${raw.catalog.controls.length} reviewed controls): ${catalogPath}\n`);
    } else {
      io.stderr.write(`VERIFICATION FAILED: invalid signature, tampered bytes, or unreviewed controls in ${catalogPath}\n`);
    }
    return exitCode;
  }

  return fail(io, `unknown controls subcommand "${sub}" (expected list, promote, or verify)`);
}

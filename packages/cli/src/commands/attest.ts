/** `skillforge attest <dir...>` — emit an offline-verifiable CycloneDX + SLSA + in-toto + DSSE bundle. */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { createAttestationBundle, generateSigningKeyPair, type SigningAlgorithm } from '@skillforge/attest';
import { DeltaScorecardSchema, HardeningPatchSchema } from '@skillforge/ir';
import type { CliIo, ExitCode } from '../io.js';
import { fail, ingestDirs, resolvePath } from './shared.js';

export async function attestCommand(args: string[], io: CliIo): Promise<ExitCode> {
  const { values, positionals } = parseArgs({
    args,
    options: {
      scorecard: { type: 'string' },
      patch: { type: 'string' },
      key: { type: 'string' },
      cert: { type: 'string' },
      'generate-key': { type: 'boolean' },
      algorithm: { type: 'string' },
      out: { type: 'string' },
      json: { type: 'boolean' },
    },
    allowPositionals: true,
  });

  if (positionals.length === 0) return fail(io, 'attest requires at least one <dir>');
  if (!values.scorecard) return fail(io, 'attest requires --scorecard <scorecard.json>');
  if (!values.key && !values['generate-key']) {
    return fail(io, 'attest requires either --key <private-key.pem> or --generate-key');
  }

  const { irs } = await ingestDirs(positionals, io.cwd);
  const scorecard = DeltaScorecardSchema.parse(JSON.parse(readFileSync(resolvePath(io.cwd, values.scorecard), 'utf8')));
  const patch = values.patch
    ? HardeningPatchSchema.parse(JSON.parse(readFileSync(resolvePath(io.cwd, values.patch), 'utf8')))
    : null;

  const outDir = resolvePath(io.cwd, values.out ?? `.skillforge/attest/${irs[0]!.identity.slug}`);
  mkdirSync(outDir, { recursive: true });

  let privateKeyPem: string;
  let generatedPubPath: string | null = null;
  if (values['generate-key']) {
    const alg = (values.algorithm === 'ecdsa-p256' ? 'ecdsa-p256' : 'ed25519') as SigningAlgorithm;
    const kp = generateSigningKeyPair(alg);
    privateKeyPem = kp.privateKeyPem;
    generatedPubPath = path.join(outDir, 'public.pem');
    writeFileSync(generatedPubPath, kp.publicKeyPem);
  } else {
    privateKeyPem = readFileSync(resolvePath(io.cwd, values.key!), 'utf8');
  }

  const certificatePem = values.cert ? readFileSync(resolvePath(io.cwd, values.cert), 'utf8') : undefined;

  let created;
  try {
    created = createAttestationBundle({
      irs,
      scorecard,
      patch,
      signer: { privateKeyPem, certificatePem },
      outputDir: outDir,
    });
  } catch (e) {
    io.stderr.write(`error: ${e instanceof Error ? e.message : String(e)}\n`);
    return 5;
  }

  const summary = {
    outputDir: outDir,
    publicKeyPath: generatedPubPath,
    bundle: created.bundle,
  };
  if (values.json) {
    io.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
  } else {
    io.stdout.write(`Attestation bundle written to ${outDir}\n`);
    io.stdout.write(`  subject irId: ${created.bundle.subject.irId}\n`);
    io.stdout.write(`  dsse sha256:  ${created.bundle.dsse.envelopeSha256}\n`);
    if (generatedPubPath) io.stdout.write(`  public key:   ${generatedPubPath}\n`);
  }
  return 0;
}

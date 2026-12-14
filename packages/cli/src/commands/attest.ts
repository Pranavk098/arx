/** `arx attest <dir...>` — emit an offline-verifiable CycloneDX + SLSA + in-toto + DSSE bundle. */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import {
  captureGitBinding,
  createAttestationBundle,
  generateSigningKeyPair,
  type GitBindingEvidence,
  type SigningAlgorithm,
} from '@arx-sec/attest';
import { DeltaScorecardSchema, HardeningPatchSchema } from '@arx-sec/ir';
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
      'git-repo': { type: 'string' },
      'base-ref': { type: 'string' },
      'diff-file': { type: 'string' },
      'allow-dirty': { type: 'boolean' },
    },
    allowPositionals: true,
  });

  if (positionals.length === 0) return fail(io, 'attest requires at least one <dir>');
  if (!values.scorecard) return fail(io, 'attest requires --scorecard <scorecard.json>');
  if (!values.key && !values['generate-key']) {
    return fail(io, 'attest requires either --key <private-key.pem> or --generate-key');
  }
  if (!values['git-repo'] && (values['base-ref'] || values['diff-file'] || values['allow-dirty'])) {
    return fail(io, '--base-ref, --diff-file, and --allow-dirty require --git-repo <dir>');
  }

  const { irs } = await ingestDirs(positionals, io.cwd);
  const scorecard = DeltaScorecardSchema.parse(JSON.parse(readFileSync(resolvePath(io.cwd, values.scorecard), 'utf8')));
  const patch = values.patch
    ? HardeningPatchSchema.parse(JSON.parse(readFileSync(resolvePath(io.cwd, values.patch), 'utf8')))
    : null;

  const outDir = resolvePath(io.cwd, values.out ?? `.arx/attest/${irs[0]!.identity.slug}`);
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

  let gitBinding: GitBindingEvidence | undefined;
  if (values['git-repo']) {
    try {
      const diffText = values['diff-file']
        ? readFileSync(resolvePath(io.cwd, values['diff-file']), 'utf8')
        : undefined;
      gitBinding = captureGitBinding(resolvePath(io.cwd, values['git-repo']), {
        ...(values['base-ref'] !== undefined ? { baseRef: values['base-ref'] } : {}),
        ...(diffText !== undefined ? { diffText } : {}),
        allowDirty: values['allow-dirty'] === true,
      });
    } catch (e) {
      io.stderr.write(`error: ${e instanceof Error ? e.message : String(e)}\n`);
      return 5;
    }
  }

  let created;
  try {
    created = createAttestationBundle({
      irs,
      scorecard,
      patch,
      signer: { privateKeyPem, certificatePem },
      ...(gitBinding !== undefined ? { gitBinding } : {}),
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
    ...(gitBinding !== undefined ? { gitBinding } : {}),
  };
  if (values.json) {
    io.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
  } else {
    io.stdout.write(`Attestation bundle written to ${outDir}\n`);
    io.stdout.write(`  subject irId: ${created.bundle.subject.irId}\n`);
    io.stdout.write(`  dsse sha256:  ${created.bundle.dsse.envelopeSha256}\n`);
    if (gitBinding) {
      io.stdout.write(`  git tree sha: ${gitBinding.gitTreeSha}\n`);
      if (gitBinding.unifiedDiffSha256) io.stdout.write(`  git diff sha: ${gitBinding.unifiedDiffSha256}\n`);
    }
    if (generatedPubPath) io.stdout.write(`  public key:   ${generatedPubPath}\n`);
  }
  return 0;
}

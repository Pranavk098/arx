/**
 * `arx oscal <export|validate>` — NIST OSCAL v1.1.2 `assessment-results` JSON export & validation.
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { ControlRegistry, loadDraftReferenceCatalog, type ControlRecord } from '@arx-sec/control-registry';
import { AttestationBundleSchema, DeltaScorecardSchema } from '@arx-sec/ir';
import { exportOscalAssessmentResults, validateOscalAssessmentResults, type OscalControlRef } from '@arx-sec/oscal-export';
import { runStaticGate } from '@arx-sec/static-gate';
import { loadConfig } from '../config.js';
import type { CliIo, ExitCode } from '../io.js';
import { fail, ingestDirs, noSkillsMessage, resolvePath, resolvePolicy, resolveSkillDirs } from './shared.js';

function toOscalRef(c: ControlRecord): OscalControlRef {
  return {
    controlId: c.controlId,
    framework: c.framework,
    version: c.version,
    agency: c.agency,
    clauseRef: c.clauseRef,
    sourceUrl: c.sourceUrl,
    evidenceLimitations: c.evidenceLimitations,
  };
}

export async function oscalCommand(args: string[], io: CliIo): Promise<ExitCode> {
  const sub = args[0];
  if (!sub || sub === '--help' || sub === '-h') {
    io.stdout.write(
      'Usage:\n' +
        '  arx oscal export [dir...] [--policy <pack|path>] [--catalog <signed.json> --pubkey <pub.pem>] [--scorecard <json>] [--bundle <bundle.json>] [--out <oscal.json>]\n' +
        '  arx oscal validate <oscal.json> [--json]\n',
    );
    return 0;
  }

  if (sub === 'export') {
    const { values, positionals } = parseArgs({
      args: args.slice(1),
      options: {
        policy: { type: 'string' },
        catalog: { type: 'string' },
        pubkey: { type: 'string' },
        scorecard: { type: 'string' },
        bundle: { type: 'string' },
        title: { type: 'string' },
        out: { type: 'string' },
        discover: { type: 'boolean' },
      },
      allowPositionals: true,
    });

    const { config } = loadConfig(io.cwd);
    const dirs = resolveSkillDirs(positionals, { cwd: io.cwd, discover: values.discover, discoveryRoots: config.discoveryRoots });
    if (dirs.length === 0) return fail(io, noSkillsMessage('oscal export', config.discoveryRoots));

    const { irs, roots } = await ingestDirs(dirs, io.cwd);
    const policyPack = resolvePolicy(io.cwd, values.policy ?? config.policyPack);
    const l1 = runStaticGate(irs, { roots, policyPack });

    let controls: OscalControlRef[];
    let ruleToControls: (ruleId: string) => OscalControlRef[];
    if (values.catalog) {
      if (!values.pubkey) return fail(io, 'oscal export with --catalog requires --pubkey <public.pem>');
      const raw: unknown = JSON.parse(readFileSync(resolvePath(io.cwd, values.catalog), 'utf8'));
      const pubKey = readFileSync(resolvePath(io.cwd, values.pubkey), 'utf8');
      const registry = new ControlRegistry(raw, pubKey);
      controls = registry.signedCatalog.catalog.controls.map(toOscalRef);
      ruleToControls = (ruleId) => registry.controlsForRule(ruleId).map(toOscalRef);
    } else {
      const draft = loadDraftReferenceCatalog();
      controls = draft.controls.map(toOscalRef);
      ruleToControls = (ruleId) => draft.controls.filter((c) => c.verifiableChecks.includes(ruleId)).map(toOscalRef);
    }

    const scorecard = values.scorecard
      ? DeltaScorecardSchema.parse(JSON.parse(readFileSync(resolvePath(io.cwd, values.scorecard), 'utf8')))
      : undefined;
    const bundle = values.bundle
      ? AttestationBundleSchema.parse(JSON.parse(readFileSync(resolvePath(io.cwd, values.bundle), 'utf8')))
      : undefined;

    const doc = exportOscalAssessmentResults({
      irs,
      l1,
      scorecard,
      bundle,
      controls,
      ruleToControls,
      assessmentTitle: values.title,
    });
    const validation = validateOscalAssessmentResults(doc);
    if (!validation.ok) {
      io.stderr.write(`error: generated OSCAL document failed validation: ${validation.errors.join('; ')}\n`);
      return 5;
    }

    const json = `${JSON.stringify(doc, null, 2)}\n`;
    if (values.out) {
      const outPath = resolvePath(io.cwd, values.out);
      mkdirSync(path.dirname(outPath), { recursive: true });
      writeFileSync(outPath, json);
      io.stdout.write(
        `Exported OSCAL 1.1.2 assessment-results -> ${outPath} (${validation.stats.observations} observations, ${validation.stats.findings} findings, ${validation.stats.reviewedControls} controls)\n`,
      );
    } else {
      io.stdout.write(json);
    }
    return 0;
  }

  if (sub === 'validate') {
    const { values, positionals } = parseArgs({
      args: args.slice(1),
      options: {
        json: { type: 'boolean' },
      },
      allowPositionals: true,
    });
    if (positionals.length !== 1) return fail(io, 'oscal validate requires <oscal.json>');
    const filePath = resolvePath(io.cwd, positionals[0]!);
    const raw: unknown = JSON.parse(readFileSync(filePath, 'utf8'));
    const res = validateOscalAssessmentResults(raw);
    const exitCode: ExitCode = res.ok ? 0 : 5;

    if (values.json) {
      io.stdout.write(`${JSON.stringify({ ...res, exitCode }, null, 2)}\n`);
    } else if (res.ok) {
      io.stdout.write(
        `VALID OSCAL 1.1.2 (${res.stats.results} result(s), ${res.stats.observations} observations, ${res.stats.findings} findings, ${res.stats.reviewedControls} controls): ${filePath}\n`,
      );
    } else {
      io.stderr.write(`INVALID OSCAL (${res.errors.length} error(s)):\n`);
      for (const e of res.errors) io.stderr.write(`  - ${e}\n`);
    }
    return exitCode;
  }

  return fail(io, `unknown oscal subcommand "${sub}" (expected export or validate)`);
}

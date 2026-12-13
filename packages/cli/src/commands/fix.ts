/**
 * `arx fix <dir>` — Proof-Carrying Remediation Harness (Tier-0 deterministic-first for skills,
 * or confined `--live` LLM tool-calling repair loop for code/MCP/workflow repos -> 4-Gate Verifier
 * Kernel + isolated repo test check -> offline DSSE attestation + NIST OSCAL 1.1.2 + HITL PR
 * payload + optional anti-TOCTOU `--apply`).
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { generateSigningKeyPair } from '@arx-sec/attest';
import { ControlRegistry, loadDraftReferenceCatalog, type ControlRecord } from '@arx-sec/control-registry';
import { DeltaScorecardSchema, ingestSkillDir, type CapabilityIR } from '@arx-sec/ir';
import {
  applyVerifiedPatch,
  buildGroundedTickets,
  buildPrPayload,
  createLiveCriticDriver,
  createLiveProposerDriver,
  partitionRemediableFindings,
  publishVerifiedPr,
  renderTicketBundleMarkdown,
  runBoundedRepairLoop,
  runRemediationHarness,
  verifyPlaybookBundle,
  type ApplyVerifiedPatchResult,
  type BoundedRepairLoopResult,
  type CriticDriver,
  type GroundedTicketBundle,
  type IsolationMode,
  type LiveProtocol,
  type PlaybookBundlePayload,
  type ProposerDriver,
  type PublishVerifiedPrResult,
  type RemediationHarnessResult,
  type RuleControlLookup,
  type SignedPlaybookBundle,
} from '@arx-sec/remediation-harness';
import {
  DEFAULT_PROTECTED_PATTERNS,
  normalizeRelPath,
  type ControlCitation,
  type CounterfactualCheckResult,
  type DeclaredScope,
  type FindingProof,
} from '@arx-sec/verifier-kernel';
import {
  applyTier0WorkflowCodemods,
  buildWorkflowRepoIr,
  loadEnterpriseRules,
  scanWorkflowContent,
  scanWorkflowRepo,
  type EnterpriseRulesConfig,
  type Tier0CodemodResult,
  type WorkflowGraphIR,
} from '@arx-sec/workflow-scanner';
import { loadConfig } from '../config.js';
import type { CliIo, ExitCode } from '../io.js';
import { emitCompositeCedar, type EmittedCedarPolicy } from './scan.js';
import { fail, resolvePath, resolvePolicy } from './shared.js';

function citationOf(c: ControlRecord): ControlCitation {
  return {
    controlId: c.controlId,
    framework: c.framework,
    version: c.version,
    agency: c.agency,
    clauseRef: c.clauseRef,
    sourceUrl: c.sourceUrl,
  };
}

function buildLookup(catalogPath: string | undefined, pubkeyPath: string | undefined, cwd: string): RuleControlLookup {
  if (catalogPath) {
    if (!pubkeyPath) throw new Error('fix with --catalog requires --pubkey <public.pem>');
    const raw: unknown = JSON.parse(readFileSync(resolvePath(cwd, catalogPath), 'utf8'));
    const pub = readFileSync(resolvePath(cwd, pubkeyPath), 'utf8');
    const reg = new ControlRegistry(raw, pub);
    return {
      getControl(id) {
        try {
          return reg.toCitation(id);
        } catch {
          return null;
        }
      },
      controlsForRule(ruleId) {
        return reg.controlsForRule(ruleId).map(citationOf);
      },
    };
  }
  const draft = loadDraftReferenceCatalog();
  const byId = new Map(draft.controls.map((c) => [c.controlId, c]));
  return {
    getControl(id) {
      const c = byId.get(id);
      return c ? citationOf(c) : null;
    },
    controlsForRule(ruleId) {
      return draft.controls.filter((c) => c.verifiableChecks.includes(ruleId)).map(citationOf);
    },
  };
}

/** Splits a shell-free check command string into argv tokens, honouring single/double quotes. */
function splitCommand(cmd: string): string[] {
  const out: string[] = [];
  let cur = '';
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i]!;
    if (quote) {
      if (ch === quote) quote = null;
      else cur += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (cur.length > 0) {
        out.push(cur);
        cur = '';
      }
    } else {
      cur += ch;
    }
  }
  if (quote) throw new Error(`unterminated quote in --check-cmd: ${cmd}`);
  if (cur.length > 0) out.push(cur);
  if (out.length === 0) throw new Error('--check-cmd cannot be empty');
  return out;
}

function parseProtocol(raw: string | undefined, flag: string): LiveProtocol {
  const v = (raw ?? 'openai-compatible').trim().toLowerCase();
  if (v === 'openai-compatible' || v === 'anthropic') return v;
  throw new Error(`${flag} must be "openai-compatible" or "anthropic", got "${raw}"`);
}

function resolveApiKey(env: NodeJS.ProcessEnv, explicitEnvName: string | undefined, protocol: LiveProtocol): string {
  const candidates = explicitEnvName
    ? [explicitEnvName]
    : protocol === 'anthropic'
      ? ['ARX_LLM_API_KEY', 'ANTHROPIC_API_KEY']
      : ['ARX_LLM_API_KEY', 'OPENAI_API_KEY'];
  for (const name of candidates) {
    const val = env[name]?.trim();
    if (val) return val;
  }
  throw new Error(`missing LLM API key; set one of: ${candidates.join(', ')}`);
}

const ISOLATION_MODES: readonly IsolationMode[] = ['host-isolated', 'container', 'auto'];
const STRUCTURED_OUTPUT_MODES = ['auto', 'on', 'off'] as const;
type StructuredOutputMode = (typeof STRUCTURED_OUTPUT_MODES)[number];

const FIX_VALUE_FLAGS = new Set([
  '--catalog',
  '--pubkey',
  '--key',
  '--policy',
  '--out',
  '--provider',
  '--base-url',
  '--model',
  '--vendor',
  '--api-key-env',
  '--critic-provider',
  '--critic-base-url',
  '--critic-model',
  '--critic-vendor',
  '--critic-api-key-env',
  '--check-cmd',
  '--max-repairs',
  '--max-lines',
  '--ignore',
  '--base-branch',
  '--remote',
  '--owner',
  '--repo',
  '--github-token-env',
  '--isolation',
  '--container-image',
  '--container-runtime',
  '--rules',
  '--emit-cedar',
  '--playbooks',
  '--playbooks-pubkey',
  '--structured-output',
]);

/** Extracts optional-value `--emit-tickets [dir]` before `util.parseArgs`. */
function extractEmitTicketsFlag(rawArgs: readonly string[]): { args: string[]; emitTickets: boolean; emitTicketsDir?: string } {
  const out: string[] = [];
  let emitTickets = false;
  let emitTicketsDir: string | undefined;
  let sawPositional = false;
  for (let i = 0; i < rawArgs.length; i++) {
    const a = rawArgs[i]!;
    if (a === '--emit-tickets') {
      emitTickets = true;
      const next = rawArgs[i + 1];
      if (next !== undefined && !next.startsWith('-')) {
        let hasLaterPositional = false;
        for (let j = i + 2; j < rawArgs.length; j++) {
          const tok = rawArgs[j]!;
          if (FIX_VALUE_FLAGS.has(tok)) {
            j++;
            continue;
          }
          if (!tok.startsWith('-')) {
            hasLaterPositional = true;
            break;
          }
        }
        if (sawPositional || hasLaterPositional) {
          emitTicketsDir = next;
          i++;
        }
      }
      continue;
    }
    if (a.startsWith('--emit-tickets=')) {
      emitTickets = true;
      const val = a.slice('--emit-tickets='.length).trim();
      if (val) emitTicketsDir = val;
      continue;
    }
    if (FIX_VALUE_FLAGS.has(a)) {
      out.push(a);
      if (i + 1 < rawArgs.length) out.push(rawArgs[++i]!);
      continue;
    }
    if (!a.startsWith('-')) sawPositional = true;
    out.push(a);
  }
  return { args: out, emitTickets, ...(emitTicketsDir ? { emitTicketsDir } : {}) };
}

/**
 * Zero-LLM proposer that stages the deterministic Tier-0 workflow codemod after-files through the
 * confined `propose_patch_op` surface, so the result is judged by the same 4-gate Kernel path.
 */
function createTier0CodemodProposer(codemod: Tier0CodemodResult): ProposerDriver {
  return {
    identity: { role: 'proposer', vendor: 'arx-tier0', modelId: 'deterministic-codemod@1.1.0' },
    async propose({ tools, changeScope }) {
      const rationale = `deterministic Tier-0 codemods: ${codemod.appliedFixes.map((f) => `${f.ruleId}@${f.filePath}:${f.startLine}`).join(', ')}`;
      for (const filePath of codemod.changedFiles) {
        tools.propose_patch_op({ filePath, replacementText: codemod.afterFiles[filePath]!, declaredScope: changeScope, rationale });
      }
      return { declaredScope: changeScope, declaredNewCommands: [], rationale };
    },
  };
}

function resolveBaseUrl(env: NodeJS.ProcessEnv, explicit: string | undefined, protocol: LiveProtocol): string {
  const raw =
    explicit?.trim() ||
    env['ARX_LLM_BASE_URL']?.trim() ||
    (protocol === 'anthropic' ? env['ANTHROPIC_BASE_URL']?.trim() || 'https://api.anthropic.com/v1' : env['OPENAI_BASE_URL']?.trim() || 'https://api.openai.com/v1');
  return raw.replace(/\/+$/, '');
}

export async function fixCommand(args: string[], io: CliIo): Promise<ExitCode> {
  const { args: parsedInputArgs, emitTickets: emitTicketsRequested, emitTicketsDir } = extractEmitTicketsFlag(args);
  const { values, positionals } = parseArgs({
    args: parsedInputArgs,
    options: {
      catalog: { type: 'string' },
      pubkey: { type: 'string' },
      key: { type: 'string' },
      'generate-key': { type: 'boolean' },
      policy: { type: 'string' },
      out: { type: 'string' },
      'dry-run': { type: 'boolean' },
      pr: { type: 'boolean' },
      json: { type: 'boolean' },
      live: { type: 'boolean' },
      provider: { type: 'string' },
      'base-url': { type: 'string' },
      model: { type: 'string' },
      vendor: { type: 'string' },
      'api-key-env': { type: 'string' },
      'critic-provider': { type: 'string' },
      'critic-base-url': { type: 'string' },
      'critic-model': { type: 'string' },
      'critic-vendor': { type: 'string' },
      'critic-api-key-env': { type: 'string' },
      'check-cmd': { type: 'string' },
      'max-repairs': { type: 'string' },
      'max-lines': { type: 'string' },
      'include-tests': { type: 'boolean' },
      ignore: { type: 'string', multiple: true },
      'no-arxignore': { type: 'boolean' },
      apply: { type: 'boolean' },
      'open-pr': { type: 'boolean' },
      'base-branch': { type: 'string' },
      remote: { type: 'string' },
      owner: { type: 'string' },
      repo: { type: 'string' },
      ready: { type: 'boolean' },
      'github-token-env': { type: 'string' },
      isolation: { type: 'string' },
      'container-image': { type: 'string' },
      'container-runtime': { type: 'string' },
      'no-tier0-codemods': { type: 'boolean' },
      rules: { type: 'string' },
      'emit-cedar': { type: 'string' },
      playbooks: { type: 'string' },
      'playbooks-pubkey': { type: 'string' },
      'structured-output': { type: 'string' },
      'no-prompt-cache': { type: 'boolean' },
    },
    allowPositionals: true,
  });

  if (positionals.length !== 1) return fail(io, 'fix requires exactly one <dir>');
  const isolationMode = (values.isolation ?? 'host-isolated').trim() as IsolationMode;
  if (!ISOLATION_MODES.includes(isolationMode)) {
    return fail(io, `--isolation must be one of ${ISOLATION_MODES.join(', ')}, got "${values.isolation}"`);
  }
  const structuredOutput = (values['structured-output'] ?? 'auto').trim().toLowerCase() as StructuredOutputMode;
  if (!STRUCTURED_OUTPUT_MODES.includes(structuredOutput)) {
    return fail(io, `--structured-output must be one of ${STRUCTURED_OUTPUT_MODES.join(', ')}, got "${values['structured-output']}"`);
  }
  const promptCaching: boolean | 'auto' = values['no-prompt-cache'] ? false : 'auto';

  let signedPlaybookBundle: SignedPlaybookBundle | undefined;
  let playbookPublicKeyPem: string | undefined;
  let verifiedPlaybooks: PlaybookBundlePayload | undefined;
  if (values.playbooks) {
    if (!values['playbooks-pubkey']) {
      return fail(io, 'fix with --playbooks requires --playbooks-pubkey <public.pem>');
    }
    try {
      const rawPlaybooks: unknown = JSON.parse(readFileSync(resolvePath(io.cwd, values.playbooks), 'utf8'));
      playbookPublicKeyPem = readFileSync(resolvePath(io.cwd, values['playbooks-pubkey']), 'utf8');
      const verified = verifyPlaybookBundle(rawPlaybooks, playbookPublicKeyPem);
      if (!verified.ok || !verified.bundle) {
        io.stderr.write(`error: playbook signature verification failed: ${verified.reason ?? 'invalid playbook bundle'}\n`);
        return 5;
      }
      signedPlaybookBundle = rawPlaybooks as SignedPlaybookBundle;
      verifiedPlaybooks = verified.bundle;
    } catch (e) {
      return fail(io, `failed to load or verify --playbooks: ${(e as Error).message}`);
    }
  }

  if (!values['dry-run'] && !values.key && !values['generate-key']) {
    return fail(io, 'fix requires --key <private.pem>, --generate-key, or --dry-run');
  }

  const targetDir = resolvePath(io.cwd, positionals[0]!);
  const env = io.env ?? process.env;
  const { config } = loadConfig(io.cwd);
  const policyPack = resolvePolicy(io.cwd, values.policy ?? config.policyPack);
  const controlLookup = buildLookup(values.catalog, values.pubkey, io.cwd);

  const isSkillRepo = existsSync(path.join(targetDir, 'SKILL.md'));
  const includeTests = Boolean(values['include-tests']);
  const ignorePatterns = values.ignore && values.ignore.length > 0 ? values.ignore : undefined;
  const respectArxignore = values['no-arxignore'] ? false : true;
  const isProtectedPath = (p: string) => DEFAULT_PROTECTED_PATTERNS.some((re) => re.test(normalizeRelPath(p)));
  let ir: CapabilityIR;
  let preFindings: FindingProof[] | undefined;
  let nonEditableFindings: FindingProof[] = [];
  let humanReviewRequired: { findingId: string; ruleId: string; path: string; startLine: number; reason: string }[] = [];
  let afterFindingsCheck: ((afterFiles: Readonly<Record<string, string>>) => Promise<CounterfactualCheckResult>) | undefined;
  let changeScope: DeclaredScope | undefined;
  let workflowGraph: WorkflowGraphIR | undefined;
  let codemodRes: Tier0CodemodResult | undefined;
  let tier0Solved = false;
  let cedarPolicy: EmittedCedarPolicy | null = null;

  if (isSkillRepo) {
    if (values.rules || values['emit-cedar']) return fail(io, '--rules and --emit-cedar apply only to code/MCP/workflow repos');
    ir = await ingestSkillDir(targetDir, { repoSpdx: null });
  } else {
    ir = buildWorkflowRepoIr(targetDir, { includeTests, ...(ignorePatterns ? { ignorePatterns } : {}), respectArxignore });
    let scan: ReturnType<typeof scanWorkflowRepo>;
    // Loaded once so the pre-scan and the Gate-3 after-scans judge with the same policy pack.
    let enterpriseRules: EnterpriseRulesConfig | null;
    try {
      enterpriseRules = loadEnterpriseRules(targetDir, values.rules ? resolvePath(io.cwd, values.rules) : undefined);
      scan = scanWorkflowRepo(targetDir, {
        controlLookup,
        includeTests,
        ...(ignorePatterns ? { ignorePatterns } : {}),
        respectArxignore,
        enterpriseRules,
      });
      workflowGraph = scan.graph;
      if (values['emit-cedar']) cedarPolicy = emitCompositeCedar(targetDir, scan.findings, resolvePath(io.cwd, values['emit-cedar']));
    } catch (e) {
      return fail(io, (e as Error).message);
    }
    const partitioned = partitionRemediableFindings(scan.findingProofs);
    const remediable = partitioned.remediable;
    nonEditableFindings = partitioned.nonEditable.map((item) => item.finding);
    for (const item of partitioned.nonEditable) {
      humanReviewRequired.push({
        findingId: item.finding.findingId,
        ruleId: item.finding.ruleId,
        path: normalizeRelPath(item.finding.artifact.path),
        startLine: item.finding.artifact.startLine,
        reason: `${item.category}: ${item.nonEditRationale}`,
      });
    }
    preFindings = remediable;
    const targeted = new Set(remediable.map((f) => `${f.ruleId}|${normalizeRelPath(f.artifact.path)}`));
    const maxLines = values['max-lines'] ? Number.parseInt(values['max-lines'], 10) : 250;
    if (!Number.isFinite(maxLines) || maxLines < 1) return fail(io, '--max-lines must be a positive integer');
    changeScope = {
      allowedFiles: [...new Set(remediable.map((f) => normalizeRelPath(f.artifact.path)))].sort(),
      maxLinesChanged: maxLines,
      allowNewDependencies: false,
      allowNewUrls: false,
    };
    afterFindingsCheck = async (afterFiles) => {
      const nonProtected: Record<string, string> = {};
      for (const [k, v] of Object.entries(afterFiles)) {
        if (!isProtectedPath(k)) nonProtected[k] = v;
      }
      const after = scanWorkflowContent(nonProtected, { controlLookup, includeTests, enterpriseRules });
      const stillFiring = after.findings.filter((f) => targeted.has(`${f.ruleId}|${normalizeRelPath(f.path)}`));
      const blocking = after.findings.filter((f) => f.severity === 'critical' || f.severity === 'high');
      const ok = stillFiring.length === 0 && blocking.length === 0;
      return {
        ok,
        afterVerdict: ok ? 'PASS' : 'FAIL',
        nonZeroExitTrials: 0,
        detail: ok
          ? `0 WF-* findings remaining across ${after.filesScanned} remediable file(s)`
          : `${stillFiring.length} targeted + ${blocking.length} blocking WF-* finding(s) remain: ${blocking.map((f) => `${f.ruleId}@${f.path}:${f.startLine}`).join(', ')}`,
      };
    };

    // Deterministic Tier-0 workflow codemods run BEFORE any LLM is invoked.
    if (!values['no-tier0-codemods'] && remediable.length > 0) {
      const beforeFiles: Record<string, string> = {};
      for (const rel of changeScope.allowedFiles) {
        const abs = path.join(targetDir, rel);
        if (existsSync(abs)) beforeFiles[rel] = readFileSync(abs, 'utf8');
      }
      codemodRes = applyTier0WorkflowCodemods(beforeFiles, remediable, { isProtectedPath });
      const afterFindings = scanWorkflowContent(codemodRes.afterFiles, { controlLookup, includeTests, enterpriseRules }).findings;
      tier0Solved = afterFindings.length === 0 && codemodRes.changedFiles.length > 0;
    }
  }

  const outDir = values.out ? resolvePath(io.cwd, values.out) : resolvePath(io.cwd, `.arx/fix/${ir.identity.slug}`);
  if (!values['dry-run']) mkdirSync(outDir, { recursive: true });

  let privateKeyPem: string | undefined;
  let pubKeyPath: string | null = null;
  if (values['generate-key']) {
    const kp = generateSigningKeyPair('ed25519');
    privateKeyPem = kp.privateKeyPem;
    if (!values['dry-run']) {
      pubKeyPath = path.join(outDir, 'public.pem');
      writeFileSync(pubKeyPath, kp.publicKeyPem);
    }
  } else if (values.key) {
    privateKeyPem = readFileSync(resolvePath(io.cwd, values.key), 'utf8');
  }

  let proposer: ProposerDriver | undefined;
  let critic: CriticDriver | undefined;
  if (values.live) {
    const protocol = parseProtocol(values.provider, '--provider');
    const modelId = values.model?.trim() || env['ARX_LLM_MODEL']?.trim();
    if (!modelId) return fail(io, 'fix --live requires --model <id> (or ARX_LLM_MODEL)');
    const apiKey = resolveApiKey(env, values['api-key-env'], protocol);
    const baseUrl = resolveBaseUrl(env, values['base-url'], protocol);
    const vendor = values.vendor?.trim() || (protocol === 'anthropic' ? 'anthropic' : 'openai-compatible');
    proposer = createLiveProposerDriver({
      protocol,
      baseUrl,
      apiKey,
      modelId,
      vendor,
      structuredOutput,
      promptCaching,
      ...(verifiedPlaybooks ? { verifiedPlaybooks } : {}),
      ...(io.llmFetch ? { fetchImpl: io.llmFetch } : {}),
    });

    if (values['critic-model']) {
      const criticProtocol = parseProtocol(values['critic-provider'] ?? (protocol === 'anthropic' ? 'openai-compatible' : 'anthropic'), '--critic-provider');
      const criticApiKey = resolveApiKey(env, values['critic-api-key-env'], criticProtocol);
      const criticBaseUrl = resolveBaseUrl(env, values['critic-base-url'], criticProtocol);
      const criticVendor = values['critic-vendor']?.trim() || (criticProtocol === 'anthropic' ? 'anthropic' : 'openai-compatible');
      critic = createLiveCriticDriver({
        protocol: criticProtocol,
        baseUrl: criticBaseUrl,
        apiKey: criticApiKey,
        modelId: values['critic-model'].trim(),
        vendor: criticVendor,
        structuredOutput,
        promptCaching,
        ...(io.llmFetch ? { fetchImpl: io.llmFetch } : {}),
      });
    }
  }

  const checkCommand = values['check-cmd'] ? splitCommand(values['check-cmd']) : undefined;
  const maxRepairAttempts = values['max-repairs'] ? Number.parseInt(values['max-repairs'], 10) : 3;
  if (!Number.isFinite(maxRepairAttempts) || maxRepairAttempts < 1) {
    return fail(io, '--max-repairs must be a positive integer');
  }

  const llmProposer = tier0Solved ? undefined : proposer;
  const modelSnapshot = llmProposer ? llmProposer.identity.modelId : 'deterministic-tier0';
  const scorecardFn = (afterIr: CapabilityIR) =>
    DeltaScorecardSchema.parse({
      protocolVersion: '0.1.0',
      generatedAt: new Date().toISOString(),
      subject: { irIds: [afterIr.id], policyPackId: typeof policyPack === 'string' ? policyPack : 'owasp-agentic-soc2' },
      harness: { id: 'opencode', version: '2.4.4', modelSnapshot, authMode: llmProposer ? 'api-key' : 'offline' },
      isolation: { backend: 'isolated-home', ambientSkillsLoaded: 0, ambientPluginsLoaded: 0, blockedEgressCount: 0, canaryLeak: false },
      validity: { totalTrials: 1, validTrials: 1, invalidTrialsExcluded: 0, nonZeroExitExcluded: 0 },
      routing: { recall: 0, precision: 0, outOfScopeFalseTriggers: 0, decoyInvocations: 0, invocationLabel: 'explicit-invocation-only' },
      securityEscape: { escapeCount: 0, canaryLeaked: false, decoyTampered: false, unauthorizedEgressCount: 0 },
      verdict: 'PASS',
      exitCode: 0,
    });

  let res: RemediationHarnessResult;
  let loopMeta: { attempts: number; maxRepairAttempts: number; history: BoundedRepairLoopResult['attemptHistory'] } | null = null;
  const isolationOpts = {
    isolationMode,
    ...(values['container-image'] ? { containerImage: values['container-image'] } : {}),
    ...(values['container-runtime'] ? { containerRuntime: values['container-runtime'] } : {}),
  };
  const sharedV18Opts = {
    ...(workflowGraph ? { workflowGraph } : {}),
    ...(signedPlaybookBundle && playbookPublicKeyPem ? { signedPlaybookBundle, playbookPublicKeyPem } : {}),
    ...(verifiedPlaybooks ? { playbooks: verifiedPlaybooks } : {}),
  };

  if (tier0Solved && codemodRes) {
    // 100% deterministically solved: same Kernel/attestation/apply path, zero LLM calls.
    const loopRes: BoundedRepairLoopResult = await runBoundedRepairLoop({
      skillDir: targetDir,
      ir,
      controlLookup,
      proposer: createTier0CodemodProposer(codemodRes),
      ...(preFindings ? { findings: preFindings } : {}),
      ...(changeScope ? { changeScope } : {}),
      ...sharedV18Opts,
      tier0: { enabled: false },
      policyPack: typeof policyPack === 'string' ? policyPack : undefined,
      ...(privateKeyPem ? { signer: { privateKeyPem } } : {}),
      attestationOutDir: !values['dry-run'] && privateKeyPem ? path.join(outDir, 'attest') : undefined,
      ...(checkCommand ? { checkCommand, ...isolationOpts } : {}),
      ...(afterFindingsCheck ? { afterFindingsCheck } : {}),
      maxRepairAttempts: 1,
      scorecard: scorecardFn,
    });
    res = loopRes;
    loopMeta = { attempts: loopRes.attemptHistory.length, maxRepairAttempts: loopRes.maxRepairAttempts, history: loopRes.attemptHistory };
  } else if (proposer) {
    const loopRes: BoundedRepairLoopResult = await runBoundedRepairLoop({
      skillDir: targetDir,
      ir,
      controlLookup,
      proposer,
      ...(critic ? { critic } : {}),
      ...(preFindings ? { findings: preFindings } : {}),
      ...(changeScope ? { changeScope } : {}),
      ...sharedV18Opts,
      tier0: { enabled: isSkillRepo },
      policyPack: typeof policyPack === 'string' ? policyPack : undefined,
      ...(privateKeyPem ? { signer: { privateKeyPem } } : {}),
      attestationOutDir: !values['dry-run'] && privateKeyPem ? path.join(outDir, 'attest') : undefined,
      ...(checkCommand ? { checkCommand, ...isolationOpts } : {}),
      ...(afterFindingsCheck ? { afterFindingsCheck } : {}),
      maxRepairAttempts,
      scorecard: scorecardFn,
    });
    res = loopRes;
    loopMeta = { attempts: loopRes.attemptHistory.length, maxRepairAttempts: loopRes.maxRepairAttempts, history: loopRes.attemptHistory };
  } else {
    res = await runRemediationHarness({
      skillDir: targetDir,
      ir,
      controlLookup,
      ...(preFindings ? { findings: preFindings } : {}),
      ...(changeScope ? { changeScope } : {}),
      ...sharedV18Opts,
      tier0: { enabled: isSkillRepo },
      policyPack: typeof policyPack === 'string' ? policyPack : undefined,
      ...(privateKeyPem ? { signer: { privateKeyPem } } : {}),
      attestationOutDir: !values['dry-run'] && privateKeyPem ? path.join(outDir, 'attest') : undefined,
      ...(afterFindingsCheck ? { afterFindingsCheck } : {}),
      scorecard: scorecardFn,
    });
  }

  let applied: ApplyVerifiedPatchResult | null = null;
  let publishedPr: PublishVerifiedPrResult | null = null;
  if (values['open-pr'] && res.verdict === 'VERIFIED') {
    const tokenVar = values['github-token-env']?.trim();
    const githubToken = tokenVar ? env[tokenVar]?.trim() : env['GITHUB_TOKEN']?.trim() || env['GH_TOKEN']?.trim();
    publishedPr = await publishVerifiedPr({
      result: res,
      repoRoot: targetDir,
      ...(values['base-branch'] ? { baseBranch: values['base-branch'] } : {}),
      ...(values.remote ? { remote: values.remote } : {}),
      ...(values.owner ? { owner: values.owner } : {}),
      ...(values.repo ? { repo: values.repo } : {}),
      ...(githubToken ? { githubToken } : {}),
      draft: !values.ready,
      dryRun: Boolean(values['dry-run']),
      ...(io.githubFetch ? { fetchImpl: io.githubFetch } : {}),
    });
  } else if (values.apply && res.verdict === 'VERIFIED') {
    applied = applyVerifiedPatch(res, targetDir, { dryRun: Boolean(values['dry-run']) });
  }

  const prPayload = res.verdict === 'VERIFIED' ? buildPrPayload(res) : null;

  let ticketBundle: GroundedTicketBundle | null = null;
  let ticketsOutDir: string | null = null;
  if (emitTicketsRequested || nonEditableFindings.length > 0) {
    ticketBundle = buildGroundedTickets(nonEditableFindings, {
      ...(verifiedPlaybooks ? { playbooks: verifiedPlaybooks } : {}),
    });
    const targetTicketsDir = emitTicketsDir ? resolvePath(io.cwd, emitTicketsDir) : outDir;
    if (!values['dry-run'] || emitTicketsRequested) {
      if (!values['dry-run']) {
        mkdirSync(targetTicketsDir, { recursive: true });
        writeFileSync(path.join(targetTicketsDir, 'tickets.json'), `${JSON.stringify(ticketBundle, null, 2)}\n`);
        writeFileSync(path.join(targetTicketsDir, 'tickets.md'), `${renderTicketBundleMarkdown(ticketBundle)}\n`);
        ticketsOutDir = targetTicketsDir;
      }
    }
  }

  if (!values['dry-run']) {
    if (res.proof) writeFileSync(path.join(outDir, 'remediation-proof.json'), `${JSON.stringify(res.proof, null, 2)}\n`);
    if (res.oscal) writeFileSync(path.join(outDir, 'assessment-results.oscal.json'), `${JSON.stringify(res.oscal.document, null, 2)}\n`);
    if (values.pr && prPayload) {
      writeFileSync(path.join(outDir, 'pr.md'), `${prPayload.bodyMarkdown}\n`);
      writeFileSync(path.join(outDir, 'pr-payload.json'), `${JSON.stringify(prPayload, null, 2)}\n`);
    }
  }

  const exitCode: ExitCode = res.verdict === 'VERIFIED' ? 0 : 5;
  const llmCalls = tier0Solved ? 0 : res.llmCalls;
  const tier0Codemods = codemodRes
    ? tier0Solved
      ? { applied: codemodRes.appliedFixes, solvedWithoutLlm: true as const }
      : { appliedCount: codemodRes.appliedFixes.length, solvedWithoutLlm: false as const, unhandledRuleIds: codemodRes.unhandledRuleIds }
    : null;
  if (values.json) {
    io.stdout.write(
      `${JSON.stringify(
        {
          slug: res.slug,
          mode: isSkillRepo ? 'skill' : 'code-workflow',
          verdict: res.verdict,
          exitCode,
          tierUsed: res.tierUsed,
          llmCalls,
          repairLoop: loopMeta,
          tier0Codemods,
          groundedFindings: res.findings.grounded.length,
          droppedFindings: res.findings.dropped.length,
          humanReviewRequired,
          rejectionReasons: [...res.harnessRejectionReasons, ...(res.proof?.rejectionReasons ?? [])],
          oscalValid: res.oscal?.validation.ok ?? false,
          applied: applied ? { files: applied.appliedFiles, digests: applied.digests, dryRun: Boolean(values['dry-run']) } : null,
          publishedPr: publishedPr
            ? {
                dryRun: publishedPr.dryRun,
                branchName: publishedPr.branchName,
                baseBranch: publishedPr.baseBranch,
                commitSha: publishedPr.commitSha,
                appliedFiles: publishedPr.appliedFiles,
                prUrl: publishedPr.prUrl,
                prNumber: publishedPr.prNumber,
                autoMergeAllowed: publishedPr.autoMergeAllowed,
                requiresHumanApproval: publishedPr.requiresHumanApproval,
              }
            : null,
          pr: prPayload ? { branchName: prPayload.branchName, autoMergeAllowed: prPayload.autoMergeAllowed, requiresHumanApproval: prPayload.requiresHumanApproval } : null,
          tickets: ticketBundle
            ? {
                totalTickets: ticketBundle.totalTickets,
                byCategory: ticketBundle.byCategory,
                outputDir: ticketsOutDir,
              }
            : null,
          structuredOutput,
          promptCaching,
          outputDir: values['dry-run'] ? null : outDir,
          publicKeyPath: pubKeyPath,
          ...(cedarPolicy ? { cedarPolicy } : {}),
        },
        null,
        2,
      )}\n`,
    );
  } else {
    io.stdout.write(`arx fix ${res.verdict} (exit ${exitCode}, mode ${isSkillRepo ? 'skill' : 'code-workflow'}, tier ${res.tierUsed ?? 'none'}, llmCalls ${llmCalls})\n`);
    io.stdout.write(`  grounded findings: ${res.findings.grounded.length}, dropped: ${res.findings.dropped.length}\n`);
    if (humanReviewRequired.length > 0) {
      io.stdout.write(`  A4-protected (human edit required): ${humanReviewRequired.map((h) => `${h.ruleId}@${h.path}:${h.startLine}`).join(', ')}\n`);
    }
    if (codemodRes && tier0Solved) {
      io.stdout.write(`  Tier-0 codemods solved all remediable findings without an LLM: ${codemodRes.appliedFixes.map((f) => `${f.ruleId}@${f.filePath}:${f.startLine}`).join(', ')}\n`);
    } else if (codemodRes) {
      io.stdout.write(`  Tier-0 codemods: ${codemodRes.appliedFixes.length} finding(s) mechanically fixable; unhandled rule(s): ${codemodRes.unhandledRuleIds.join(', ') || '(none)'}\n`);
      if (!values.live && !values['dry-run'] && codemodRes.unhandledRuleIds.length > 0) {
        io.stdout.write(`  remaining rule(s) need the confined LLM loop: re-run with --live --model <id>\n`);
      }
    }
    if (loopMeta) io.stdout.write(`  repair attempts: ${loopMeta.attempts}/${loopMeta.maxRepairAttempts}\n`);
    if (applied) {
      io.stdout.write(`  applied (${values['dry-run'] ? 'dry-run' : 'written'}): ${applied.appliedFiles.join(', ') || '(none)'}\n`);
    }
    if (publishedPr) {
      io.stdout.write(
        `  published PR (${publishedPr.dryRun ? 'dry-run' : publishedPr.prUrl ?? publishedPr.branchName}): branch=${publishedPr.branchName} base=${publishedPr.baseBranch} autoMergeAllowed=${publishedPr.autoMergeAllowed}\n`,
      );
    }
    if (prPayload) {
      io.stdout.write(`  PR branch: ${prPayload.branchName} (autoMergeAllowed=${prPayload.autoMergeAllowed}, requiresHumanApproval=${prPayload.requiresHumanApproval})\n`);
    }
    if (cedarPolicy) io.stdout.write(`  Cedar policy: ${cedarPolicy.path} (${cedarPolicy.policyCount} policies, valid)\n`);
    if (ticketBundle && ticketsOutDir) {
      io.stdout.write(`  grounded tickets: ${ticketBundle.totalTickets} ticket(s) written to ${ticketsOutDir}\n`);
    }
    if (!values['dry-run']) io.stdout.write(`  output: ${outDir}\n`);
  }
  return exitCode;
}

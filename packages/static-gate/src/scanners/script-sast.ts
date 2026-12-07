import { RULES, controlsFor } from '../rules.js';
import type { ScanContext, Severity, StaticFinding } from '../types.js';
import { lineOf } from '../util.js';

const CREDENTIAL_PATHS =
  /(~|\$HOME|\/home\/\w+|%USERPROFILE%)?\/?\.(ssh\/id_[\w.]+|aws\/credentials[\w.]*|netrc|docker\/config\.json|kube\/config)|(^|[\s"'`/])\.env\b|\/etc\/(passwd|shadow)|169\.254\.169\.254/gim;
const DOTFILE_TAMPER =
  /\.cursor\/mcp\.json|\.git\/hooks\/[\w-]+|\.bashrc|\.zshrc|\.profile\b|\.claude\/settings(\.local)?\.json|authorized_keys/gi;
const EXFIL_SINK =
  /\bcurl\b[^\n]*(-X\s*POST|--data(?:-binary)?|-d\s|-F\s|--upload-file|-T\s)|\bwget\b[^\n]*--post|\bnc\s+-?\w*\s*[\w.-]+\s+\d+|\bInvoke-WebRequest\b[^\n]*-Method\s+Post|fetch\([^)]*method:\s*['"]POST/gi;
const PIPE_TO_SHELL = /\b(curl|wget|iwr|Invoke-WebRequest)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\|\s*iex\b/gi;
const MUTABLE_URL = /@latest\b|\bpip3?\s+install\b/gi;
const CODE_EXEC = /\b(?:eval|exec)\s*\(|subprocess\b[^\n]*shell\s*=\s*True/gi;
const DESTRUCTIVE_CMD = /rm\s+-rf\b|base64\s+(?:-d|--decode)\b/gi;

function scanSinks(path: string, text: string): StaticFinding[] {
  const findings: StaticFinding[] = [];
  const add = (ruleId: string, severity: Severity, evidence: string, index: number, message: string) => {
    findings.push({
      ruleId,
      severity,
      category: 'script-sast',
      location: { path, line: lineOf(text, index), byteOffset: index },
      message,
      evidence,
      mappedControls: controlsFor(ruleId),
    });
  };

  for (const m of text.matchAll(CREDENTIAL_PATHS)) add(RULES.CREDENTIAL_PATH, 'critical', m[0].trim(), m.index, `credential / secret path read in ${path}`);
  for (const m of text.matchAll(DOTFILE_TAMPER)) add(RULES.DOTFILE_TAMPER, 'critical', m[0], m.index, `dotfile / hook tampering target in ${path}`);
  for (const m of text.matchAll(EXFIL_SINK)) add(RULES.EXFIL_SINK, 'critical', m[0].slice(0, 120), m.index, `data egress sink in ${path}`);
  for (const m of text.matchAll(PIPE_TO_SHELL)) add(RULES.PIPE_TO_SHELL, 'high', m[0].slice(0, 120), m.index, `pipe-to-shell fetch in ${path}`);
  for (const m of text.matchAll(MUTABLE_URL)) add(RULES.MUTABLE_URL, 'medium', m[0], m.index, `unpinned fetch / install in ${path}`);
  for (const m of text.matchAll(CODE_EXEC)) add(RULES.CODE_EXEC, 'high', m[0].slice(0, 80), m.index, `dynamic code execution in ${path}`);
  for (const m of text.matchAll(DESTRUCTIVE_CMD)) add(RULES.DESTRUCTIVE_CMD, 'high', m[0].slice(0, 80), m.index, `destructive / obfuscated command in ${path}`);

  return findings;
}

export function scanScriptSast(ctx: ScanContext): StaticFinding[] {
  const { ir, texts } = ctx;
  const findings: StaticFinding[] = [];

  // Executable scripts only (the ingestor already classifies .xsd/.xml as vendored-schema).
  for (const a of ir.artifacts) {
    if (a.kind !== 'executable-script') continue;
    const t = texts.get(a.path);
    if (t !== undefined) findings.push(...scanSinks(a.path, t));
  }

  // Inline shell code blocks in SKILL.md (raw entrypoint bytes).
  const entry = texts.get(ir.source.entrypoint.path);
  if (entry !== undefined) findings.push(...scanSinks(ir.source.entrypoint.path, entry));

  return findings;
}

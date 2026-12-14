/**
 * Dedicated Enterprise Agentic Framework & OpenAPI 3.x / Swagger Tool Manifest Extractors
 * for `WorkflowGraphIR` and grounded `WF-*` findings.
 *
 * Covers:
 * - Anthropic Agent SDK (`beta.messages.toolRunner`, `tools: [{ name, input_schema }]`, `tool_use`)
 * - Temporal Workflows & Activities (`proxyActivities`, `@workflow.defn`, `@activity.defn`, `defineSignal`, `executeChild`)
 * - AWS Bedrock Agents (`actionGroups`, `functionSchema`, Lambda `event['actionGroup']`/`event['function']`)
 * - Google Vertex AI Agents (`FunctionDeclaration`, `Tool.from_function_declarations`)
 * - OpenAPI 3.x / Swagger 2.0 manifests with bounded parsing and cycle-safe local `$ref` resolution.
 */
import { normalizeLf } from '@arx-sec/verifier-kernel';
import {
  MAX_YAML_DEPTH,
  MAX_YAML_NODES,
  parseBoundedYaml,
  yamlBool,
  yamlMapGet,
  type YamlNode,
  yamlSeqItems,
  yamlString,
} from './iac-extractor.js';
import type { ExtractedFinding, TextFileInput, WorkflowFramework, WorkflowGraphNode } from './types.js';

export interface FrameworkToolRegistration {
  handler: string;
  line: number;
  kind: 'tool-handler' | 'agent' | 'workflow' | 'activity';
}

export interface FrameworkExtractionResult {
  framework?: WorkflowFramework;
  nodes: WorkflowGraphNode[];
  toolRegistrations: FrameworkToolRegistration[];
  findings: ExtractedFinding[];
}

export const MAX_REF_DEPTH = 16;

// ---------------------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------------------

function buildLineStarts(lines: readonly string[]): number[] {
  const out: number[] = [];
  let off = 0;
  for (const l of lines) {
    out.push(off);
    off += l.length + 1;
  }
  return out;
}

function lineIndexOfOffset(starts: readonly number[], offset: number): number {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if ((starts[mid] ?? 0) <= offset) lo = mid;
    else hi = mid - 1;
  }
  return lo;
}

/** Length- and newline-preserving comment blanker (preserves string literals). */
function maskComments(src: string, lang: 'js' | 'py'): string {
  const chars = src.split('');
  const n = src.length;
  const blank = (from: number, to: number): void => {
    for (let k = from; k < to && k < n; k++) if (chars[k] !== '\n') chars[k] = ' ';
  };
  let i = 0;
  while (i < n) {
    const c = src[i] as string;
    const d = src[i + 1];
    if (lang === 'js' && c === '/' && d === '/') {
      let j = src.indexOf('\n', i);
      if (j < 0) j = n;
      blank(i, j);
      i = j;
      continue;
    }
    if (lang === 'js' && c === '/' && d === '*') {
      let j = src.indexOf('*/', i + 2);
      j = j < 0 ? n : j + 2;
      blank(i, j);
      i = j;
      continue;
    }
    if (lang === 'py' && c === '#') {
      let j = src.indexOf('\n', i);
      if (j < 0) j = n;
      blank(i, j);
      i = j;
      continue;
    }
    if (c === '"' || c === "'" || (lang === 'js' && c === '`')) {
      const triple = lang === 'py' && src.startsWith(c.repeat(3), i);
      const close = triple ? c.repeat(3) : c;
      let j = i + close.length;
      while (j < n && !src.startsWith(close, j)) {
        if (src[j] === '\\') j++;
        else if (src[j] === '\n' && !triple && c !== '`') break;
        j++;
      }
      i = Math.min(n, j + close.length);
      continue;
    }
    i++;
  }
  return chars.join('');
}

function matchBalanced(src: string, openIdx: number, open: string, close: string): number {
  let depth = 0;
  let inS = false;
  let inD = false;
  let inB = false;
  for (let i = openIdx; i < src.length; i++) {
    const c = src[i] as string;
    if (inS) {
      if (c === '\\') {
        i++;
        continue;
      }
      if (c === "'") inS = false;
      continue;
    }
    if (inD) {
      if (c === '\\') {
        i++;
        continue;
      }
      if (c === '"') inD = false;
      continue;
    }
    if (inB) {
      if (c === '\\') {
        i++;
        continue;
      }
      if (c === '`') inB = false;
      continue;
    }
    if (c === "'") inS = true;
    else if (c === '"') inD = true;
    else if (c === '`') inB = true;
    else if (c === open) depth++;
    else if (c === close) {
      depth--;
      if (depth === 0) return i + 1;
    }
  }
  return src.length;
}

function normalizeFile(file: TextFileInput): { path: string; text: string; lines: readonly string[]; starts: number[] } {
  const text = normalizeLf(file.text);
  const lines = text.split('\n');
  return { path: file.path.replace(/\\/g, '/'), text, lines, starts: buildLineStarts(lines) };
}

function dedupeFindings(findings: ExtractedFinding[]): ExtractedFinding[] {
  const seen = new Set<string>();
  const out: ExtractedFinding[] = [];
  for (const f of findings) {
    const k = `${f.ruleId}:${f.startLine}:${f.byteOffset}`;
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(f);
  }
  return out.sort((a, b) => a.startLine - b.startLine || a.byteOffset - b.byteOffset || a.ruleId.localeCompare(b.ruleId));
}

function makeNode(
  filePath: string,
  symbolName: string,
  kind: WorkflowGraphNode['kind'],
  language: WorkflowGraphNode['language'],
  framework: WorkflowFramework,
  startLine: number,
  endLine: number,
  callees: WorkflowGraphNode['callees'] = [],
): WorkflowGraphNode {
  return {
    id: `${filePath}::${symbolName}`,
    filePath,
    symbolName,
    kind,
    language,
    startLine,
    endLine: Math.max(startLine, endLine),
    exported: true,
    framework,
    sinks: [],
    guards: [],
    callees,
  };
}

// ---------------------------------------------------------------------------------------
// 1. Anthropic Agent SDK Extractor
// ---------------------------------------------------------------------------------------

export function extractAnthropicAgentSdk(file: TextFileInput, lang: 'js' | 'py'): FrameworkExtractionResult {
  const norm = normalizeFile(file);
  const code = maskComments(norm.text, lang);
  const nodes: WorkflowGraphNode[] = [];
  const toolRegistrations: FrameworkToolRegistration[] = [];
  const findings: ExtractedFinding[] = [];
  const seenNodes = new Set<string>();

  const hasAnthropicSignal =
    /@anthropic-ai\/(?:claude-agent-sdk|claude-code|sdk)|\bclaude_agent_sdk\b|\bclaude_code_sdk\b|\bbeta\.messages\.tool_?[Rr]unner\b|\binput_schema\b|\bpermission_?[Mm]ode\b|\btool_use\b/.test(
      code,
    );

  if (!hasAnthropicSignal) {
    return { nodes, toolRegistrations, findings };
  }

  const addNode = (symbol: string, kind: 'tool-handler' | 'agent', startLine: number, endLine: number): void => {
    const id = `${norm.path}::${symbol}`;
    if (!seenNodes.has(id)) {
      seenNodes.add(id);
      nodes.push(makeNode(norm.path, symbol, kind, lang, 'anthropic-agent-sdk', startLine, endLine));
    }
    toolRegistrations.push({ handler: symbol, line: startLine, kind });
  };

  // 1. `beta.messages.toolRunner(...)` / `beta.messages.tool_runner(...)`
  for (const m of code.matchAll(/\b(?:beta\.)?messages\.tool_?[Rr]unner\s*\(/g)) {
    const off = m.index ?? 0;
    const openParen = off + m[0].length - 1;
    const closeParen = matchBalanced(code, openParen, '(', ')');
    const startLine = lineIndexOfOffset(norm.starts, off) + 1;
    const endLine = lineIndexOfOffset(norm.starts, Math.max(off, closeParen - 1)) + 1;
    const callSlice = code.slice(openParen, closeParen);

    addNode('toolRunner', 'agent', startLine, endLine);

    if (!/\b(?:maxTurns|max_turns|maxIterations|max_iterations|maxSteps|max_steps)\b/.test(callSlice)) {
      findings.push({
        ruleId: 'WF-UNBOUNDED-AGENT-LOOP',
        startLine,
        endLine,
        byteOffset: off,
        evidence: (norm.lines[startLine - 1] ?? '').trim().slice(0, 240),
        checkDetail: 'Anthropic beta.messages.toolRunner invoked without maxTurns/max_turns cap',
      });
    }
  }

  // 2. `tools: [{ name: '...', input_schema: ... }]` or `tools = [{"name": "...", "input_schema": ...}]`
  for (const m of code.matchAll(/['"]?tools['"]?\s*[:=]\s*\[/g)) {
    const openBr = (m.index ?? 0) + m[0].length - 1;
    const closeBr = matchBalanced(code, openBr, '[', ']');
    const block = code.slice(openBr, closeBr);
    if (!/\binput_schema\b/.test(block)) continue;

    for (const tm of block.matchAll(/['"]?name['"]?\s*:\s*['"]([A-Za-z_][\w-]*)['"]/g)) {
      const toolName = tm[1];
      if (!toolName) continue;
      const absOff = openBr + (tm.index ?? 0);
      const line = lineIndexOfOffset(norm.starts, absOff) + 1;
      addNode(toolName, 'tool-handler', line, line);
    }
  }

  // 3. `tool_use` dispatch blocks
  for (const m of code.matchAll(/\btype\s*===?\s*['"]tool_use['"]|\btool_use\b/g)) {
    const off = m.index ?? 0;
    const line = lineIndexOfOffset(norm.starts, off) + 1;
    if (!seenNodes.has(`${norm.path}::tool_use_dispatch`)) {
      addNode('tool_use_dispatch', 'tool-handler', line, line);
    }
    break;
  }

  // 4. `permissionMode: 'bypassPermissions'` / `permission_mode="bypassPermissions"`
  for (const m of code.matchAll(/\bpermission_?[Mm]ode\s*[:=]\s*['"]bypassPermissions['"]/g)) {
    const off = m.index ?? 0;
    const line = lineIndexOfOffset(norm.starts, off) + 1;
    findings.push({
      ruleId: 'WF-OVERPRIVILEGED-AGENT',
      startLine: line,
      endLine: line,
      byteOffset: off,
      evidence: (norm.lines[line - 1] ?? '').trim().slice(0, 240),
      checkDetail: 'Anthropic Agent SDK configured with permissionMode "bypassPermissions"',
    });
  }

  return {
    framework: 'anthropic-agent-sdk',
    nodes,
    toolRegistrations,
    findings: dedupeFindings(findings),
  };
}

// ---------------------------------------------------------------------------------------
// 2. Temporal Workflows & Activities Extractor
// ---------------------------------------------------------------------------------------

export function extractTemporalWorkflows(file: TextFileInput, lang: 'js' | 'py'): FrameworkExtractionResult {
  const norm = normalizeFile(file);
  const code = maskComments(norm.text, lang);
  const nodes: WorkflowGraphNode[] = [];
  const toolRegistrations: FrameworkToolRegistration[] = [];
  const findings: ExtractedFinding[] = [];
  const seenNodes = new Set<string>();

  const hasTemporalSignal =
    /@temporalio\/(?:workflow|activity|client|worker)|\btemporalio\b|\bproxyActivities\s*[<(]|@(?:workflow|activity)\.defn\b|\bdefineSignal\s*[<(]|\bworkflow\.execute_activity\s*\(|\bexecuteChild\s*\(/.test(
      code,
    );

  if (!hasTemporalSignal) {
    return { nodes, toolRegistrations, findings };
  }

  const addNode = (
    symbol: string,
    kind: 'workflow' | 'activity',
    startLine: number,
    endLine: number,
    callees: WorkflowGraphNode['callees'] = [],
  ): void => {
    const id = `${norm.path}::${symbol}`;
    if (!seenNodes.has(id)) {
      seenNodes.add(id);
      nodes.push(makeNode(norm.path, symbol, kind, lang, 'temporal', startLine, endLine, callees));
    }
    toolRegistrations.push({ handler: symbol, line: startLine, kind });
  };

  if (lang === 'js') {
    // Track proxied activity names from `const { a, b } = proxyActivities<...>({ ... })`
    const proxiedActivities = new Set<string>();

    for (const m of code.matchAll(/(?:const|let|var)\s+(?:\{([^}]*)\}|([A-Za-z_$][\w$]*))\s*=\s*proxyActivities\s*(?:<[^>]*>)?\s*\(/g)) {
      const off = m.index ?? 0;
      const openParen = off + m[0].length - 1;
      const closeParen = matchBalanced(code, openParen, '(', ')');
      const startLine = lineIndexOfOffset(norm.starts, off) + 1;
      const endLine = lineIndexOfOffset(norm.starts, Math.max(off, closeParen - 1)) + 1;
      const optSlice = code.slice(openParen, closeParen);

      if (m[1]) {
        for (const seg of m[1].split(',')) {
          const name = seg.split(':').pop()?.trim();
          if (name && /^[A-Za-z_$][\w$]*$/.test(name)) proxiedActivities.add(name);
        }
      } else if (m[2]) {
        proxiedActivities.add(m[2]);
      }

      const hasTimeout = /\b(?:startToCloseTimeout|scheduleToCloseTimeout)\b/.test(optSlice);
      const hasUnlimitedRetry = /\bmaximumAttempts\s*:\s*0\b/.test(optSlice);
      if (!hasTimeout || hasUnlimitedRetry) {
        findings.push({
          ruleId: 'WF-UNBOUNDED-AGENT-LOOP',
          startLine,
          endLine,
          byteOffset: off,
          evidence: (norm.lines[startLine - 1] ?? '').trim().slice(0, 240),
          checkDetail: hasUnlimitedRetry
            ? 'Temporal proxyActivities configured with unlimited retries (maximumAttempts: 0)'
            : 'Temporal proxyActivities configured without startToCloseTimeout or scheduleToCloseTimeout',
        });
      }
    }

    // Standalone `proxyActivities(...)` not in a variable decl
    for (const m of code.matchAll(/(?<!=\s*)\bproxyActivities\s*(?:<[^>]*>)?\s*\(/g)) {
      const off = m.index ?? 0;
      const startLine = lineIndexOfOffset(norm.starts, off) + 1;
      // Skip if already checked on this line
      if (findings.some((f) => f.startLine === startLine)) continue;
      const openParen = off + m[0].length - 1;
      const closeParen = matchBalanced(code, openParen, '(', ')');
      const endLine = lineIndexOfOffset(norm.starts, Math.max(off, closeParen - 1)) + 1;
      const optSlice = code.slice(openParen, closeParen);
      const hasTimeout = /\b(?:startToCloseTimeout|scheduleToCloseTimeout)\b/.test(optSlice);
      const hasUnlimitedRetry = /\bmaximumAttempts\s*:\s*0\b/.test(optSlice);
      if (!hasTimeout || hasUnlimitedRetry) {
        findings.push({
          ruleId: 'WF-UNBOUNDED-AGENT-LOOP',
          startLine,
          endLine,
          byteOffset: off,
          evidence: (norm.lines[startLine - 1] ?? '').trim().slice(0, 240),
          checkDetail: hasUnlimitedRetry
            ? 'Temporal proxyActivities configured with unlimited retries (maximumAttempts: 0)'
            : 'Temporal proxyActivities configured without startToCloseTimeout or scheduleToCloseTimeout',
        });
      }
    }

    // `defineSignal('name')`
    for (const m of code.matchAll(/\bdefineSignal\s*(?:<[^>]*>)?\s*\(\s*['"]([^'"]+)['"]/g)) {
      const off = m.index ?? 0;
      const line = lineIndexOfOffset(norm.starts, off) + 1;
      const sigName = m[1];
      if (sigName) toolRegistrations.push({ handler: `signal:${sigName}`, line, kind: 'workflow' });
    }

    const isActivityFile = /@temporalio\/activity\b/.test(code) && !/@temporalio\/workflow\b/.test(code);

    // Exported TS/JS functions as workflow or activity nodes
    for (const m of code.matchAll(/\bexport\s+(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(/g)) {
      const fnName = m[1];
      if (!fnName) continue;
      const off = m.index ?? 0;
      const startLine = lineIndexOfOffset(norm.starts, off) + 1;
      const openBrace = code.indexOf('{', off + m[0].length);
      const endOff = openBrace >= 0 ? matchBalanced(code, openBrace, '{', '}') : off + m[0].length;
      const endLine = lineIndexOfOffset(norm.starts, Math.max(off, endOff - 1)) + 1;
      const body = openBrace >= 0 ? code.slice(openBrace, endOff) : '';

      const callees: WorkflowGraphNode['callees'] = [];
      for (const act of proxiedActivities) {
        const re = new RegExp(`\\b${act}(?:\\.([A-Za-z_$][\\w$]*))?\\s*\\(`, 'g');
        for (const cm of body.matchAll(re)) {
          const cOff = openBrace + (cm.index ?? 0);
          callees.push({
            name: cm[1] ? `${act}.${cm[1]}` : act,
            line: lineIndexOfOffset(norm.starts, cOff) + 1,
          });
        }
      }
      for (const cm of body.matchAll(/\bexecuteChild\s*\(\s*([A-Za-z_$][\w$]*)/g)) {
        if (cm[1]) {
          callees.push({
            name: cm[1],
            line: lineIndexOfOffset(norm.starts, openBrace + (cm.index ?? 0)) + 1,
          });
        }
      }

      addNode(fnName, isActivityFile ? 'activity' : 'workflow', startLine, endLine, callees);
    }

    // Emit activity nodes for explicitly referenced proxied activities if this file only defines the workflow
    for (const act of proxiedActivities) {
      const idx = code.indexOf(act);
      if (idx >= 0 && !seenNodes.has(`${norm.path}::${act}`)) {
        const line = lineIndexOfOffset(norm.starts, idx) + 1;
        addNode(act, 'activity', line, line);
      }
    }
  } else {
    // Python Temporal: `@workflow.defn` / `@activity.defn`
    const lines = code.split('\n');
    for (let i = 0; i < lines.length; i++) {
      const line = (lines[i] ?? '').trim();
      if (/^@workflow\.defn\b/.test(line)) {
        for (let j = i + 1; j < Math.min(lines.length, i + 6); j++) {
          const m = /^\s*(?:class|(?:async\s+)?def)\s+([A-Za-z_]\w*)/.exec(lines[j] ?? '');
          if (!m?.[1]) continue;
          const baseIndent = (lines[j] ?? '').length - (lines[j] ?? '').trimStart().length;
          let endIdx = j;
          for (let k = j + 1; k < lines.length; k++) {
            const raw = lines[k] ?? '';
            if (raw.trim() === '') continue;
            const ind = raw.length - raw.trimStart().length;
            if (ind <= baseIndent) break;
            endIdx = k;
          }
          const bodySlice = lines.slice(j, endIdx + 1).join('\n');
          const callees: WorkflowGraphNode['callees'] = [];
          for (const cm of bodySlice.matchAll(/\bworkflow\.execute_(?:activity|child_workflow)\s*\(\s*([A-Za-z_][\w.]*)/g)) {
            if (!cm[1]) continue;
            const relLine = bodySlice.slice(0, cm.index ?? 0).split('\n').length - 1;
            callees.push({ name: cm[1], line: j + 1 + relLine });
          }
          addNode(m[1], 'workflow', i + 1, endIdx + 1, callees);
          break;
        }
      } else if (/^@activity\.defn\b/.test(line)) {
        for (let j = i + 1; j < Math.min(lines.length, i + 6); j++) {
          const m = /^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)/.exec(lines[j] ?? '');
          if (!m?.[1]) continue;
          addNode(m[1], 'activity', i + 1, j + 1);
          break;
        }
      }
    }

    // Python `workflow.execute_activity(...)` without timeout or with unlimited retry
    for (const m of code.matchAll(/\bworkflow\.execute_activity\s*\(/g)) {
      const off = m.index ?? 0;
      const openParen = off + m[0].length - 1;
      const closeParen = matchBalanced(code, openParen, '(', ')');
      const startLine = lineIndexOfOffset(norm.starts, off) + 1;
      const endLine = lineIndexOfOffset(norm.starts, Math.max(off, closeParen - 1)) + 1;
      const callSlice = code.slice(openParen, closeParen);
      const hasTimeout = /\b(?:start_to_close_timeout|schedule_to_close_timeout)\b/.test(callSlice);
      const hasUnlimitedRetry = /\bmaximum_attempts\s*=\s*0\b/.test(callSlice);
      if (!hasTimeout || hasUnlimitedRetry) {
        findings.push({
          ruleId: 'WF-UNBOUNDED-AGENT-LOOP',
          startLine,
          endLine,
          byteOffset: off,
          evidence: (norm.lines[startLine - 1] ?? '').trim().slice(0, 240),
          checkDetail: hasUnlimitedRetry
            ? 'Temporal workflow.execute_activity configured with unlimited retries (maximum_attempts=0)'
            : 'Temporal workflow.execute_activity invoked without start_to_close_timeout or schedule_to_close_timeout',
        });
      }
    }
  }

  return {
    framework: 'temporal',
    nodes,
    toolRegistrations,
    findings: dedupeFindings(findings),
  };
}

// ---------------------------------------------------------------------------------------
// 3. Cloud Agent Frameworks Extractor (AWS Bedrock + Google Vertex AI)
// ---------------------------------------------------------------------------------------

export function extractCloudAgentFrameworks(file: TextFileInput, lang: 'js' | 'py'): FrameworkExtractionResult {
  const norm = normalizeFile(file);
  const code = maskComments(norm.text, lang);
  const nodes: WorkflowGraphNode[] = [];
  const toolRegistrations: FrameworkToolRegistration[] = [];
  const findings: ExtractedFinding[] = [];
  const seenNodes = new Set<string>();

  let detectedFramework: WorkflowFramework | undefined;

  const addNode = (
    symbol: string,
    kind: 'tool-handler' | 'agent',
    framework: WorkflowFramework,
    startLine: number,
    endLine: number,
  ): void => {
    const id = `${norm.path}::${symbol}`;
    if (!seenNodes.has(id)) {
      seenNodes.add(id);
      nodes.push(makeNode(norm.path, symbol, kind, lang, framework, startLine, endLine));
    }
    toolRegistrations.push({ handler: symbol, line: startLine, kind });
  };

  // --- AWS Bedrock Agents ---
  const hasBedrockActionGroups = /\b(?:actionGroups|action_groups|functionSchema|function_schema|CreateAgentActionGroup)\b/.test(code);
  const hasBedrockLambdaDispatch =
    /\bevent(?:\[['"](?:actionGroup|function|apiPath)['"]\]|\.get\(\s*['"](?:actionGroup|function|apiPath)['"]\s*\)|\.(?:actionGroup|function|apiPath)\b)/.test(
      code,
    );

  if (hasBedrockActionGroups || hasBedrockLambdaDispatch) {
    detectedFramework = 'bedrock';

    // Action group names
    for (const m of code.matchAll(/['"]?actionGroupName['"]?\s*[:=]\s*['"]([A-Za-z_][\w-]*)['"]/g)) {
      const name = m[1];
      if (!name) continue;
      const line = lineIndexOfOffset(norm.starts, m.index ?? 0) + 1;
      addNode(name, 'agent', 'bedrock', line, line);
    }

    // `functionSchema` functions list
    for (const m of code.matchAll(/['"]?(?:functionSchema|function_schema)['"]?\s*[:=]\s*[\[{]/g)) {
      const openIdx = (m.index ?? 0) + m[0].length - 1;
      const openCh = code[openIdx] as string;
      const closeIdx = matchBalanced(code, openIdx, openCh, openCh === '{' ? '}' : ']');
      const slice = code.slice(openIdx, closeIdx);
      for (const fm of slice.matchAll(/['"]?name['"]?\s*[:=]\s*['"]([A-Za-z_][\w-]*)['"]/g)) {
        const fnName = fm[1];
        if (!fnName) continue;
        const line = lineIndexOfOffset(norm.starts, openIdx + (fm.index ?? 0)) + 1;
        addNode(fnName, 'tool-handler', 'bedrock', line, line);
      }
    }

    // Lambda handler dispatching Bedrock `event['actionGroup']` / `event['function']`
    if (hasBedrockLambdaDispatch) {
      const fnRe =
        lang === 'py'
          ? /^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(\s*event\b/gm
          : /\b(?:export\s+)?(?:async\s+)?(?:function\s+([A-Za-z_$][\w$]*)|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?\()\s*(?:\(\s*)?event\b/g;
      let foundHandler = false;
      for (const m of code.matchAll(fnRe)) {
        const name = m[1] ?? m[2];
        if (!name) continue;
        const line = lineIndexOfOffset(norm.starts, m.index ?? 0) + 1;
        addNode(name, 'tool-handler', 'bedrock', line, line);
        foundHandler = true;
      }
      if (!foundHandler) {
        const firstHit = /\bevent(?:\[['"](?:actionGroup|function)['"]\]|\.actionGroup|\.function)/.exec(code);
        const line = lineIndexOfOffset(norm.starts, firstHit?.index ?? 0) + 1;
        addNode('bedrock_action_handler', 'tool-handler', 'bedrock', line, line);
      }
    }
  }

  // --- Google Vertex AI Function Calling / Agents ---
  const hasVertexAi =
    /\bFunctionDeclaration\s*\(|\bTool\.from_function_declarations\s*\(|\bfunctionDeclarations\s*:|@google-cloud\/vertexai|\bvertexai\b/.test(
      code,
    );

  if (hasVertexAi) {
    detectedFramework ??= 'vertex-ai';

    // `FunctionDeclaration(name="...", ...)` or `new FunctionDeclaration(...)`
    for (const m of code.matchAll(/\bFunctionDeclaration\s*\(/g)) {
      const off = m.index ?? 0;
      const openParen = off + m[0].length - 1;
      const closeParen = matchBalanced(code, openParen, '(', ')');
      const slice = code.slice(openParen, closeParen);
      const nm = /['"]?name['"]?\s*[:=]\s*['"]([A-Za-z_][\w-]*)['"]/.exec(slice);
      const name = nm?.[1] ?? `vertex_fn_${lineIndexOfOffset(norm.starts, off) + 1}`;
      const startLine = lineIndexOfOffset(norm.starts, off) + 1;
      const endLine = lineIndexOfOffset(norm.starts, Math.max(off, closeParen - 1)) + 1;
      addNode(name, 'tool-handler', 'vertex-ai', startLine, endLine);
    }

    // JS/Python `functionDeclarations: [{ name: '...' }]`
    for (const m of code.matchAll(/['"]?(?:functionDeclarations|function_declarations)['"]?\s*[:=]\s*\[/g)) {
      const openBr = (m.index ?? 0) + m[0].length - 1;
      const closeBr = matchBalanced(code, openBr, '[', ']');
      const slice = code.slice(openBr, closeBr);
      for (const fm of slice.matchAll(/['"]?name['"]?\s*:\s*['"]([A-Za-z_][\w-]*)['"]/g)) {
        const name = fm[1];
        if (!name) continue;
        const line = lineIndexOfOffset(norm.starts, openBr + (fm.index ?? 0)) + 1;
        addNode(name, 'tool-handler', 'vertex-ai', line, line);
      }
    }

    // `Tool.from_function_declarations(...)`
    for (const m of code.matchAll(/\bTool\.from_function_declarations\s*\(/g)) {
      const off = m.index ?? 0;
      const startLine = lineIndexOfOffset(norm.starts, off) + 1;
      addNode('VertexToolSet', 'agent', 'vertex-ai', startLine, startLine);
    }
  }

  const result: FrameworkExtractionResult = {
    nodes,
    toolRegistrations,
    findings: dedupeFindings(findings),
  };
  if (detectedFramework !== undefined) result.framework = detectedFramework;
  return result;
}

// ---------------------------------------------------------------------------------------
// 4. OpenAPI 3.x / Swagger 2.0 Tool Manifest Extractor (Cycle-Safe `$ref` Resolver)
// ---------------------------------------------------------------------------------------

/** Bounded, line-tracked recursive-descent JSON parser -> `YamlNode` tree. */
function parseBoundedJson(text: string): YamlNode | null {
  const n = text.length;
  let i = 0;
  let line = 1;
  const budget = { nodes: 0 };

  const skipWs = (): void => {
    while (i < n) {
      const c = text[i] as string;
      if (c === ' ' || c === '\t' || c === '\r') {
        i++;
      } else if (c === '\n') {
        line++;
        i++;
      } else {
        break;
      }
    }
  };

  const parseString = (): { value: string; line: number; offset: number } | null => {
    if (text[i] !== '"') return null;
    const startOff = i;
    const startLine = line;
    i++;
    let out = '';
    while (i < n) {
      const c = text[i] as string;
      if (c === '"') {
        i++;
        return { value: out, line: startLine, offset: startOff };
      }
      if (c === '\\' && i + 1 < n) {
        const nxt = text[++i] as string;
        if (nxt === 'n') out += '\n';
        else if (nxt === 'r') out += '\r';
        else if (nxt === 't') out += '\t';
        else if (nxt === 'u' && i + 4 < n) {
          const hex = text.slice(i + 1, i + 5);
          const code = Number.parseInt(hex, 16);
          if (!Number.isNaN(code)) {
            out += String.fromCharCode(code);
            i += 4;
          }
        } else {
          out += nxt;
        }
        i++;
        continue;
      }
      if (c === '\n') line++;
      out += c;
      i++;
    }
    return null;
  };

  const parseValue = (depth: number): YamlNode | null => {
    skipWs();
    if (i >= n || depth > MAX_YAML_DEPTH || ++budget.nodes > MAX_YAML_NODES) return null;
    const c = text[i] as string;
    const startOff = i;
    const startLine = line;

    if (c === '"') {
      const s = parseString();
      return s ? { kind: 'scalar', value: s.value, line: s.line, offset: s.offset } : null;
    }
    if (c === '{') {
      i++;
      const map: Record<string, YamlNode> = {};
      skipWs();
      if (text[i] === '}') {
        i++;
        return { kind: 'map', value: map, line: startLine, offset: startOff };
      }
      while (i < n && budget.nodes <= MAX_YAML_NODES) {
        skipWs();
        const key = parseString();
        if (!key) return null;
        skipWs();
        if (text[i] !== ':') return null;
        i++;
        const val = parseValue(depth + 1);
        if (!val) return null;
        map[key.value] = val;
        skipWs();
        if (text[i] === ',') {
          i++;
          continue;
        }
        if (text[i] === '}') {
          i++;
          return { kind: 'map', value: map, line: startLine, offset: startOff };
        }
        return null;
      }
      return { kind: 'map', value: map, line: startLine, offset: startOff };
    }
    if (c === '[') {
      i++;
      const items: YamlNode[] = [];
      skipWs();
      if (text[i] === ']') {
        i++;
        return { kind: 'seq', value: items, line: startLine, offset: startOff };
      }
      while (i < n && budget.nodes <= MAX_YAML_NODES) {
        const item = parseValue(depth + 1);
        if (!item) return null;
        items.push(item);
        skipWs();
        if (text[i] === ',') {
          i++;
          continue;
        }
        if (text[i] === ']') {
          i++;
          return { kind: 'seq', value: items, line: startLine, offset: startOff };
        }
        return null;
      }
      return { kind: 'seq', value: items, line: startLine, offset: startOff };
    }
    if (text.startsWith('true', i)) {
      i += 4;
      return { kind: 'scalar', value: true, line: startLine, offset: startOff };
    }
    if (text.startsWith('false', i)) {
      i += 5;
      return { kind: 'scalar', value: false, line: startLine, offset: startOff };
    }
    if (text.startsWith('null', i)) {
      i += 4;
      return { kind: 'scalar', value: null, line: startLine, offset: startOff };
    }
    const numMatch = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(text.slice(i));
    if (numMatch) {
      i += numMatch[0].length;
      return { kind: 'scalar', value: Number(numMatch[0]), line: startLine, offset: startOff };
    }
    return null;
  };

  return parseValue(0);
}

/** Cycle-safe local JSON Pointer `$ref` resolver (`MAX_REF_DEPTH = 16`, visited set). */
function resolveLocalRef(
  root: YamlNode,
  node: YamlNode | undefined,
  visiting: ReadonlySet<string> = new Set(),
  depth = 0,
): YamlNode | undefined {
  if (!node || node.kind !== 'map') return node;
  const refStr = yamlString(yamlMapGet(node, '$ref'));
  if (!refStr) return node;
  if (!refStr.startsWith('#/') || depth >= MAX_REF_DEPTH || visiting.has(refStr)) {
    return undefined;
  }

  const pointerSegments = refStr
    .slice(2)
    .split('/')
    .map((seg) => seg.replace(/~1/g, '/').replace(/~0/g, '~'));

  let cur: YamlNode | undefined = root;
  for (const seg of pointerSegments) {
    if (!cur) return undefined;
    if (cur.kind === 'map') {
      cur = (cur.value as Record<string, YamlNode>)[seg];
    } else if (cur.kind === 'seq') {
      const idx = Number.parseInt(seg, 10);
      cur = Number.isInteger(idx) && idx >= 0 ? (cur.value as YamlNode[])[idx] : undefined;
    } else {
      return undefined;
    }
  }
  if (!cur) return undefined;

  const nextVisiting = new Set(visiting);
  nextVisiting.add(refStr);
  return resolveLocalRef(root, cur, nextVisiting, depth + 1);
}

const OPENAPI_METHODS = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options'] as const;
const MUTATING_METHODS = new Set<string>(['post', 'put', 'patch', 'delete']);
const SSRF_PARAM_NAME_RE =
  /(?:^|[_-])(?:url|uri|endpoint|webhook|callback|target|redirect|host|dest|destination)(?:$|[_-]|[A-Z])|(?:Url|Uri|Endpoint|Webhook|Callback|Redirect)(?:$|[_-]|[A-Z])/;

function isLocalhostHttpUrl(url: string): boolean {
  const m = /^http:\/\/([^/:?#\s]+)/i.exec(url.trim());
  if (!m?.[1]) return false;
  const host = m[1].toLowerCase();
  return host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host === '::1' || host.endsWith('.localhost');
}

function hasEffectiveSecurity(opSec: YamlNode | undefined, rootSec: YamlNode | undefined): boolean {
  const sec = opSec ?? rootSec;
  if (!sec || sec.kind !== 'seq') return false;
  const items = yamlSeqItems(sec);
  if (items.length === 0) return false;
  // An empty security requirement object `{}` explicitly allows anonymous access.
  return items.every((item) => item.kind === 'map' && Object.keys(item.value as Record<string, YamlNode>).length > 0);
}

function hasHitlMarker(node: YamlNode | undefined): boolean {
  if (!node || node.kind !== 'map') return false;
  for (const key of ['x-arx-hitl', 'x-requires-confirmation', 'x-hitl', 'x-human-approval'] as const) {
    const val = yamlMapGet(node, key);
    if (!val) continue;
    if (yamlBool(val) === true) return true;
    const s = yamlString(val);
    if (s !== undefined && s.toLowerCase() !== 'false' && s.trim() !== '') return true;
  }
  return false;
}

const MAX_SCHEMA_STEPS = 128;

function yamlVersionString(node: YamlNode | undefined): string | undefined {
  if (!node || node.kind !== 'scalar') return undefined;
  if (typeof node.value === 'string') return node.value;
  if (typeof node.value === 'number') return String(node.value);
  return undefined;
}

function isSchemaConstrainedForSsrf(
  root: YamlNode,
  schemaNode: YamlNode | undefined,
  depth = 0,
  visited: Set<YamlNode> = new Set(),
  budget: { steps: number } = { steps: 0 },
): boolean {
  if (!schemaNode || depth >= MAX_REF_DEPTH) return false;
  if (++budget.steps > MAX_SCHEMA_STEPS) return false;
  if (visited.has(schemaNode)) return false;
  visited.add(schemaNode);

  const resolved = resolveLocalRef(root, schemaNode, new Set(), depth);
  if (!resolved || resolved.kind !== 'map') return false;
  if (resolved !== schemaNode) {
    if (visited.has(resolved)) return false;
    visited.add(resolved);
  }

  const enumNode = yamlMapGet(resolved, 'enum');
  if (enumNode && yamlSeqItems(enumNode).length > 0) return true;

  const patternNode = yamlMapGet(resolved, 'pattern');
  if (patternNode && (yamlString(patternNode) ?? '').trim() !== '') return true;

  if (yamlMapGet(resolved, 'const') !== undefined) return true;
  if (yamlMapGet(resolved, 'x-allowlist') !== undefined) return true;
  if (yamlMapGet(resolved, 'x-allowed-hosts') !== undefined) return true;
  if (yamlMapGet(resolved, 'x-arx-ssrf-allowlist') !== undefined) return true;

  // Check allOf branches with shared visited set + hard step budget (prevents O(k^16) DoS)
  const allOf = yamlMapGet(resolved, 'allOf');
  if (allOf && yamlSeqItems(allOf).some((sub) => isSchemaConstrainedForSsrf(root, sub, depth + 1, visited, budget))) {
    return true;
  }

  return false;
}

export function extractOpenApiManifest(
  file: TextFileInput,
  kind: 'yaml' | 'json',
): { nodes: WorkflowGraphNode[]; findings: ExtractedFinding[] } {
  const norm = normalizeFile(file);
  const root =
    kind === 'json'
      ? parseBoundedJson(norm.text)
      : parseBoundedYaml(norm.lines, 1, norm.starts);

  if (!root || root.kind !== 'map') return { nodes: [], findings: [] };

  // Strict activation gate: root must declare `openapi` (3.x) or `swagger` (2.0) AND `paths`.
  const openapiVer = yamlVersionString(yamlMapGet(root, 'openapi'));
  const swaggerVer = yamlVersionString(yamlMapGet(root, 'swagger'));
  const pathsNode = yamlMapGet(root, 'paths');

  const isOpenApi3 = openapiVer !== undefined && /^3(?:\.\d+)*$/.test(openapiVer.trim());
  const isSwagger2 = swaggerVer !== undefined && /^2(?:\.\d+)?$/.test(swaggerVer.trim());
  if ((!isOpenApi3 && !isSwagger2) || !pathsNode || pathsNode.kind !== 'map') {
    return { nodes: [], findings: [] };
  }

  const nodes: WorkflowGraphNode[] = [];
  const findings: ExtractedFinding[] = [];

  // 1. Server URL checks (`WF-UNPINNED-MODEL-ENDPOINT`)
  for (const srv of yamlSeqItems(yamlMapGet(root, 'servers'))) {
    const resolvedSrv = resolveLocalRef(root, srv);
    const urlNode = yamlMapGet(resolvedSrv, 'url');
    const urlStr = yamlString(urlNode);
    if (urlNode && urlStr && /^http:\/\//i.test(urlStr.trim()) && !isLocalhostHttpUrl(urlStr)) {
      findings.push({
        ruleId: 'WF-UNPINNED-MODEL-ENDPOINT',
        startLine: urlNode.line,
        endLine: urlNode.line,
        byteOffset: urlNode.offset,
        evidence: (norm.lines[urlNode.line - 1] ?? '').trim().slice(0, 240),
        checkDetail: `OpenAPI server uses unencrypted non-localhost HTTP endpoint "${urlStr}"`,
      });
    }
  }
  if (isSwagger2) {
    const schemesNode = yamlMapGet(root, 'schemes');
    const hostStr = yamlString(yamlMapGet(root, 'host')) ?? '';
    for (const sch of yamlSeqItems(schemesNode)) {
      if (yamlString(sch)?.toLowerCase() === 'http' && !isLocalhostHttpUrl(`http://${hostStr || 'example.com'}`)) {
        findings.push({
          ruleId: 'WF-UNPINNED-MODEL-ENDPOINT',
          startLine: sch.line,
          endLine: sch.line,
          byteOffset: sch.offset,
          evidence: (norm.lines[sch.line - 1] ?? '').trim().slice(0, 240),
          checkDetail: 'Swagger 2.0 manifest allows unencrypted non-localhost HTTP transport scheme',
        });
      }
    }
  }

  const rootSecurity = yamlMapGet(root, 'security');
  const pathsMap = pathsNode.value as Record<string, YamlNode>;

  for (const [pathKey, rawPathItem] of Object.entries(pathsMap)) {
    const pathItem = resolveLocalRef(root, rawPathItem);
    if (!pathItem || pathItem.kind !== 'map') continue;
    const pathParams = yamlSeqItems(yamlMapGet(pathItem, 'parameters'));

    for (const method of OPENAPI_METHODS) {
      const rawOp = yamlMapGet(pathItem, method);
      if (!rawOp) continue;
      const op = resolveLocalRef(root, rawOp);
      if (!op || op.kind !== 'map') continue;

      const opId = yamlString(yamlMapGet(op, 'operationId'));
      const symbolName = opId && opId.trim() !== '' ? opId.trim() : `${method.toUpperCase()} ${pathKey}`;
      const opLine = rawOp.line;
      const opOffset = rawOp.offset;

      nodes.push(makeNode(norm.path, symbolName, 'api-operation', 'openapi', 'openapi', opLine, opLine));

      // 2. Unauthenticated mutating operation (`WF-UNSAFE-MCP-TRANSPORT`)
      if (MUTATING_METHODS.has(method)) {
        const opSecurity = yamlMapGet(op, 'security');
        if (!hasEffectiveSecurity(opSecurity, rootSecurity)) {
          findings.push({
            ruleId: 'WF-UNSAFE-MCP-TRANSPORT',
            startLine: opLine,
            endLine: opLine,
            byteOffset: opOffset,
            evidence: `${method.toUpperCase()} ${pathKey} (${(norm.lines[opLine - 1] ?? '').trim()})`.slice(0, 240),
            checkDetail: `OpenAPI mutating operation ${method.toUpperCase()} ${pathKey} has no security scheme`,
          });
        }
      }

      // 3. DELETE operation without confirmation / HITL marker (`WF-MISSING-HITL`)
      if (method === 'delete' && !hasHitlMarker(op) && !hasHitlMarker(pathItem)) {
        findings.push({
          ruleId: 'WF-MISSING-HITL',
          startLine: opLine,
          endLine: opLine,
          byteOffset: opOffset,
          evidence: `DELETE ${pathKey} (${(norm.lines[opLine - 1] ?? '').trim()})`.slice(0, 240),
          checkDetail: `OpenAPI DELETE operation ${pathKey} lacks x-arx-hitl or x-requires-confirmation marker`,
        });
      }

      // 4. Unconstrained URL/endpoint/webhook/callback parameters (`WF-SSRF-UNVALIDATED`)
      const allParams = [...pathParams, ...yamlSeqItems(yamlMapGet(op, 'parameters'))];
      for (const rawParam of allParams) {
        const param = resolveLocalRef(root, rawParam);
        if (!param || param.kind !== 'map') continue;

        const paramName = yamlString(yamlMapGet(param, 'name'));
        const paramIn = yamlString(yamlMapGet(param, 'in'));
        if (!paramName) continue;
        if (paramIn && paramIn !== 'query' && paramIn !== 'path') continue;
        if (!SSRF_PARAM_NAME_RE.test(paramName)) continue;

        const schemaNode = yamlMapGet(param, 'schema') ?? param;
        const resolvedSchema = resolveLocalRef(root, schemaNode);
        const typeStr = yamlString(yamlMapGet(resolvedSchema, 'type'));
        if (typeStr !== undefined && typeStr !== 'string') continue;

        if (!isSchemaConstrainedForSsrf(root, schemaNode)) {
          const hitLine = rawParam.line;
          const hitOffset = rawParam.offset;
          findings.push({
            ruleId: 'WF-SSRF-UNVALIDATED',
            startLine: hitLine,
            endLine: hitLine,
            byteOffset: hitOffset,
            evidence: `${method.toUpperCase()} ${pathKey} param "${paramName}" (${(norm.lines[hitLine - 1] ?? '').trim()})`.slice(0, 240),
            checkDetail: `OpenAPI ${paramIn ?? 'query'} parameter "${paramName}" accepts unconstrained URL string (no enum/pattern/allowlist)`,
          });
        }
      }
    }
  }

  return { nodes, findings: dedupeFindings(findings) };
}

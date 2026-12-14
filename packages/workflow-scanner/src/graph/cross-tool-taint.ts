/**
 * E3.3 — AST & Graph Cross-Tool Indirect Prompt Injection Taint Analyzer (`WF-CROSS-TOOL-INJECTION`).
 *
 * Uses real ASTs (`ts.createSourceFile` for JS/TS, `parsePython` for Python, `parseGo` for Go)
 * combined with `WorkflowGraphIR` call/import edges to trace untrusted Tool A outputs (web fetch,
 * email/ticket/Slack/issue/doc readers, RAG retrieval, external MCP `callTool` responses) through
 * true per-variable def-use chains and up to `CROSS_TOOL_MAX_DEPTH = 4` cross-file call hops into
 * Tool B sinks (LLM prompts or privileged tool calls).
 *
 * Security guarantees:
 * - Comments and string literals mentioning sanitizers are ignored structurally by the ASTs.
 * - Sanitization clears taint ONLY on the variable produced by a real AST call to a built-in
 *   prompt sanitizer, schema validator, or enterprise `approvedSanitizers.promptInjection` helper
 *   (immune to unused sanitizer variables, unrelated sanitized variables, and re-tainting).
 * - Cycle-safe bounded graph traversal (`<= CROSS_TOOL_MAX_DEPTH` hops).
 */
import { normalizeLf } from '@arx-sec/verifier-kernel';
import ts from 'typescript';
import { lineStartOffsets, normalizeGraphPath } from './builder.js';
import { type GoProgram, type GoToken, parseGo } from './go-ast.js';
import { parsePython, type PyExpr, type PyStmt } from './py-ast.js';
import { paramBit } from './ts-ast.js';
import type { ApprovedSanitizers, CrossToolTaintMatch, WorkflowGraphIR, WorkflowGraphNode } from './types.js';

export const CROSS_TOOL_MAX_DEPTH = 4;

export const CROSS_TOOL_CONTROL_IDS = [
  'OWASP-ASI01',
  'OWASP-ASI08',
  'EU-AI-ACT-ART-15',
  'NIST-AI-600-1-GV-1.2',
] as const;

export const BUILTIN_PROMPT_SANITIZERS: readonly string[] = [
  'sanitizeUntrustedText',
  'sanitize_untrusted_text',
  'wrapUntrustedData',
  'wrap_untrusted_data',
  'stripControlChars',
  'strip_control_chars',
  'escapePrompt',
  'escape_prompt',
  'delimitUntrusted',
  'delimit_untrusted',
  'stripHiddenUnicode',
  'strip_hidden_unicode',
  'sanitizePrompt',
  'sanitize_prompt',
];

export interface TraceCrossToolTaintOptions {
  approvedSanitizers?: ApprovedSanitizers;
  maxDepth?: number;
}

// ---------------------------------------------------------------------------------------
// Source, Sink, and Sanitizer Classifiers
// ---------------------------------------------------------------------------------------

const UNTRUSTED_EXACT_NAMES = new Set([
  // Web fetch / search
  'fetch',
  'axios',
  'got',
  'urlopen',
  'fetchWebPage',
  'fetch_web_page',
  'fetchPage',
  'fetch_page',
  'fetchUrl',
  'fetch_url',
  'webSearch',
  'web_search',
  'webFetch',
  'web_fetch',
  'scrape',
  'browse',
  // Email / ticket / Slack / issue / PR / doc readers
  'readEmail',
  'read_email',
  'getEmail',
  'get_email',
  'fetchEmail',
  'fetch_email',
  'listEmails',
  'list_emails',
  'fetchTicket',
  'fetch_ticket',
  'getTicket',
  'get_ticket',
  'readTicket',
  'read_ticket',
  'readSlack',
  'read_slack',
  'getSlackMessages',
  'get_slack_messages',
  'fetchSlack',
  'fetch_slack',
  'listIssues',
  'list_issues',
  'getIssue',
  'get_issue',
  'readIssue',
  'read_issue',
  'fetchIssue',
  'fetch_issue',
  'readComment',
  'read_comment',
  'getComment',
  'get_comment',
  'listComments',
  'list_comments',
  'getPullRequest',
  'get_pull_request',
  'readPr',
  'read_pr',
  'fetchDocument',
  'fetch_document',
  'readDocument',
  'read_document',
  'getDocument',
  'get_document',
  'loadDocument',
  'load_document',
  // RAG retrieval
  'retrieve',
  'retrieveDocs',
  'retrieve_docs',
  'vectorSearch',
  'vector_search',
  'similaritySearch',
  'similarity_search',
  'similarity_search_with_score',
  'ragQuery',
  'rag_query',
  'searchDocs',
  'search_docs',
  'queryIndex',
  'query_index',
  'queryVectors',
  'query_vectors',
  // External MCP tool calls
  'callTool',
  'call_tool',
]);

const UNTRUSTED_QUALIFIED_PATTERNS: readonly RegExp[] = [
  /^(?:axios|requests|httpx)\.(?:get|post|put|patch|delete|head|request)$/,
  /^undici\.request$/,
  /^urllib\.request\.urlopen$/,
  /^https?\.(?:get|Get|post|Post|request|Do)$/,
  /^client\.Do$/,
  /^mcp\.callTool$/,
  /^session\.call_tool$/,
];

const UNTRUSTED_PREFIX_RE = /^(?:scrape|browse)[A-Z_]/;

function isUntrustedSourceCall(calleeText: string, goModuleCall?: { module: string; member: string }): boolean {
  if (goModuleCall) {
    if (goModuleCall.module === 'net/http' && /^(?:Get|Post|PostForm|Head|Do)$/.test(goModuleCall.member)) {
      return true;
    }
  }
  const clean = calleeText.replace(/\s+/g, '');
  if (UNTRUSTED_EXACT_NAMES.has(clean)) return true;
  if (UNTRUSTED_QUALIFIED_PATTERNS.some((re) => re.test(clean))) return true;
  const last = clean.split('.').pop() ?? clean;
  if (UNTRUSTED_EXACT_NAMES.has(last)) return true;
  if (UNTRUSTED_PREFIX_RE.test(last)) return true;
  return false;
}

const LLM_SINK_QUALIFIED_PATTERNS: readonly RegExp[] = [
  /(?:^|\.)(?:chat\.)?completions\.create$/,
  /(?:^|\.)(?:beta\.)?messages\.create$/,
  /(?:^|\.)(?:beta\.)?messages\.tool_?[Rr]unner$/,
  /(?:^|\.)responses\.create$/,
  /(?:^|\.)(?:generateContent|generate_content|generateText|generate_text|streamText|stream_text)$/,
  /(?:^|\.)(?:llm|model|chat|chain|agent)\.(?:invoke|ainvoke|predict|call|generate|stream|run)$/,
];

const LLM_SINK_EXACT_NAMES = new Set([
  'generateContent',
  'generate_content',
  'generateText',
  'generate_text',
  'streamText',
  'stream_text',
  'llm',
  'callLlm',
  'call_llm',
  'invokeLlm',
  'invoke_llm',
  'askLlm',
  'ask_llm',
  'sendPrompt',
  'send_prompt',
]);

const PRIVILEGED_SINK_QUALIFIED_PATTERNS: readonly RegExp[] = [
  /(?:^|\.)os\.(?:system|popen|WriteFile|Remove|RemoveAll)$/,
  /(?:^|\.)subprocess\.(?:run|call|Popen|check_output|check_call)$/,
  /(?:^|\.)exec\.(?:Command|CommandContext)$/,
  /(?:^|\.)(?:child_process|cp)\.(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)$/,
  /(?:^|\.)(?:fs|fs\.promises)\.(?:writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rm|rmSync)$/,
  /(?:^|\.)(?:db|pool|client|cursor|conn|connection|knex|prisma)\.(?:query|execute|executemany|raw|\$executeRawUnsafe|\$queryRawUnsafe)$/,
  /(?:^|\.)(?:mcp|client|session)\.call_?[Tt]ool$/,
];

const PRIVILEGED_SINK_EXACT_NAMES = new Set([
  'exec',
  'execSync',
  'execFile',
  'execFileSync',
  'spawn',
  'spawnSync',
  'execa',
  'execaSync',
  'sql',
  'query',
  'execute',
  'executemany',
  'writeFile',
  'writeFileSync',
  'appendFile',
  'appendFileSync',
  'deleteFile',
  'delete_file',
  'sendEmail',
  'send_email',
  'postSlack',
  'post_slack',
  'sendMessage',
  'send_message',
  'createIssue',
  'create_issue',
  'mergePr',
  'merge_pr',
  'transferFunds',
  'transfer_funds',
  'deployProd',
  'deploy_prod',
  'callTool',
  'call_tool',
]);

const PRIVILEGED_PREFIX_RE = /^(?:delete|drop|destroy|truncate)[A-Z_]/;

function classifyToolBSink(
  calleeText: string,
  goModuleCall?: { module: string; member: string },
): 'llm-prompt' | 'privileged-tool-call' | null {
  if (goModuleCall) {
    if (goModuleCall.module === 'os/exec' && (goModuleCall.member === 'Command' || goModuleCall.member === 'CommandContext')) {
      return 'privileged-tool-call';
    }
    if (goModuleCall.module === 'os' && /^(?:WriteFile|Remove|RemoveAll)$/.test(goModuleCall.member)) {
      return 'privileged-tool-call';
    }
  }
  const clean = calleeText.replace(/\s+/g, '');
  if (LLM_SINK_QUALIFIED_PATTERNS.some((re) => re.test(clean))) return 'llm-prompt';
  const last = clean.split('.').pop() ?? clean;
  if (LLM_SINK_EXACT_NAMES.has(clean) || LLM_SINK_EXACT_NAMES.has(last)) return 'llm-prompt';

  if (PRIVILEGED_SINK_QUALIFIED_PATTERNS.some((re) => re.test(clean))) return 'privileged-tool-call';
  if (PRIVILEGED_SINK_EXACT_NAMES.has(clean) || PRIVILEGED_SINK_EXACT_NAMES.has(last)) return 'privileged-tool-call';
  if (PRIVILEGED_PREFIX_RE.test(last)) return 'privileged-tool-call';

  return null;
}

const SCHEMA_RECEIVER_RE = /(?:schema|validator|zod|dto|model)$/i;
const ZOD_CHAIN_RE = /^(?:z|zod)\.[A-Za-z_]\w*\(/;

function buildSanitizerSet(approved?: ApprovedSanitizers): ReadonlySet<string> {
  const out = new Set<string>(BUILTIN_PROMPT_SANITIZERS);
  if (approved) {
    const table = approved as Record<string, readonly string[] | undefined>;
    for (const key of ['promptInjection', 'prompt-injection-guard'] as const) {
      for (const name of table[key] ?? []) {
        const trimmed = name.trim();
        if (trimmed !== '') out.add(trimmed);
      }
    }
  }
  return out;
}

function isPromptSanitizerCall(calleeText: string, sanitizers: ReadonlySet<string>): boolean {
  const clean = calleeText.replace(/\s+/g, '');
  if (sanitizers.has(clean)) return true;
  const parts = clean.split('.');
  const last = parts[parts.length - 1] ?? clean;
  if (sanitizers.has(last)) return true;

  // Schema validators:
  // - Pydantic: `.model_validate(...)`, `.parse_obj(...)`, `.validate_python(...)`
  // - Zod: `.safeParse(...)`, or `.parse(...)` ONLY on explicit schema/validator/zod/dto/model receivers
  //   or chained `z.<type>(...).parse(...)` / `zod.<type>(...).parse(...)` (never open-ended `marked.parse` etc.).
  if (last === 'safeParse' || last === 'model_validate' || last === 'parse_obj' || last === 'validate_python') {
    return parts.length >= 2;
  }
  if (last === 'parse' && parts.length >= 2) {
    if (ZOD_CHAIN_RE.test(clean)) return true;
    const receiver = (parts[parts.length - 2] ?? '').replace(/\([^)]*\)$/, '');
    if (receiver !== '' && SCHEMA_RECEIVER_RE.test(receiver)) return true;
  }
  return false;
}

const MUTATING_CONTAINER_METHODS = new Set([
  'push',
  'unshift',
  'splice',
  'set',
  'add',
  'append',
  'extend',
  'insert',
  'update',
]);

// ---------------------------------------------------------------------------------------
// Taint Value Representation & Utilities
// ---------------------------------------------------------------------------------------

interface SourceOrigin {
  sourceTool: string;
  entryFile: string;
  entryLine: number;
  entryByteOffset: number;
  /** Ordered sequence of unit IDs traversed from the source unit to the current value. */
  sourceChain: string[];
}

interface VarTaint {
  sources: SourceOrigin[];
  paramMask: number;
}

const CLEAN_TAINT: VarTaint = Object.freeze({ sources: [], paramMask: 0 }) as VarTaint;

function isCleanTaint(t: VarTaint): boolean {
  return t.sources.length === 0 && t.paramMask === 0;
}

function originKey(o: SourceOrigin): string {
  return `${o.sourceTool}|${o.entryFile}|${o.entryLine}|${o.entryByteOffset}|${o.sourceChain.join('>')}`;
}

function mergeTaint(a: VarTaint, b: VarTaint): VarTaint {
  if (isCleanTaint(a)) return b;
  if (isCleanTaint(b)) return a;
  const seen = new Set<string>();
  const sources: SourceOrigin[] = [];
  for (const s of [...a.sources, ...b.sources]) {
    const k = originKey(s);
    if (seen.has(k)) continue;
    seen.add(k);
    sources.push(s);
    if (sources.length >= 16) break; // bound memory on large fan-in merges
  }
  return { sources, paramMask: a.paramMask | b.paramMask };
}

function appendChain(origins: readonly SourceOrigin[], unitId: string, maxDepth: number): SourceOrigin[] {
  const out: SourceOrigin[] = [];
  for (const o of origins) {
    if (o.sourceChain[o.sourceChain.length - 1] === unitId) {
      out.push(o);
      continue;
    }
    if (o.sourceChain.includes(unitId)) continue; // cycle-safe
    if (o.sourceChain.length >= maxDepth + 1) continue; // enforce depth cap
    out.push({ ...o, sourceChain: [...o.sourceChain, unitId] });
  }
  return out;
}

function lineIndexOf(starts: readonly number[], offset: number): number {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if ((starts[mid] ?? 0) <= offset) lo = mid;
    else hi = mid - 1;
  }
  return lo;
}

// ---------------------------------------------------------------------------------------
// Analysis Unit & Inter-Procedural Summary Types
// ---------------------------------------------------------------------------------------

interface DirectSinkSite {
  sinkKind: 'llm-prompt' | 'privileged-tool-call';
  sinkSymbol: string;
  line: number;
  byteOffset: number;
  taint: VarTaint;
}

interface OutgoingCallSite {
  targetUnitId: string;
  calleeText: string;
  line: number;
  byteOffset: number;
  argTaints: VarTaint[];
}

interface UnitSummary {
  unitId: string;
  filePath: string;
  symbolName: string;
  params: string[];
  returnsUntrusted: SourceOrigin[];
  paramToReturn: number;
  directSinks: DirectSinkSite[];
  outgoingCalls: OutgoingCallSite[];
}

interface ReturnSummary {
  returnsUntrusted: SourceOrigin[];
  paramToReturn: number;
}

type ReturnSummaryMap = ReadonlyMap<string, ReturnSummary>;

// ---------------------------------------------------------------------------------------
// Target Unit Resolution (Using WorkflowGraphIR + Per-File Symbol Index)
// ---------------------------------------------------------------------------------------

interface GraphResolver {
  /** Resolves a call `(callerUnitId, filePath, calleeText, line)` to an in-repo unit ID, or null. */
  resolve(callerUnitId: string, filePath: string, calleeText: string, line: number): string | null;
  hasUnit(unitId: string): boolean;
}

function buildGraphResolver(
  graph: WorkflowGraphIR,
  unitIdsByFile: ReadonlyMap<string, ReadonlySet<string>>,
  goPkgFiles: ReadonlyMap<string, readonly string[]>,
  goImportDirs: ReadonlyMap<string, ReadonlyMap<string, string>>,
): GraphResolver {
  const byLine = new Map<string, string[]>(); // `${fromNodeId}:${line}` -> toNodeIds
  const byCaller = new Map<string, { toNodeId: string; symbolName: string }[]>();
  const nodeById = new Map<string, WorkflowGraphNode>();
  for (const n of graph.nodes) nodeById.set(n.id, n);

  for (const e of graph.calls) {
    const k = `${e.fromNodeId}:${e.line}`;
    const arr = byLine.get(k) ?? [];
    arr.push(e.toNodeId);
    byLine.set(k, arr);

    const target = nodeById.get(e.toNodeId);
    if (target) {
      const list = byCaller.get(e.fromNodeId) ?? [];
      list.push({ toNodeId: e.toNodeId, symbolName: target.symbolName });
      byCaller.set(e.fromNodeId, list);
    }
  }

  // Import aliases per file from WorkflowGraphIR.imports
  const importsByFile = new Map<string, Map<string, { toFile: string; symbol: string }[]>>();
  for (const imp of graph.imports) {
    const m = importsByFile.get(imp.fromFile) ?? new Map<string, { toFile: string; symbol: string }[]>();
    const list = m.get(imp.localAlias) ?? [];
    list.push({ toFile: imp.toFile, symbol: imp.importedSymbol });
    m.set(imp.localAlias, list);
    importsByFile.set(imp.fromFile, m);
  }

  const allUnits = new Set<string>();
  for (const set of unitIdsByFile.values()) for (const id of set) allUnits.add(id);

  const findUnitInFile = (filePath: string, sym: string): string | null => {
    const units = unitIdsByFile.get(filePath);
    if (!units) return null;
    const exact = `${filePath}::${sym}`;
    if (units.has(exact)) return exact;
    // Match class/receiver method suffix `.sym`
    for (const id of units) {
      if (id.endsWith(`.${sym}`)) return id;
    }
    return null;
  };

  const resolve = (callerUnitId: string, filePath: string, calleeText: string, line: number): string | null => {
    const clean = calleeText.replace(/\s+/g, '');
    const parts = clean.split('.');
    const last = parts[parts.length - 1] ?? clean;

    // 1. Direct graph call edge on the exact line matching symbol name
    const onLine = byLine.get(`${callerUnitId}:${line}`);
    if (onLine && onLine.length > 0) {
      for (const toId of onLine) {
        const target = nodeById.get(toId);
        if (!target) continue;
        const symLast = target.symbolName.split('.').pop() ?? target.symbolName;
        if (target.symbolName === clean || target.symbolName === last || symLast === last) {
          if (allUnits.has(toId)) return toId;
        }
      }
      if (onLine.length === 1 && allUnits.has(onLine[0] as string)) {
        const single = nodeById.get(onLine[0] as string);
        if (single && (single.symbolName === last || single.symbolName.endsWith(`.${last}`))) {
          return single.id;
        }
      }
    }

    // 2. Import alias lookup
    const fileImps = importsByFile.get(filePath);
    if (fileImps) {
      if (parts.length === 1) {
        for (const imp of fileImps.get(clean) ?? []) {
          if (imp.symbol !== '*') {
            const sym = imp.symbol === 'default' ? clean : imp.symbol;
            const hit = findUnitInFile(imp.toFile, sym);
            if (hit) return hit;
            // Also check single exported unit in default import file
            if (imp.symbol === 'default') {
              const targetUnits = unitIdsByFile.get(imp.toFile);
              if (targetUnits) {
                for (const uid of targetUnits) {
                  if (!uid.endsWith('::<module>')) return uid;
                }
              }
            }
          }
        }
      } else {
        const ns = parts.slice(0, -1).join('.');
        for (const imp of fileImps.get(ns) ?? []) {
          if (imp.symbol === '*') {
            const hit = findUnitInFile(imp.toFile, last);
            if (hit) return hit;
          }
        }
      }
    }

    // 3. Go package directory imports (`pkg.Func(...)`) and sibling same-package `.go` files
    if (filePath.endsWith('.go')) {
      if (parts.length >= 2) {
        const alias = parts[0] as string;
        const targetDir = goImportDirs.get(filePath)?.get(alias);
        if (targetDir !== undefined) {
          for (const f of goPkgFiles.get(targetDir) ?? []) {
            const hit = findUnitInFile(f, last);
            if (hit) return hit;
          }
        }
      }
      // Same-directory Go package siblings
      const dir = filePath.includes('/') ? filePath.slice(0, filePath.lastIndexOf('/')) : '';
      for (const f of goPkgFiles.get(dir) ?? []) {
        const hit = findUnitInFile(f, clean) ?? findUnitInFile(f, last);
        if (hit && hit !== callerUnitId) return hit;
      }
    }

    // 4. Same-file function/method lookup
    const sameFile = findUnitInFile(filePath, clean) ?? (parts.length === 2 ? findUnitInFile(filePath, last) : null);
    if (sameFile && sameFile !== callerUnitId) return sameFile;

    // 5. Any graph call edge from this caller matching the callee name
    for (const c of byCaller.get(callerUnitId) ?? []) {
      const symLast = c.symbolName.split('.').pop() ?? c.symbolName;
      if ((c.symbolName === last || symLast === last) && allUnits.has(c.toNodeId)) {
        return c.toNodeId;
      }
    }

    return null;
  };

  return {
    resolve,
    hasUnit: (id) => allUnits.has(id),
  };
}

// ---------------------------------------------------------------------------------------
// Evaluation Helper Shared Across Languages
// ---------------------------------------------------------------------------------------

interface EvalCallInput {
  callerUnitId: string;
  filePath: string;
  calleeText: string;
  line: number;
  byteOffset: number;
  argTaints: VarTaint[];
  receiverTaint: VarTaint;
  goModuleCall?: { module: string; member: string };
  sanitizers: ReadonlySet<string>;
  resolver: GraphResolver;
  returnSummaries: ReturnSummaryMap;
  maxDepth: number;
  directSinksOut: DirectSinkSite[];
  outgoingCallsOut: OutgoingCallSite[];
}

function evaluateResolvedCall(input: EvalCallInput): VarTaint {
  const {
    callerUnitId,
    filePath,
    calleeText,
    line,
    byteOffset,
    argTaints,
    receiverTaint,
    goModuleCall,
    sanitizers,
    resolver,
    returnSummaries,
    maxDepth,
    directSinksOut,
    outgoingCallsOut,
  } = input;

  // 1. Prompt-injection sanitizer -> always produces a CLEAN return value (never mutates input vars!).
  if (isPromptSanitizerCall(calleeText, sanitizers)) {
    return CLEAN_TAINT;
  }

  // Combine argument taint for sink checks & default propagation.
  let allArgsTaint = CLEAN_TAINT;
  for (const a of argTaints) allArgsTaint = mergeTaint(allArgsTaint, a);

  // 2. Tool B sink check (runs BEFORE return value assignment so `callTool('send', tainted)` is flagged!)
  const sinkKind = classifyToolBSink(calleeText, goModuleCall);
  if (sinkKind !== null && !isCleanTaint(allArgsTaint)) {
    directSinksOut.push({
      sinkKind,
      sinkSymbol: calleeText,
      line,
      byteOffset,
      taint: allArgsTaint,
    });
  }

  // 3. Resolved in-repo function/method call?
  const targetId = resolver.resolve(callerUnitId, filePath, calleeText, line);
  if (targetId && targetId !== callerUnitId) {
    outgoingCallsOut.push({
      targetUnitId: targetId,
      calleeText,
      line,
      byteOffset,
      argTaints,
    });
    const ret = returnSummaries.get(targetId);
    let out = CLEAN_TAINT;
    if (ret) {
      if (ret.returnsUntrusted.length > 0) {
        out = mergeTaint(out, {
          sources: appendChain(ret.returnsUntrusted, targetId, maxDepth),
          paramMask: 0,
        });
      }
      if (ret.paramToReturn !== 0) {
        argTaints.forEach((argT, idx) => {
          if ((ret.paramToReturn & paramBit(idx)) !== 0 && !isCleanTaint(argT)) {
            out = mergeTaint(out, {
              sources: appendChain(argT.sources, targetId, maxDepth),
              paramMask: argT.paramMask,
            });
          }
        });
      }
    }
    return out;
  }

  // 4. External / unresolvable untrusted Tool A source call
  if (isUntrustedSourceCall(calleeText, goModuleCall)) {
    const origin: SourceOrigin = {
      sourceTool: calleeText,
      entryFile: filePath,
      entryLine: line,
      entryByteOffset: byteOffset,
      sourceChain: [callerUnitId],
    };
    return { sources: [origin], paramMask: 0 };
  }

  // 5. Pure transformation / wrapper call (e.g., `res.text()`, `res.json()`, `JSON.stringify(x)`, `fmt.Sprintf("%s", x)`):
  //    propagates receiver taint + argument taint!
  return mergeTaint(receiverTaint, allArgsTaint);
}

// ---------------------------------------------------------------------------------------
// 1. TypeScript / JavaScript AST Analyzer (`ts.createSourceFile`)
// ---------------------------------------------------------------------------------------

interface TsUnitSpec {
  unitId: string;
  filePath: string;
  symbolName: string;
  params: string[];
  body: ts.ConciseBody | readonly ts.Statement[];
}

function tsScriptKind(filePath: string): ts.ScriptKind {
  if (filePath.endsWith('.tsx')) return ts.ScriptKind.TSX;
  if (filePath.endsWith('.jsx')) return ts.ScriptKind.JSX;
  if (/\.[cm]?js$/.test(filePath)) return ts.ScriptKind.JS;
  return ts.ScriptKind.TS;
}

function collectBindingIdents(name: ts.BindingName, out: string[]): void {
  if (ts.isIdentifier(name)) {
    out.push(name.text);
  } else if (ts.isObjectBindingPattern(name) || ts.isArrayBindingPattern(name)) {
    for (const el of name.elements) {
      if (ts.isBindingElement(el)) collectBindingIdents(el.name, out);
    }
  }
}

function extractTsUnits(filePath: string, sf: ts.SourceFile, graphNodes: readonly WorkflowGraphNode[]): TsUnitSpec[] {
  const units: TsUnitSpec[] = [];
  const seen = new Set<string>();

  const addUnit = (symbolName: string, params: ts.NodeArray<ts.ParameterDeclaration>, body: ts.ConciseBody): void => {
    const unitId = `${filePath}::${symbolName}`;
    if (seen.has(unitId)) return;
    seen.add(unitId);
    const paramNames: string[] = [];
    for (const p of params) {
      if (ts.isIdentifier(p.name)) {
        paramNames.push(p.name.text);
      } else {
        // Destructured param like `async ({ url }) => ...` — keep placeholder name, bind inner keys in env
        paramNames.push(`__param_${paramNames.length}`);
      }
    }
    units.push({ unitId, filePath, symbolName, params: paramNames, body });
  };

  // Helper to match inline registration callbacks (`server.tool('name', ..., async (...) => {...})`) to graph nodes
  const regNodes = graphNodes.filter((n) => n.filePath === filePath && (n.kind === 'tool-handler' || n.kind === 'mcp-server'));

  const findRegNodeName = (fn: ts.FunctionLikeDeclaration): string | null => {
    const startLine = sf.getLineAndCharacterOfPosition(fn.getStart(sf)).line + 1;
    const hit = regNodes.find((n) => startLine >= n.startLine && startLine <= n.endLine && !seen.has(`${filePath}::${n.symbolName}`));
    return hit ? hit.symbolName : null;
  };

  const visit = (node: ts.Node, className?: string): void => {
    if (ts.isFunctionDeclaration(node) && node.name && node.body) {
      addUnit(node.name.text, node.parameters, node.body);
    } else if (ts.isVariableStatement(node)) {
      for (const decl of node.declarationList.declarations) {
        if (
          ts.isIdentifier(decl.name) &&
          decl.initializer &&
          (ts.isArrowFunction(decl.initializer) || ts.isFunctionExpression(decl.initializer))
        ) {
          addUnit(decl.name.text, decl.initializer.parameters, decl.initializer.body);
        }
      }
    } else if (ts.isClassDeclaration(node) && node.name) {
      const cls = node.name.text;
      for (const m of node.members) {
        if (ts.isMethodDeclaration(m) && m.body && ts.isIdentifier(m.name)) {
          addUnit(`${cls}.${m.name.text}`, m.parameters, m.body);
        }
      }
      return;
    } else if (ts.isCallExpression(node)) {
      // Check inline callbacks registered as MCP / tool handlers
      for (const arg of node.arguments) {
        if (ts.isArrowFunction(arg) || ts.isFunctionExpression(arg)) {
          const regName = findRegNodeName(arg);
          if (regName) addUnit(regName, arg.parameters, arg.body);
        }
      }
    }
    ts.forEachChild(node, (child) => visit(child, className));
  };
  visit(sf);

  // Module top-level unit for top-level executable code
  units.push({
    unitId: `${filePath}::<module>`,
    filePath,
    symbolName: '<module>',
    params: [],
    body: sf.statements,
  });

  return units;
}

function tsCalleeText(expr: ts.Expression, sf: ts.SourceFile): string {
  if (ts.isIdentifier(expr)) return expr.text;
  if (ts.isPropertyAccessExpression(expr)) {
    const left = tsCalleeText(expr.expression, sf);
    return left ? `${left}.${expr.name.text}` : expr.name.text;
  }
  if (ts.isParenthesizedExpression(expr)) return tsCalleeText(expr.expression, sf);
  if (ts.isAsExpression(expr) || ts.isNonNullExpression(expr)) return tsCalleeText(expr.expression, sf);
  return expr.getText(sf).replace(/\s+/g, '');
}

function analyzeTsUnit(
  spec: TsUnitSpec,
  sf: ts.SourceFile,
  starts: readonly number[],
  sanitizers: ReadonlySet<string>,
  resolver: GraphResolver,
  returnSummaries: ReturnSummaryMap,
  maxDepth: number,
): UnitSummary {
  const directSinks: DirectSinkSite[] = [];
  const outgoingCalls: OutgoingCallSite[] = [];
  let returnsUntrusted: SourceOrigin[] = [];
  let paramToReturn = 0;

  // Build initial environment with parameter bitmasks
  const env = new Map<string, VarTaint>();
  const seedParams = (bodyOrNode: ts.ConciseBody | readonly ts.Statement[]): void => {
    if (!Array.isArray(bodyOrNode)) {
      const parent = (bodyOrNode as ts.Node).parent;
      if (parent && ts.isFunctionLike(parent)) {
        parent.parameters.forEach((p, idx) => {
          const mask = paramBit(idx);
          const names: string[] = [];
          collectBindingIdents(p.name, names);
          for (const nm of names) env.set(nm, { sources: [], paramMask: mask });
        });
        return;
      }
    }
    spec.params.forEach((p, idx) => env.set(p, { sources: [], paramMask: paramBit(idx) }));
  };
  seedParams(spec.body);

  const cloneEnv = (e: Map<string, VarTaint>): Map<string, VarTaint> => new Map(e);
  const joinEnv = (target: Map<string, VarTaint>, branch: Map<string, VarTaint>): void => {
    for (const [k, v] of branch) {
      const cur = target.get(k) ?? CLEAN_TAINT;
      target.set(k, mergeTaint(cur, v));
    }
  };

  const tsRootIdent = (expr: ts.Expression): string | null => {
    let cur: ts.Expression = expr;
    for (;;) {
      if (ts.isIdentifier(cur)) return cur.text;
      if (ts.isPropertyAccessExpression(cur) || ts.isElementAccessExpression(cur)) {
        cur = cur.expression;
        continue;
      }
      if (ts.isParenthesizedExpression(cur) || ts.isNonNullExpression(cur) || ts.isAsExpression(cur)) {
        cur = cur.expression;
        continue;
      }
      return null;
    }
  };

  const evalExpr = (expr: ts.Expression, curEnv: Map<string, VarTaint>): VarTaint => {
    if (ts.isIdentifier(expr)) {
      return curEnv.get(expr.text) ?? CLEAN_TAINT;
    }
    if (
      ts.isStringLiteral(expr) ||
      ts.isNoSubstitutionTemplateLiteral(expr) ||
      ts.isNumericLiteral(expr) ||
      expr.kind === ts.SyntaxKind.TrueKeyword ||
      expr.kind === ts.SyntaxKind.FalseKeyword ||
      expr.kind === ts.SyntaxKind.NullKeyword
    ) {
      return CLEAN_TAINT;
    }
    if (ts.isParenthesizedExpression(expr) || ts.isAwaitExpression(expr) || ts.isNonNullExpression(expr) || ts.isAsExpression(expr) || ts.isSatisfiesExpression(expr) || ts.isTypeAssertionExpression(expr)) {
      return evalExpr(expr.expression, curEnv);
    }
    if (ts.isTemplateExpression(expr)) {
      let acc = CLEAN_TAINT;
      for (const span of expr.templateSpans) {
        acc = mergeTaint(acc, evalExpr(span.expression, curEnv));
      }
      return acc;
    }
    if (ts.isBinaryExpression(expr)) {
      if (expr.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
        const rhs = evalExpr(expr.right, curEnv);
        if (ts.isIdentifier(expr.left)) {
          curEnv.set(expr.left.text, rhs);
        } else if (ts.isPropertyAccessExpression(expr.left) || ts.isElementAccessExpression(expr.left)) {
          const root = tsRootIdent(expr.left);
          if (root) curEnv.set(root, mergeTaint(curEnv.get(root) ?? CLEAN_TAINT, rhs));
        }
        return rhs;
      }
      if (expr.operatorToken.kind === ts.SyntaxKind.PlusEqualsToken) {
        const rhs = evalExpr(expr.right, curEnv);
        const root = tsRootIdent(expr.left);
        if (root) {
          const merged = mergeTaint(curEnv.get(root) ?? CLEAN_TAINT, rhs);
          curEnv.set(root, merged);
          return merged;
        }
        return rhs;
      }
      return mergeTaint(evalExpr(expr.left, curEnv), evalExpr(expr.right, curEnv));
    }
    if (ts.isConditionalExpression(expr)) {
      evalExpr(expr.condition, curEnv);
      return mergeTaint(evalExpr(expr.whenTrue, curEnv), evalExpr(expr.whenFalse, curEnv));
    }
    if (ts.isPropertyAccessExpression(expr)) {
      return evalExpr(expr.expression, curEnv);
    }
    if (ts.isElementAccessExpression(expr)) {
      return mergeTaint(evalExpr(expr.expression, curEnv), evalExpr(expr.argumentExpression, curEnv));
    }
    if (ts.isArrayLiteralExpression(expr)) {
      let acc = CLEAN_TAINT;
      for (const el of expr.elements) acc = mergeTaint(acc, evalExpr(el, curEnv));
      return acc;
    }
    if (ts.isSpreadElement(expr)) {
      return evalExpr(expr.expression, curEnv);
    }
    if (ts.isObjectLiteralExpression(expr)) {
      let acc = CLEAN_TAINT;
      for (const prop of expr.properties) {
        if (ts.isPropertyAssignment(prop)) acc = mergeTaint(acc, evalExpr(prop.initializer, curEnv));
        else if (ts.isShorthandPropertyAssignment(prop)) acc = mergeTaint(acc, curEnv.get(prop.name.text) ?? CLEAN_TAINT);
        else if (ts.isSpreadAssignment(prop)) acc = mergeTaint(acc, evalExpr(prop.expression, curEnv));
      }
      return acc;
    }
    if (ts.isCallExpression(expr)) {
      const calleeText = tsCalleeText(expr.expression, sf);
      const receiverTaint = ts.isPropertyAccessExpression(expr.expression)
        ? evalExpr(expr.expression.expression, curEnv)
        : CLEAN_TAINT;
      const argTaints = expr.arguments.map((a) => evalExpr(a, curEnv));

      // Propagate tainted args into mutating container receivers (`msgs.push(raw)`, `map.set(k, raw)`, etc.)
      if (ts.isPropertyAccessExpression(expr.expression)) {
        const method = expr.expression.name.text;
        if (MUTATING_CONTAINER_METHODS.has(method)) {
          const root = tsRootIdent(expr.expression.expression);
          if (root) {
            let combined = curEnv.get(root) ?? CLEAN_TAINT;
            for (const at of argTaints) combined = mergeTaint(combined, at);
            curEnv.set(root, combined);
          }
        }
        // Inline callback evaluation for `.then(cb)` / `.map(cb)` / `.flatMap(cb)` on tainted receivers
        if ((method === 'then' || method === 'map' || method === 'flatMap') && !isCleanTaint(receiverTaint)) {
          const cb = expr.arguments[0];
          if (cb && (ts.isArrowFunction(cb) || ts.isFunctionExpression(cb))) {
            const cbEnv = cloneEnv(curEnv);
            const firstParam = cb.parameters[0];
            if (firstParam) {
              const names: string[] = [];
              collectBindingIdents(firstParam.name, names);
              for (const nm of names) cbEnv.set(nm, receiverTaint);
            }
            let cbRet = CLEAN_TAINT;
            if (ts.isBlock(cb.body)) {
              for (const s of cb.body.statements) {
                execStmt(s, cbEnv, (rt) => {
                  cbRet = mergeTaint(cbRet, rt);
                });
              }
            } else {
              cbRet = evalExpr(cb.body, cbEnv);
            }
            // Propagate side-effect mutations on existing outer variables
            for (const [k, v] of cbEnv) {
              if (curEnv.has(k)) curEnv.set(k, mergeTaint(curEnv.get(k) ?? CLEAN_TAINT, v));
            }
            return cbRet;
          }
        }
      }

      const offset = expr.expression.getStart(sf);
      const line = lineIndexOf(starts, offset) + 1;
      return evaluateResolvedCall({
        callerUnitId: spec.unitId,
        filePath: spec.filePath,
        calleeText,
        line,
        byteOffset: offset,
        argTaints,
        receiverTaint,
        sanitizers,
        resolver,
        returnSummaries,
        maxDepth,
        directSinksOut: directSinks,
        outgoingCallsOut: outgoingCalls,
      });
    }
    if (ts.isNewExpression(expr) && expr.arguments) {
      let acc = CLEAN_TAINT;
      for (const a of expr.arguments) acc = mergeTaint(acc, evalExpr(a, curEnv));
      return acc;
    }
    if (ts.isPrefixUnaryExpression(expr) || ts.isPostfixUnaryExpression(expr)) {
      return evalExpr(expr.operand, curEnv);
    }
    return CLEAN_TAINT;
  };

  const recordReturn = (t: VarTaint): void => {
    if (t.sources.length > 0) {
      returnsUntrusted = mergeTaint({ sources: returnsUntrusted, paramMask: 0 }, { sources: t.sources, paramMask: 0 }).sources;
    }
    paramToReturn |= t.paramMask;
  };

  const execStmt = (stmt: ts.Statement, curEnv: Map<string, VarTaint>, onReturn?: (t: VarTaint) => void): void => {
    if (ts.isFunctionDeclaration(stmt) || ts.isClassDeclaration(stmt)) {
      // Nested/top-level declarations are analyzed as their own units; skip here.
      return;
    }
    if (ts.isVariableStatement(stmt)) {
      for (const decl of stmt.declarationList.declarations) {
        if (!decl.initializer) continue;
        // Skip function expressions / arrows assigned at top level (analyzed as separate units)
        if (
          spec.symbolName === '<module>' &&
          ts.isIdentifier(decl.name) &&
          (ts.isArrowFunction(decl.initializer) || ts.isFunctionExpression(decl.initializer))
        ) {
          continue;
        }
        const rhs = evalExpr(decl.initializer, curEnv);
        const names: string[] = [];
        collectBindingIdents(decl.name, names);
        for (const nm of names) curEnv.set(nm, rhs);
      }
      return;
    }
    if (ts.isExpressionStatement(stmt)) {
      evalExpr(stmt.expression, curEnv);
      return;
    }
    if (ts.isReturnStatement(stmt)) {
      if (stmt.expression) {
        const rt = evalExpr(stmt.expression, curEnv);
        if (onReturn) onReturn(rt);
        else recordReturn(rt);
      }
      return;
    }
    if (ts.isBlock(stmt)) {
      for (const s of stmt.statements) execStmt(s, curEnv, onReturn);
      return;
    }
    if (ts.isIfStatement(stmt)) {
      evalExpr(stmt.expression, curEnv);
      const thenEnv = cloneEnv(curEnv);
      execStmt(stmt.thenStatement, thenEnv, onReturn);
      if (stmt.elseStatement) {
        const elseEnv = cloneEnv(curEnv);
        execStmt(stmt.elseStatement, elseEnv, onReturn);
        joinEnv(thenEnv, elseEnv);
        curEnv.clear();
        for (const [k, v] of thenEnv) curEnv.set(k, v);
      } else {
        joinEnv(curEnv, thenEnv);
      }
      return;
    }
    if (ts.isTryStatement(stmt)) {
      const tryEnv = cloneEnv(curEnv);
      execStmt(stmt.tryBlock, tryEnv, onReturn);
      joinEnv(curEnv, tryEnv);
      if (stmt.catchClause) {
        const catchEnv = cloneEnv(curEnv);
        execStmt(stmt.catchClause.block, catchEnv, onReturn);
        joinEnv(curEnv, catchEnv);
      }
      if (stmt.finallyBlock) execStmt(stmt.finallyBlock, curEnv, onReturn);
      return;
    }
    if (ts.isForOfStatement(stmt) || ts.isForInStatement(stmt)) {
      const iterTaint = evalExpr(stmt.expression, curEnv);
      const loopEnv = cloneEnv(curEnv);
      if (ts.isVariableDeclarationList(stmt.initializer)) {
        for (const d of stmt.initializer.declarations) {
          const names: string[] = [];
          collectBindingIdents(d.name, names);
          for (const nm of names) loopEnv.set(nm, iterTaint);
        }
      } else if (ts.isIdentifier(stmt.initializer)) {
        loopEnv.set(stmt.initializer.text, iterTaint);
      }
      execStmt(stmt.statement, loopEnv, onReturn);
      joinEnv(curEnv, loopEnv);
      return;
    }
    if (ts.isForStatement(stmt) || ts.isWhileStatement(stmt) || ts.isDoStatement(stmt)) {
      const loopEnv = cloneEnv(curEnv);
      execStmt(stmt.statement, loopEnv, onReturn);
      joinEnv(curEnv, loopEnv);
      return;
    }
    if (ts.isSwitchStatement(stmt)) {
      evalExpr(stmt.expression, curEnv);
      for (const cl of stmt.caseBlock.clauses) {
        const caseEnv = cloneEnv(curEnv);
        for (const s of cl.statements) execStmt(s, caseEnv, onReturn);
        joinEnv(curEnv, caseEnv);
      }
    }
  };

  if (Array.isArray(spec.body)) {
    for (const s of spec.body as readonly ts.Statement[]) execStmt(s, env);
  } else if (ts.isBlock(spec.body as ts.ConciseBody)) {
    for (const s of (spec.body as ts.Block).statements) execStmt(s, env);
  } else {
    recordReturn(evalExpr(spec.body as ts.Expression, env));
  }

  return {
    unitId: spec.unitId,
    filePath: spec.filePath,
    symbolName: spec.symbolName,
    params: spec.params,
    returnsUntrusted,
    paramToReturn,
    directSinks,
    outgoingCalls,
  };
}

// ---------------------------------------------------------------------------------------
// 2. Python AST Analyzer (`parsePython`)
// ---------------------------------------------------------------------------------------

interface PyUnitSpec {
  unitId: string;
  filePath: string;
  symbolName: string;
  params: string[];
  body: readonly PyStmt[];
}

function extractPyUnits(filePath: string, stmts: readonly PyStmt[]): PyUnitSpec[] {
  const units: PyUnitSpec[] = [];
  const seen = new Set<string>();
  const topLevel: PyStmt[] = [];

  for (const s of stmts) {
    if (s.t === 'def') {
      const unitId = `${filePath}::${s.name}`;
      if (!seen.has(unitId)) {
        seen.add(unitId);
        units.push({
          unitId,
          filePath,
          symbolName: s.name,
          params: s.params.map((p) => p.name),
          body: s.body,
        });
      }
    } else if (s.t === 'class') {
      for (const m of s.body) {
        if (m.t === 'def') {
          const sym = `${s.name}.${m.name}`;
          const unitId = `${filePath}::${sym}`;
          if (!seen.has(unitId)) {
            seen.add(unitId);
            const params = m.params
              .filter((p, idx) => !(idx === 0 && (p.name === 'self' || p.name === 'cls')))
              .map((p) => p.name);
            units.push({ unitId, filePath, symbolName: sym, params, body: m.body });
          }
        }
      }
    } else {
      topLevel.push(s);
    }
  }

  units.push({
    unitId: `${filePath}::<module>`,
    filePath,
    symbolName: '<module>',
    params: [],
    body: topLevel,
  });

  return units;
}

function pyCalleeText(expr: PyExpr): string {
  if (expr.t === 'name') return expr.id;
  if (expr.t === 'attr') {
    const base = pyCalleeText(expr.value);
    return base ? `${base}.${expr.attr}` : expr.attr;
  }
  return '';
}

function collectPyTargetNames(expr: PyExpr, out: string[]): void {
  if (expr.t === 'name') out.push(expr.id);
  else if (expr.t === 'many') {
    for (const item of expr.items) collectPyTargetNames(item, out);
  }
}

function pyRootIdent(expr: PyExpr): string | null {
  let cur: PyExpr = expr;
  for (;;) {
    if (cur.t === 'name') return cur.id;
    if (cur.t === 'attr' || cur.t === 'sub') {
      cur = cur.value;
      continue;
    }
    return null;
  }
}

function analyzePyUnit(
  spec: PyUnitSpec,
  starts: readonly number[],
  sanitizers: ReadonlySet<string>,
  resolver: GraphResolver,
  returnSummaries: ReturnSummaryMap,
  maxDepth: number,
): UnitSummary {
  const directSinks: DirectSinkSite[] = [];
  const outgoingCalls: OutgoingCallSite[] = [];
  let returnsUntrusted: SourceOrigin[] = [];
  let paramToReturn = 0;

  const env = new Map<string, VarTaint>();
  spec.params.forEach((p, idx) => env.set(p, { sources: [], paramMask: paramBit(idx) }));

  const cloneEnv = (e: Map<string, VarTaint>): Map<string, VarTaint> => new Map(e);
  const joinEnv = (target: Map<string, VarTaint>, branch: Map<string, VarTaint>): void => {
    for (const [k, v] of branch) {
      target.set(k, mergeTaint(target.get(k) ?? CLEAN_TAINT, v));
    }
  };

  const evalExpr = (expr: PyExpr, curEnv: Map<string, VarTaint>): VarTaint => {
    switch (expr.t) {
      case 'const':
        return CLEAN_TAINT;
      case 'name':
        return curEnv.get(expr.id) ?? CLEAN_TAINT;
      case 'str': {
        // Plain strings have `parts: []`; f-strings have parsed interpolation ASTs in `parts`!
        let acc = CLEAN_TAINT;
        for (const p of expr.parts) acc = mergeTaint(acc, evalExpr(p, curEnv));
        return acc;
      }
      case 'attr':
        return evalExpr(expr.value, curEnv);
      case 'sub': {
        let acc = evalExpr(expr.value, curEnv);
        for (const ix of expr.index) acc = mergeTaint(acc, evalExpr(ix, curEnv));
        return acc;
      }
      case 'many': {
        let acc = CLEAN_TAINT;
        for (const it of expr.items) acc = mergeTaint(acc, evalExpr(it, curEnv));
        return acc;
      }
      case 'not':
        return evalExpr(expr.e, curEnv);
      case 'bool': {
        let acc = CLEAN_TAINT;
        for (const v of expr.values) acc = mergeTaint(acc, evalExpr(v, curEnv));
        return acc;
      }
      case 'compare': {
        let acc = evalExpr(expr.left, curEnv);
        for (const r of expr.rights) acc = mergeTaint(acc, evalExpr(r, curEnv));
        return acc;
      }
      case 'comp': {
        let acc = CLEAN_TAINT;
        for (const g of expr.gens) {
          const it = evalExpr(g.iter, curEnv);
          const names: string[] = [];
          collectPyTargetNames(g.target, names);
          for (const nm of names) curEnv.set(nm, it);
          acc = mergeTaint(acc, it);
        }
        for (const el of expr.elts) acc = mergeTaint(acc, evalExpr(el, curEnv));
        return acc;
      }
      case 'walrus': {
        const val = evalExpr(expr.value, curEnv);
        curEnv.set(expr.target, val);
        return val;
      }
      case 'lambda':
        return evalExpr(expr.body, curEnv);
      case 'call': {
        const calleeText = pyCalleeText(expr.func);
        const argTaints = expr.args.map((a) => evalExpr(a.value, curEnv));
        const receiverTaint = expr.func.t === 'attr' ? evalExpr(expr.func.value, curEnv) : CLEAN_TAINT;
        if (expr.func.t === 'attr' && MUTATING_CONTAINER_METHODS.has(expr.func.attr)) {
          const root = pyRootIdent(expr.func.value);
          if (root) {
            let combined = curEnv.get(root) ?? CLEAN_TAINT;
            for (const at of argTaints) combined = mergeTaint(combined, at);
            curEnv.set(root, combined);
          }
        }
        const offset = expr.off;
        const line = lineIndexOf(starts, offset) + 1;
        return evaluateResolvedCall({
          callerUnitId: spec.unitId,
          filePath: spec.filePath,
          calleeText,
          line,
          byteOffset: offset,
          argTaints,
          receiverTaint,
          sanitizers,
          resolver,
          returnSummaries,
          maxDepth,
          directSinksOut: directSinks,
          outgoingCallsOut: outgoingCalls,
        });
      }
    }
  };

  const execStmts = (list: readonly PyStmt[], curEnv: Map<string, VarTaint>): void => {
    for (const s of list) {
      switch (s.t) {
        case 'assign': {
          const rhs = evalExpr(s.value, curEnv);
          const applyTarget = (tgt: PyExpr): void => {
            if (tgt.t === 'name') {
              if (s.aug) curEnv.set(tgt.id, mergeTaint(curEnv.get(tgt.id) ?? CLEAN_TAINT, rhs));
              else curEnv.set(tgt.id, rhs);
            } else if (tgt.t === 'sub' || tgt.t === 'attr') {
              const root = pyRootIdent(tgt);
              if (root) curEnv.set(root, mergeTaint(curEnv.get(root) ?? CLEAN_TAINT, rhs));
            } else if (tgt.t === 'many') {
              for (const item of tgt.items) applyTarget(item);
            }
          };
          for (const tgt of s.targets) applyTarget(tgt);
          break;
        }
        case 'expr':
          evalExpr(s.value, curEnv);
          break;
        case 'return':
          if (s.value) {
            const rt = evalExpr(s.value, curEnv);
            if (rt.sources.length > 0) {
              returnsUntrusted = mergeTaint({ sources: returnsUntrusted, paramMask: 0 }, { sources: rt.sources, paramMask: 0 }).sources;
            }
            paramToReturn |= rt.paramMask;
          }
          break;
        case 'if': {
          evalExpr(s.test, curEnv);
          const thenEnv = cloneEnv(curEnv);
          execStmts(s.body, thenEnv);
          if (s.orelse.length > 0) {
            const elseEnv = cloneEnv(curEnv);
            execStmts(s.orelse, elseEnv);
            joinEnv(thenEnv, elseEnv);
            curEnv.clear();
            for (const [k, v] of thenEnv) curEnv.set(k, v);
          } else {
            joinEnv(curEnv, thenEnv);
          }
          break;
        }
        case 'for': {
          const iterTaint = evalExpr(s.iter, curEnv);
          const loopEnv = cloneEnv(curEnv);
          const names: string[] = [];
          collectPyTargetNames(s.target, names);
          for (const nm of names) loopEnv.set(nm, iterTaint);
          execStmts(s.body, loopEnv);
          joinEnv(curEnv, loopEnv);
          if (s.orelse.length > 0) execStmts(s.orelse, curEnv);
          break;
        }
        case 'while': {
          evalExpr(s.test, curEnv);
          const loopEnv = cloneEnv(curEnv);
          execStmts(s.body, loopEnv);
          joinEnv(curEnv, loopEnv);
          break;
        }
        case 'with': {
          for (const item of s.items) {
            const ct = evalExpr(item.ctx, curEnv);
            if (item.target) {
              const names: string[] = [];
              collectPyTargetNames(item.target, names);
              for (const nm of names) curEnv.set(nm, ct);
            }
          }
          execStmts(s.body, curEnv);
          break;
        }
        case 'try': {
          const tryEnv = cloneEnv(curEnv);
          execStmts(s.body, tryEnv);
          joinEnv(curEnv, tryEnv);
          for (const h of s.handlers) {
            const hEnv = cloneEnv(curEnv);
            execStmts(h.body, hEnv);
            joinEnv(curEnv, hEnv);
          }
          if (s.orelse.length > 0) execStmts(s.orelse, curEnv);
          if (s.finalbody.length > 0) execStmts(s.finalbody, curEnv);
          break;
        }
        default:
          break;
      }
    }
  };

  execStmts(spec.body, env);

  return {
    unitId: spec.unitId,
    filePath: spec.filePath,
    symbolName: spec.symbolName,
    params: spec.params,
    returnsUntrusted,
    paramToReturn,
    directSinks,
    outgoingCalls,
  };
}

// ---------------------------------------------------------------------------------------
// 3. Go AST Analyzer (`parseGo`)
// ---------------------------------------------------------------------------------------

const GO_KEYWORDS = new Set([
  'break', 'case', 'chan', 'const', 'continue', 'default', 'defer', 'else', 'fallthrough',
  'for', 'func', 'go', 'goto', 'if', 'import', 'interface', 'map', 'package', 'range',
  'return', 'select', 'struct', 'switch', 'type', 'var', 'nil', 'true', 'false', 'iota',
]);

interface GoUnitSpec {
  unitId: string;
  filePath: string;
  symbolName: string;
  params: string[];
  bodyStartIdx: number;
  bodyEndIdx: number;
}

function matchGoBracket(tokens: readonly GoToken[], openIdx: number, open: string, close: string): number {
  let depth = 0;
  for (let i = openIdx; i < tokens.length; i++) {
    const t = tokens[i] as GoToken;
    if (t.kind === 'eof') return i;
    if (t.kind === 'punct') {
      if (t.value === open) depth++;
      else if (t.value === close) {
        depth--;
        if (depth === 0) return i;
      }
    }
  }
  return tokens.length - 1;
}

function splitGoArgs(tokens: readonly GoToken[], openIdx: number, closeIdx: number): GoToken[][] {
  const args: GoToken[][] = [];
  let cur: GoToken[] = [];
  let depth = 0;
  for (let i = openIdx + 1; i < closeIdx; i++) {
    const t = tokens[i] as GoToken;
    if (t.kind === 'punct' && (t.value === '(' || t.value === '[' || t.value === '{')) depth++;
    else if (t.kind === 'punct' && (t.value === ')' || t.value === ']' || t.value === '}')) depth = Math.max(0, depth - 1);
    if (depth === 0 && t.kind === 'punct' && t.value === ',') {
      if (cur.length > 0) args.push(cur);
      cur = [];
    } else if (t.kind !== 'newline') {
      cur.push(t);
    }
  }
  if (cur.length > 0) args.push(cur);
  return args;
}

function extractGoUnits(
  filePath: string,
  prog: GoProgram,
): { units: GoUnitSpec[]; importAliases: Map<string, string>; dotImports: Set<string> } {
  const importAliases = new Map<string, string>();
  const dotImports = new Set<string>();
  for (const imp of prog.imports) {
    if (imp.isBlank) continue;
    if (imp.isDot) {
      dotImports.add(imp.path);
    } else if (imp.alias !== '') {
      importAliases.set(imp.alias, imp.path);
    }
  }
  const units: GoUnitSpec[] = [];
  const seen = new Set<string>();
  for (const fn of prog.functions) {
    const unitId = `${filePath}::${fn.fullName}`;
    if (seen.has(unitId)) continue;
    seen.add(unitId);
    units.push({
      unitId,
      filePath,
      symbolName: fn.fullName,
      params: fn.params.map((p) => p.name),
      bodyStartIdx: fn.bodyStartIdx,
      bodyEndIdx: fn.bodyEndIdx,
    });
  }
  return { units, importAliases, dotImports };
}

function analyzeGoUnit(
  spec: GoUnitSpec,
  tokens: readonly GoToken[],
  importAliases: ReadonlyMap<string, string>,
  dotImports: ReadonlySet<string>,
  sanitizers: ReadonlySet<string>,
  resolver: GraphResolver,
  returnSummaries: ReturnSummaryMap,
  maxDepth: number,
): UnitSummary {
  const directSinks: DirectSinkSite[] = [];
  const outgoingCalls: OutgoingCallSite[] = [];
  let returnsUntrusted: SourceOrigin[] = [];
  let paramToReturn = 0;

  if (spec.bodyStartIdx < 0 || spec.bodyEndIdx <= spec.bodyStartIdx) {
    return {
      unitId: spec.unitId,
      filePath: spec.filePath,
      symbolName: spec.symbolName,
      params: spec.params,
      returnsUntrusted,
      paramToReturn,
      directSinks,
      outgoingCalls,
    };
  }

  const env = new Map<string, VarTaint>();
  spec.params.forEach((p, idx) => env.set(p, { sources: [], paramMask: paramBit(idx) }));

  const cloneEnv = (e: Map<string, VarTaint>): Map<string, VarTaint> => new Map(e);
  const joinEnv = (target: Map<string, VarTaint>, branch: Map<string, VarTaint>): void => {
    for (const [k, v] of branch) {
      target.set(k, mergeTaint(target.get(k) ?? CLEAN_TAINT, v));
    }
  };

  const resolveGoMod = (calleeText: string): { module: string; member: string } | undefined => {
    const parts = calleeText.split('.');
    if (parts.length === 2) {
      const mod = importAliases.get(parts[0] as string);
      return mod ? { module: mod, member: parts[1] as string } : undefined;
    }
    if (parts.length === 1) {
      const name = parts[0] as string;
      if (dotImports.has('os/exec') && (name === 'Command' || name === 'CommandContext')) {
        return { module: 'os/exec', member: name };
      }
      if (dotImports.has('net/http') && /^(?:Get|Post|PostForm|Head|NewRequest|NewRequestWithContext)$/.test(name)) {
        return { module: 'net/http', member: name };
      }
      if (dotImports.has('os') && /^(?:ReadFile|Open|WriteFile|OpenFile|Create|Remove|RemoveAll|StartProcess)$/.test(name)) {
        return { module: 'os', member: name };
      }
    }
    return undefined;
  };

  /** Evaluates a slice of Go expression tokens, recording calls/sinks and returning combined VarTaint. */
  const evalGoTokens = (toks: readonly GoToken[], curEnv: Map<string, VarTaint>): VarTaint => {
    let acc = CLEAN_TAINT;
    let i = 0;
    while (i < toks.length) {
      const t = toks[i] as GoToken;
      if (t.kind === 'ident' && !GO_KEYWORDS.has(t.value)) {
        // Check for dotted chain `a.b.c(...)`
        let j = i;
        const chain: GoToken[] = [t];
        while (j + 2 < toks.length && toks[j + 1]?.kind === 'punct' && toks[j + 1]?.value === '.' && toks[j + 2]?.kind === 'ident') {
          chain.push(toks[j + 2] as GoToken);
          j += 2;
        }
        if (toks[j + 1]?.kind === 'punct' && toks[j + 1]?.value === '(') {
          const openParen = j + 1;
          const closeParen = matchGoBracket(toks, openParen, '(', ')');
          const calleeText = chain.map((c) => c.value).join('.');
          const args = splitGoArgs(toks, openParen, closeParen);
          const argTaints = args.map((a) => evalGoTokens(a, curEnv));
          const receiverTaint = chain.length > 1 ? (curEnv.get(chain[0]!.value) ?? CLEAN_TAINT) : CLEAN_TAINT;
          const goMod = resolveGoMod(calleeText);
          const callTaint = evaluateResolvedCall({
            callerUnitId: spec.unitId,
            filePath: spec.filePath,
            calleeText,
            line: t.line,
            byteOffset: t.offset,
            argTaints,
            receiverTaint,
            ...(goMod ? { goModuleCall: goMod } : {}),
            sanitizers,
            resolver,
            returnSummaries,
            maxDepth,
            directSinksOut: directSinks,
            outgoingCallsOut: outgoingCalls,
          });
          acc = mergeTaint(acc, callTaint);
          i = closeParen + 1;
          continue;
        }
        // Plain identifier / field access (e.g. `resp.Body`)
        const baseTaint = curEnv.get(t.value);
        if (baseTaint) acc = mergeTaint(acc, baseTaint);
        i = j + 1;
        continue;
      }
      i++;
    }
    return acc;
  };

  /** Processes a single flat Go statement token slice (return, assignment, or expression). */
  const processGoStmt = (stmtToks: readonly GoToken[], curEnv: Map<string, VarTaint>): void => {
    if (stmtToks.length === 0) return;

    if (stmtToks[0]?.kind === 'ident' && stmtToks[0].value === 'return') {
      const rt = evalGoTokens(stmtToks.slice(1), curEnv);
      if (rt.sources.length > 0) {
        returnsUntrusted = mergeTaint({ sources: returnsUntrusted, paramMask: 0 }, { sources: rt.sources, paramMask: 0 }).sources;
      }
      paramToReturn |= rt.paramMask;
      return;
    }

    // Top-level assignment `lhs := rhs` / `lhs = rhs` / `lhs += rhs`
    let assignIdx = -1;
    let assignOp = '';
    let d = 0;
    for (let k = 0; k < stmtToks.length; k++) {
      const tk = stmtToks[k] as GoToken;
      if (tk.kind === 'punct' && (tk.value === '(' || tk.value === '[' || tk.value === '{')) d++;
      else if (tk.kind === 'punct' && (tk.value === ')' || tk.value === ']' || tk.value === '}')) d = Math.max(0, d - 1);
      else if (d === 0 && tk.kind === 'op' && (tk.value === ':=' || tk.value === '=' || tk.value === '+=')) {
        assignIdx = k;
        assignOp = tk.value;
        break;
      }
    }

    if (assignIdx > 0) {
      const lhsToks = stmtToks.slice(0, assignIdx);
      const rhsToks = stmtToks.slice(assignIdx + 1);
      const rhsTaint = evalGoTokens(rhsToks, curEnv);
      const startLhs = lhsToks[0]?.kind === 'ident' && (lhsToks[0].value === 'var' || lhsToks[0].value === 'const') ? 1 : 0;

      // Split LHS by top-level commas to handle `a, b := ...` and container writes like `m["k"] = raw` / `box.Data = raw`.
      const lhsItems: GoToken[][] = [];
      let curItem: GoToken[] = [];
      let ld = 0;
      for (let k = startLhs; k < lhsToks.length; k++) {
        const tk = lhsToks[k] as GoToken;
        if (tk.kind === 'punct' && (tk.value === '(' || tk.value === '[' || tk.value === '{')) ld++;
        else if (tk.kind === 'punct' && (tk.value === ')' || tk.value === ']' || tk.value === '}')) ld = Math.max(0, ld - 1);
        if (ld === 0 && tk.kind === 'punct' && tk.value === ',') {
          if (curItem.length > 0) lhsItems.push(curItem);
          curItem = [];
        } else {
          curItem.push(tk);
        }
      }
      if (curItem.length > 0) lhsItems.push(curItem);

      for (const item of lhsItems) {
        const root = item[0];
        if (!root || root.kind !== 'ident' || root.value === '_' || root.value === 'err') continue;
        const isContainerWrite = item.some((tk) => tk.kind === 'punct' && (tk.value === '.' || tk.value === '['));
        if (assignOp === '+=' || isContainerWrite) {
          curEnv.set(root.value, mergeTaint(curEnv.get(root.value) ?? CLEAN_TAINT, rhsTaint));
        } else {
          curEnv.set(root.value, rhsTaint);
        }
      }
    } else {
      evalGoTokens(stmtToks, curEnv);
    }
  };

  /** Splits a control-flow header on top-level `;` (e.g. `if resp, err := http.Get(u); err == nil`). */
  const processGoHeader = (hdrToks: readonly GoToken[], curEnv: Map<string, VarTaint>): void => {
    const clean = hdrToks.filter((tk) => tk.kind !== 'newline');
    if (clean.length === 0) return;

    // Handle `for _, v := range items`
    const rangeIdx = clean.findIndex((tk) => tk.kind === 'ident' && tk.value === 'range');
    if (rangeIdx >= 0) {
      const rhsTaint = evalGoTokens(clean.slice(rangeIdx + 1), curEnv);
      const assignIdx = clean.findIndex((tk) => tk.kind === 'op' && (tk.value === ':=' || tk.value === '='));
      if (assignIdx > 0) {
        for (const lhs of clean.slice(0, assignIdx)) {
          if (lhs.kind === 'ident' && lhs.value !== '_') curEnv.set(lhs.value, rhsTaint);
        }
      }
      return;
    }

    let segStart = 0;
    let d = 0;
    for (let k = 0; k < clean.length; k++) {
      const tk = clean[k] as GoToken;
      if (tk.kind === 'punct' && (tk.value === '(' || tk.value === '[' || tk.value === '{')) d++;
      else if (tk.kind === 'punct' && (tk.value === ')' || tk.value === ']' || tk.value === '}')) d = Math.max(0, d - 1);
      else if (d === 0 && tk.kind === 'punct' && tk.value === ';') {
        processGoStmt(clean.slice(segStart, k), curEnv);
        segStart = k + 1;
      }
    }
    if (segStart < clean.length) processGoStmt(clean.slice(segStart), curEnv);
  };

  /** Finds the opening `{` of a control-flow header starting at `fromIdx` (ignoring nested `()`/`[]`). */
  const findControlBlockOpen = (fromIdx: number, endIdx: number): number => {
    let d = 0;
    for (let k = fromIdx; k < endIdx; k++) {
      const tk = tokens[k] as GoToken;
      if (tk.kind === 'punct' && (tk.value === '(' || tk.value === '[')) d++;
      else if (tk.kind === 'punct' && (tk.value === ')' || tk.value === ']')) d = Math.max(0, d - 1);
      else if (d === 0 && tk.kind === 'punct' && tk.value === '{') return k;
    }
    return -1;
  };

  /** Recursively analyzes statements inside `[startIdx, endIdx)` including `if`/`else`/`for`/`switch`/`select` blocks. */
  const analyzeBlock = (startIdx: number, endIdx: number, curEnv: Map<string, VarTaint>): void => {
    let idx = startIdx;
    while (idx < endIdx) {
      const t = tokens[idx] as GoToken;
      if (t.kind === 'newline' || (t.kind === 'punct' && (t.value === ';' || t.value === '}'))) {
        idx++;
        continue;
      }

      // Bare `{ ... }` block
      if (t.kind === 'punct' && t.value === '{') {
        const closeBrace = matchGoBracket(tokens, idx, '{', '}');
        const blockEnv = cloneEnv(curEnv);
        analyzeBlock(idx + 1, Math.min(closeBrace, endIdx), blockEnv);
        joinEnv(curEnv, blockEnv);
        idx = closeBrace + 1;
        continue;
      }

      // `case <expr>:` / `default:` labels inside `switch` / `select`
      if (t.kind === 'ident' && (t.value === 'case' || t.value === 'default')) {
        let colonIdx = idx + 1;
        let cd = 0;
        while (colonIdx < endIdx) {
          const ct = tokens[colonIdx] as GoToken;
          if (ct.kind === 'punct' && (ct.value === '(' || ct.value === '[' || ct.value === '{')) cd++;
          else if (ct.kind === 'punct' && (ct.value === ')' || ct.value === ']' || ct.value === '}')) cd = Math.max(0, cd - 1);
          else if (cd === 0 && ct.kind === 'punct' && ct.value === ':') break;
          colonIdx++;
        }
        if (t.value === 'case' && colonIdx > idx + 1) {
          evalGoTokens(tokens.slice(idx + 1, colonIdx).filter((tk) => tk.kind !== 'newline'), curEnv);
        }
        idx = Math.min(colonIdx + 1, endIdx);
        continue;
      }

      // Control-flow blocks: `if`, `for`, `switch`, `select`, `else`
      if (t.kind === 'ident' && (t.value === 'if' || t.value === 'for' || t.value === 'switch' || t.value === 'select')) {
        const openBrace = findControlBlockOpen(idx + 1, endIdx);
        if (openBrace >= 0 && openBrace < endIdx) {
          const closeBrace = matchGoBracket(tokens, openBrace, '{', '}');
          const branchEnv = cloneEnv(curEnv);
          processGoHeader(tokens.slice(idx + 1, openBrace), branchEnv);
          analyzeBlock(openBrace + 1, Math.min(closeBrace, endIdx), branchEnv);
          joinEnv(curEnv, branchEnv);
          idx = closeBrace + 1;
          continue;
        }
      }
      if (t.kind === 'ident' && t.value === 'else') {
        idx++;
        while (idx < endIdx && tokens[idx]?.kind === 'newline') idx++;
        if (tokens[idx]?.kind === 'punct' && tokens[idx]?.value === '{') {
          const closeBrace = matchGoBracket(tokens, idx, '{', '}');
          const elseEnv = cloneEnv(curEnv);
          analyzeBlock(idx + 1, Math.min(closeBrace, endIdx), elseEnv);
          joinEnv(curEnv, elseEnv);
          idx = closeBrace + 1;
        }
        continue;
      }

      // Collect single flat statement until top-level newline, `;`, or `}`
      const stmtStart = idx;
      let depth = 0;
      while (idx < endIdx) {
        const st = tokens[idx] as GoToken;
        if (st.kind === 'punct' && (st.value === '(' || st.value === '[' || st.value === '{')) depth++;
        else if (st.kind === 'punct' && (st.value === ')' || st.value === ']' || st.value === '}')) {
          if (depth === 0) break;
          depth--;
        } else if (depth === 0 && (st.kind === 'newline' || (st.kind === 'punct' && st.value === ';'))) {
          break;
        }
        idx++;
      }
      const stmtToks = tokens.slice(stmtStart, idx).filter((tk) => tk.kind !== 'newline');
      processGoStmt(stmtToks, curEnv);
    }
  };

  analyzeBlock(spec.bodyStartIdx + 1, spec.bodyEndIdx, env);

  return {
    unitId: spec.unitId,
    filePath: spec.filePath,
    symbolName: spec.symbolName,
    params: spec.params,
    returnsUntrusted,
    paramToReturn,
    directSinks,
    outgoingCalls,
  };
}

// ---------------------------------------------------------------------------------------
// Main Entrypoint: `traceCrossToolTaint`
// ---------------------------------------------------------------------------------------

const JS_EXTS = ['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs'];

function fileLang(p: string): 'js' | 'py' | 'go' | null {
  if (p.endsWith('.py')) return 'py';
  if (p.endsWith('.go')) return 'go';
  return JS_EXTS.some((e) => p.endsWith(e)) && !p.endsWith('.d.ts') ? 'js' : null;
}

function parseGoMod(text: string): string | null {
  for (const raw of normalizeLf(text).split('\n')) {
    const clean = raw.replace(/\/\/.*$/, '').trim();
    const m = /^module\s+(?:"([^"]+)"|`([^`]+)`|(\S+))/.exec(clean);
    if (m) return m[1] ?? m[2] ?? m[3] ?? null;
  }
  return null;
}

export function traceCrossToolTaint(
  graph: WorkflowGraphIR,
  files: Readonly<Record<string, string>>,
  opts: TraceCrossToolTaintOptions = {},
): CrossToolTaintMatch[] {
  const maxDepth = opts.maxDepth ?? CROSS_TOOL_MAX_DEPTH;
  const sanitizers = buildSanitizerSet(opts.approvedSanitizers);

  // Normalize file paths and parse each code file once into its real AST.
  const normFiles = new Map<string, { lang: 'js' | 'py' | 'go'; text: string; starts: number[] }>();
  const goMods: { dir: string; module: string }[] = [];
  for (const [rawPath, rawText] of Object.entries(files)) {
    const p = normalizeGraphPath(rawPath);
    if (p === 'go.mod' || p.endsWith('/go.mod')) {
      const mod = parseGoMod(rawText);
      if (mod) {
        const dir = p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '';
        goMods.push({ dir, module: mod });
      }
      continue;
    }
    const lang = fileLang(p);
    if (!lang) continue;
    const text = normalizeLf(rawText);
    normFiles.set(p, { lang, text, starts: lineStartOffsets(text) });
  }
  goMods.sort((a, b) => b.dir.length - a.dir.length);

  // Parsed file containers
  interface ParsedTsFile {
    kind: 'js';
    sf: ts.SourceFile;
    starts: number[];
    units: TsUnitSpec[];
  }
  interface ParsedPyFile {
    kind: 'py';
    starts: number[];
    units: PyUnitSpec[];
  }
  interface ParsedGoFile {
    kind: 'go';
    prog: GoProgram;
    importAliases: Map<string, string>;
    dotImports: Set<string>;
    units: GoUnitSpec[];
  }
  type ParsedFile = ParsedTsFile | ParsedPyFile | ParsedGoFile;

  const parsedFiles = new Map<string, ParsedFile>();
  const unitIdsByFile = new Map<string, Set<string>>();
  const goPkgFiles = new Map<string, string[]>();
  const goImportDirs = new Map<string, Map<string, string>>();

  const sortedPaths = [...normFiles.keys()].sort();
  for (const p of sortedPaths) {
    const entry = normFiles.get(p) as { lang: 'js' | 'py' | 'go'; text: string; starts: number[] };
    const unitSet = new Set<string>();
    unitIdsByFile.set(p, unitSet);

    if (entry.lang === 'js') {
      const sf = ts.createSourceFile(p, entry.text, ts.ScriptTarget.Latest, true, tsScriptKind(p));
      const units = extractTsUnits(p, sf, graph.nodes);
      for (const u of units) unitSet.add(u.unitId);
      parsedFiles.set(p, { kind: 'js', sf, starts: entry.starts, units });
    } else if (entry.lang === 'py') {
      const stmts = parsePython(entry.text);
      const units = extractPyUnits(p, stmts);
      for (const u of units) unitSet.add(u.unitId);
      parsedFiles.set(p, { kind: 'py', starts: entry.starts, units });
    } else {
      const prog = parseGo(entry.text);
      const { units, importAliases, dotImports } = extractGoUnits(p, prog);
      for (const u of units) unitSet.add(u.unitId);
      parsedFiles.set(p, { kind: 'go', prog, importAliases, dotImports, units });

      const dir = p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '';
      const list = goPkgFiles.get(dir) ?? [];
      list.push(p);
      goPkgFiles.set(dir, list);
    }
  }

  // Resolve Go import aliases to repo-relative package directories
  for (const [p, pf] of parsedFiles) {
    if (pf.kind !== 'go') continue;
    const aliasToDir = new Map<string, string>();
    for (const [alias, impPath] of pf.importAliases) {
      let resolvedDir: string | null = null;
      for (const gm of goMods) {
        if (gm.dir !== '' && !p.startsWith(`${gm.dir}/`)) continue;
        if (impPath === gm.module) {
          resolvedDir = gm.dir;
          break;
        }
        if (impPath.startsWith(`${gm.module}/`)) {
          const rel = impPath.slice(gm.module.length + 1);
          const candidate = gm.dir ? `${gm.dir}/${rel}` : rel;
          if (goPkgFiles.has(candidate)) {
            resolvedDir = candidate;
            break;
          }
        }
      }
      if (resolvedDir === null && goPkgFiles.has(impPath)) resolvedDir = impPath;
      if (resolvedDir !== null) aliasToDir.set(alias, resolvedDir);
    }
    goImportDirs.set(p, aliasToDir);
  }

  const resolver = buildGraphResolver(graph, unitIdsByFile, goPkgFiles, goImportDirs);

  // Pass 1: Iterative fixed-point computation of per-unit summaries (up to maxDepth + 1 rounds).
  const returnSummaries = new Map<string, ReturnSummary>();
  let unitSummaries = new Map<string, UnitSummary>();

  const runPass = (): boolean => {
    let changed = false;
    const nextSummaries = new Map<string, UnitSummary>();
    for (const p of sortedPaths) {
      const pf = parsedFiles.get(p);
      if (!pf) continue;
      if (pf.kind === 'js') {
        for (const u of pf.units) {
          const sum = analyzeTsUnit(u, pf.sf, pf.starts, sanitizers, resolver, returnSummaries, maxDepth);
          nextSummaries.set(u.unitId, sum);
        }
      } else if (pf.kind === 'py') {
        for (const u of pf.units) {
          const sum = analyzePyUnit(u, pf.starts, sanitizers, resolver, returnSummaries, maxDepth);
          nextSummaries.set(u.unitId, sum);
        }
      } else {
        for (const u of pf.units) {
          const sum = analyzeGoUnit(
            u,
            pf.prog.tokens,
            pf.importAliases,
            pf.dotImports,
            sanitizers,
            resolver,
            returnSummaries,
            maxDepth,
          );
          nextSummaries.set(u.unitId, sum);
        }
      }
    }

    for (const [id, sum] of nextSummaries) {
      const prev = returnSummaries.get(id);
      const prevKey = prev ? `${prev.paramToReturn}|${prev.returnsUntrusted.map(originKey).join(',')}` : '';
      const nextKey = `${sum.paramToReturn}|${sum.returnsUntrusted.map(originKey).join(',')}`;
      if (prevKey !== nextKey) {
        changed = true;
        returnSummaries.set(id, { returnsUntrusted: sum.returnsUntrusted, paramToReturn: sum.paramToReturn });
      }
    }
    unitSummaries = nextSummaries;
    return changed;
  };

  for (let iter = 0; iter <= maxDepth; iter++) {
    const changed = runPass();
    if (!changed) break;
  }

  // Collect matches from:
  //   (a) Direct sinks inside units that received concrete Tool A origins (either locally or via returned values)
  //   (b) Forward push-down propagation through outgoing calls into callee parameters (up to maxDepth hops, cycle-safe)
  const rawMatches: CrossToolTaintMatch[] = [];

  const pushMatch = (
    origin: SourceOrigin,
    sinkFile: string,
    sinkLine: number,
    sinkByteOffset: number,
    sinkKind: 'llm-prompt' | 'privileged-tool-call',
    sinkSymbol: string,
    chain: string[],
  ): void => {
    const dedupChain: string[] = [];
    for (const id of chain) {
      if (dedupChain[dedupChain.length - 1] !== id) dedupChain.push(id);
    }
    rawMatches.push({
      ruleId: 'WF-CROSS-TOOL-INJECTION',
      severity: 'high',
      sourceTool: origin.sourceTool,
      sinkKind,
      sinkSymbol,
      entryFile: origin.entryFile,
      entryLine: origin.entryLine,
      entryByteOffset: origin.entryByteOffset,
      sinkFile,
      sinkLine,
      sinkByteOffset,
      callChain: dedupChain,
      evidence: `untrusted tool "${origin.sourceTool}" flows unsanitized to ${sinkKind} (${sinkSymbol}): ${dedupChain.join(' -> ')}`,
      controlIds: CROSS_TOOL_CONTROL_IDS,
    });
  };

  // (a) Direct sinks
  for (const sum of unitSummaries.values()) {
    for (const sink of sum.directSinks) {
      for (const origin of sink.taint.sources) {
        const chain =
          origin.sourceChain[origin.sourceChain.length - 1] === sum.unitId
            ? [...origin.sourceChain]
            : [...origin.sourceChain, sum.unitId];
        if (chain.length - 1 > maxDepth) continue;
        pushMatch(origin, sum.filePath, sink.line, sink.byteOffset, sink.sinkKind, sink.sinkSymbol, chain);
      }
    }
  }

  // (b) Forward inter-procedural propagation from outgoing call sites with tainted arguments
  const propagateForward = (
    origin: SourceOrigin,
    targetId: string,
    incomingParamMask: number,
    chain: string[],
    onPath: Set<string>,
  ): void => {
    if (incomingParamMask === 0) return;
    if (chain.length - 1 > maxDepth) return;
    const sum = unitSummaries.get(targetId);
    if (!sum) return;

    for (const sink of sum.directSinks) {
      if ((sink.taint.paramMask & incomingParamMask) !== 0) {
        pushMatch(origin, sum.filePath, sink.line, sink.byteOffset, sink.sinkKind, sink.sinkSymbol, [...chain]);
      }
    }

    if (chain.length - 1 >= maxDepth) return;
    for (const call of sum.outgoingCalls) {
      if (onPath.has(call.targetUnitId)) continue; // cycle-safe
      let nextMask = 0;
      call.argTaints.forEach((argT, j) => {
        if ((argT.paramMask & incomingParamMask) !== 0) nextMask |= paramBit(j);
      });
      if (nextMask === 0) continue;
      onPath.add(call.targetUnitId);
      chain.push(call.targetUnitId);
      propagateForward(origin, call.targetUnitId, nextMask, chain, onPath);
      chain.pop();
      onPath.delete(call.targetUnitId);
    }
  };

  for (const sum of unitSummaries.values()) {
    for (const call of sum.outgoingCalls) {
      // Group origins by which argument positions they reach in `call`
      const originToMask = new Map<string, { origin: SourceOrigin; mask: number }>();
      call.argTaints.forEach((argT, j) => {
        const bit = paramBit(j);
        for (const o of argT.sources) {
          const k = originKey(o);
          const cur = originToMask.get(k);
          if (cur) cur.mask |= bit;
          else originToMask.set(k, { origin: o, mask: bit });
        }
      });
      for (const { origin, mask } of originToMask.values()) {
        const baseChain =
          origin.sourceChain[origin.sourceChain.length - 1] === sum.unitId
            ? [...origin.sourceChain]
            : [...origin.sourceChain, sum.unitId];
        if (baseChain.includes(call.targetUnitId)) continue;
        const chain = [...baseChain, call.targetUnitId];
        if (chain.length - 1 > maxDepth) continue;
        const onPath = new Set(chain);
        propagateForward(origin, call.targetUnitId, mask, chain, onPath);
      }
    }
  }

  // Deduplicate by (sinkFile, sinkLine, sinkSymbol, sinkKind), preferring the richest (longest) callChain,
  // breaking ties deterministically.
  const bestBySink = new Map<string, CrossToolTaintMatch>();
  for (const m of rawMatches) {
    const key = `${m.sinkFile}|${m.sinkLine}|${m.sinkSymbol}|${m.sinkKind}`;
    const prev = bestBySink.get(key);
    if (
      !prev ||
      m.callChain.length > prev.callChain.length ||
      (m.callChain.length === prev.callChain.length && m.callChain.join('\0') < prev.callChain.join('\0'))
    ) {
      bestBySink.set(key, m);
    }
  }

  const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
  return [...bestBySink.values()].sort(
    (a, b) =>
      cmp(a.sinkFile, b.sinkFile) ||
      a.sinkLine - b.sinkLine ||
      a.sinkByteOffset - b.sinkByteOffset ||
      cmp(a.sinkSymbol, b.sinkSymbol) ||
      cmp(a.sourceTool, b.sourceTool),
  );
}

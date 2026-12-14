/**
 * Deterministic, JSON-serializable cross-file workflow graph IR (`graphVersion: '1'`).
 *
 * Nodes are top-level functions, tool/agent registrations and MCP handlers; edges are
 * resolved in-repo imports and call sites. Built purely from file contents, no IO.
 */

export type WorkflowNodeKind =
  | 'agent'
  | 'tool-handler'
  | 'mcp-server'
  | 'helper-fn'
  | 'llm-call'
  | 'rag-query'
  | 'workflow'
  | 'activity'
  | 'iac-resource'
  | 'api-operation';

export type WorkflowLanguage = 'js' | 'py' | 'go' | 'hcl' | 'yaml' | 'openapi';

export type WorkflowFramework =
  | 'mcp'
  | 'fastmcp'
  | 'langgraph'
  | 'crewai'
  | 'openai-agents'
  | 'anthropic-sdk'
  | 'anthropic-agent-sdk'
  | 'temporal'
  | 'bedrock'
  | 'vertex-ai'
  | 'openapi'
  | 'terraform'
  | 'kubernetes'
  | 'go-mcp'
  | 'generic';

export type WorkflowSinkKind =
  | 'shell-rce'
  | 'http-ssrf'
  | 'filesystem-io'
  | 'db-write'
  | 'llm-prompt'
  | 'rag-retrieve'
  | 'privileged-tool-call';

export type WorkflowGuardKind =
  | 'ssrf-guard'
  | 'hitl-guard'
  | 'audit-log'
  | 'pii-redactor'
  | 'path-confinement'
  | 'schema-validation'
  | 'tenant-filter'
  | 'prompt-injection-guard';

/** Short config-style aliases accepted in `approvedSanitizers` (e.g. `{ ssrf: ['acmeSafeFetch'] }`). */
export type ApprovedSanitizerAlias =
  | 'ssrf'
  | 'hitl'
  | 'audit'
  | 'piiRedactor'
  | 'pathConfinement'
  | 'schemaValidation'
  | 'tenantFilter'
  | 'promptInjection';

export type ApprovedSanitizers = Partial<Record<WorkflowGuardKind | ApprovedSanitizerAlias, readonly string[]>>;

export interface TextFileInput {
  readonly path: string;
  readonly text: string;
  readonly lines: readonly string[];
}

export interface ExtractedFinding {
  ruleId: string;
  startLine: number;
  endLine: number;
  byteOffset: number;
  evidence: string;
  checkDetail: string;
}

export interface WorkflowGraphNode {
  id: string; // "<filePath>::<symbolName>"
  filePath: string;
  symbolName: string;
  kind: WorkflowNodeKind;
  language: WorkflowLanguage;
  startLine: number;
  endLine: number;
  exported: boolean;
  framework?: WorkflowFramework;
  sinks: { kind: WorkflowSinkKind; line: number; evidence: string }[];
  guards: WorkflowGuardKind[];
  callees: { name: string; line: number; importedFrom?: string }[];
}

export interface WorkflowImportEdge {
  fromFile: string;
  toFile: string;
  importedSymbol: string;
  localAlias: string;
  line: number;
}

export interface WorkflowCallEdge {
  fromNodeId: string;
  toNodeId: string;
  line: number;
}

export interface WorkflowGraphIR {
  graphVersion: '1';
  fileCount: number;
  nodes: WorkflowGraphNode[];
  imports: WorkflowImportEdge[];
  calls: WorkflowCallEdge[];
}

export interface CrossFileTaintMatch {
  ruleId: 'WF-CROSS-FILE-TAINT-RCE' | 'WF-CROSS-FILE-TAINT-SSRF';
  severity: 'critical' | 'high';
  entryFile: string;
  entryLine: number;
  entryByteOffset: number;
  sinkFile: string;
  sinkLine: number;
  callChain: string[]; // e.g. ['routes/tools.ts::handleRun', 'lib/shell.ts::execHelper']
  evidence: string;
  controlIds: readonly string[];
}

export interface CrossToolTaintMatch {
  ruleId: 'WF-CROSS-TOOL-INJECTION';
  severity: 'high';
  sourceTool: string;
  sinkKind: 'llm-prompt' | 'privileged-tool-call';
  sinkSymbol: string;
  entryFile: string;
  entryLine: number;
  entryByteOffset: number;
  sinkFile: string;
  sinkLine: number;
  sinkByteOffset: number;
  callChain: string[];
  evidence: string;
  controlIds: readonly string[];
}

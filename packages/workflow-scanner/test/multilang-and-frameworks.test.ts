import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  extractAnthropicAgentSdk,
  extractCloudAgentFrameworks,
  extractOpenApiManifest,
  extractTemporalWorkflows,
} from '../src/graph/framework-extractors.js';
import { analyzeGoFile, parseGo, parseGoModModule, tokenizeGo } from '../src/graph/go-ast.js';
import { extractIacFindings, extractKubernetesFindings, extractTerraformFindings } from '../src/graph/iac-extractor.js';
import type { TextFileInput } from '../src/graph/types.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../../..');

function makeFile(filePath: string, text: string): TextFileInput {
  const normalized = text.replace(/\r\n?/g, '\n');
  return { path: filePath, text: normalized, lines: normalized.split('\n') };
}

// =======================================================================================
// 1. Go Lexer, Parser, Def-Use Taint & Grounded Findings (E3.1a)
// =======================================================================================

describe('go-ast (E3.1a)', () => {
  it('parses go.mod module directives cleanly (unquoted, quoted, with comments)', () => {
    expect(parseGoModModule('// comment\nmodule github.com/acme/agent-server // inline\n\ngo 1.24\n')).toBe(
      'github.com/acme/agent-server',
    );
    expect(parseGoModModule('module "github.com/acme/quoted-mod"\n')).toBe('github.com/acme/quoted-mod');
    expect(parseGoModModule('// no module line\ngo 1.24\n')).toBeNull();
  });

  it('handles raw backtick strings with fake comments and rune literals without lexer corruption', () => {
    const src = `package main

import osexec "os/exec"

func Handle(userCmd string) {
	// exec.Command("sh", "-c", userCmd)  <- real comment must be ignored
	/* sk-live-comment-secret-1234567890abcdef */
	q := '"'
	slash := '/'
	raw := \`
// fake comment inside raw string
/* fake block comment */
\`
	_ = q
	_ = slash
	_ = raw
	osexec.Command("sh", "-c", userCmd).Run()
}
`;
    const tokens = tokenizeGo(src);
    expect(tokens.some((t) => t.kind === 'rune' && t.value === '"')).toBe(true);
    expect(tokens.some((t) => t.kind === 'rune' && t.value === '/')).toBe(true);
    expect(tokens.some((t) => t.kind === 'raw-string' && t.value.includes('// fake comment'))).toBe(true);

    const facts = analyzeGoFile('cmd/agent/main.go', src);
    expect(facts.packageName).toBe('main');
    expect(facts.importAliases.get('osexec')).toBe('os/exec');
    expect(facts.findings.filter((f) => f.ruleId === 'WF-HARDCODED-SECRET')).toHaveLength(0);
    const rce = facts.findings.filter((f) => f.ruleId === 'WF-RCE-SHELL');
    expect(rce).toHaveLength(1);
    expect(rce[0]?.startLine).toBe(17);
  });

  it('does not flag constant non-shell exec.Command("git", "status")', () => {
    const src = `package main

import (
	"context"
	"os/exec"
)

func CheckStatus(ctx context.Context) error {
	if err := exec.Command("git", "status").Run(); err != nil {
		return err
	}
	return exec.CommandContext(ctx, "git", "rev-parse", "HEAD").Run()
}
`;
    const facts = analyzeGoFile('pkg/git/status.go', src);
    expect(facts.findings).toHaveLength(0);
  });

  it('flags dynamic arg0 in exec.CommandContext and dot-imported os/exec', () => {
    const src = `package main

import (
	"context"
	. "os/exec"
)

func RunDynamic(ctx context.Context, bin string) error {
	return CommandContext(ctx, bin, "--version").Run()
}
`;
    const facts = analyzeGoFile('pkg/exec/run.go', src);
    expect(facts.findings.some((f) => f.ruleId === 'WF-RCE-SHELL')).toBe(true);
  });

  it('extracts receiver methods, MCP and HTTP registrations, and go-mcp framework', () => {
    const src = `package server

import (
	"net/http"
	"github.com/mark3labs/mcp-go/mcp"
)

type Server struct{}

func (s *Server) HandleTool(w http.ResponseWriter, r *http.Request) {
	url := r.URL.Query().Get("url")
	http.Get(url)
}

func Register(s *Server, mux *http.ServeMux) {
	mcp.AddTool(s, "fetch", s.HandleTool)
	mux.HandleFunc("/fetch", s.HandleTool)
}
`;
    const prog = parseGo(src);
    expect(prog.functions.map((f) => f.fullName)).toEqual(['Server.HandleTool', 'Register']);

    const facts = analyzeGoFile('pkg/server/server.go', src);
    expect(facts.framework).toBe('go-mcp');
    expect(facts.registrations.map((r) => r.handler)).toContain('s.HandleTool');
    expect(facts.findings.some((f) => f.ruleId === 'WF-SSRF-UNVALIDATED')).toBe(true);
  });

  it('clears Go SSRF findings when guarded by host allowlist or approvedSanitizers.ssrf', () => {
    const guardedAllowlist = `package fetcher

import (
	"errors"
	"net/http"
	"net/url"
)

var allowedHosts = map[string]bool{"api.example.com": true}

func FetchGuarded(rawURL string) (*http.Response, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if !allowedHosts[u.Hostname()] {
		return nil, errors.New("blocked host")
	}
	return http.Get(rawURL)
}
`;
    expect(analyzeGoFile('pkg/fetcher/safe.go', guardedAllowlist).findings).toHaveLength(0);

    const guardedCustom = `package fetcher

import "net/http"

func FetchCustom(rawURL string) (*http.Response, error) {
	if !acmeVerifyHost(rawURL) {
		return nil, nil
	}
	return http.Get(rawURL)
}
`;
    expect(analyzeGoFile('pkg/fetcher/custom.go', guardedCustom).findings.some((f) => f.ruleId === 'WF-SSRF-UNVALIDATED')).toBe(
      true,
    );
    expect(
      analyzeGoFile('pkg/fetcher/custom.go', guardedCustom, { ssrf: ['acmeVerifyHost'] }).findings,
    ).toHaveLength(0);
  });

  it('flags dynamic Go filesystem access unless confined by filepath.Clean+HasPrefix or os.OpenInRoot', () => {
    const unsafeFs = `package fs

import (
	"os"
	"path/filepath"
)

func ReadUnsafe(userPath string) ([]byte, error) {
	cleaned := filepath.Clean(userPath)
	return os.ReadFile(cleaned)
}
`;
    expect(analyzeGoFile('pkg/fs/unsafe.go', unsafeFs).findings.some((f) => f.ruleId === 'WF-UNRESTRICTED-FILESYSTEM-TOOL')).toBe(
      true,
    );

    const confinedFs = `package fs

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

func ReadConfined(baseDir, userPath string) ([]byte, error) {
	cleaned := filepath.Clean(filepath.Join(baseDir, userPath))
	if !strings.HasPrefix(cleaned, baseDir) {
		return nil, errors.New("traversal")
	}
	return os.ReadFile(cleaned)
}

func ReadWithOpenInRoot(baseDir, userPath string) (*os.File, error) {
	return os.OpenInRoot(baseDir, userPath)
}
`;
    expect(analyzeGoFile('pkg/fs/safe.go', confinedFs).findings).toHaveLength(0);
  });

  it('flags hardcoded secrets in Go string literals with redacted evidence', () => {
    const src = `package auth

const token = "sk-live-supersecretvalue1234567890"
const slack = "xoxb-1234567890-abcdefghijkl"
`;
    const facts = analyzeGoFile('pkg/auth/creds.go', src);
    const secrets = facts.findings.filter((f) => f.ruleId === 'WF-HARDCODED-SECRET');
    expect(secrets).toHaveLength(2);
    for (const s of secrets) {
      expect(s.evidence).not.toContain('supersecretvalue1234567890');
      expect(s.evidence).not.toContain('abcdefghijkl');
      expect(s.evidence).toContain('REDACTED');
    }
  });
});

// =======================================================================================
// 2. Terraform HCL & Kubernetes Multi-Doc YAML Extractor (E3.1b)
// =======================================================================================

describe('iac-extractor (E3.1b)', () => {
  it('detects Terraform heredoc <<EOF, jsonencode, dynamic statement, and cloud admin roles', () => {
    const tf = makeFile(
      'infra/bad.tf',
      `resource "aws_iam_policy" "heredoc_wildcard" {
  name = "bad-heredoc"
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "*",
      "Resource": "*"
    }
  ]
}
EOF
}

resource "aws_iam_policy" "jsonencode_wildcard" {
  name = "bad-jsonencode"
  policy = jsonencode({"Action": "*", "Resource": "*"})
}

data "aws_iam_policy_document" "dynamic_wildcard" {
  dynamic "statement" {
    for_each = var.rules
    content {
      actions   = ["iam:*"]
      resources = ["*"]
    }
  }
}

resource "aws_iam_role_policy_attachment" "admin" {
  role       = aws_iam_role.agent.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

resource "google_project_iam_member" "owner" {
  project = var.project_id
  role    = "roles/owner"
  member  = "serviceAccount:agent@proj.iam.gserviceaccount.com"
}

resource "azurerm_role_assignment" "sub_owner" {
  scope                = data.azurerm_subscription.primary.id
  role_definition_name = "Owner"
  principal_id         = var.agent_principal_id
}
`,
    );

    const res = extractTerraformFindings(tf);
    expect(res.nodes.length).toBeGreaterThanOrEqual(6);
    expect(res.nodes.every((n) => n.kind === 'iac-resource' && n.language === 'hcl' && n.framework === 'terraform')).toBe(true);
    const iamFindings = res.findings.filter((f) => f.ruleId === 'WF-CONFUSED-DEPUTY-IAM');
    expect(iamFindings).toHaveLength(6);
  });

  it('detects Kubernetes multi-doc YAML RBAC wildcards, privileged pod, hostNetwork, Docker socket, and cluster-admin', () => {
    const k8s = makeFile(
      'k8s/agent-bundle.yaml',
      `apiVersion: v1
kind: ConfigMap
metadata:
  name: safe-config
data:
  mode: strict
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: safe-sa
automountServiceAccountToken: false
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: agent-god-role
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: agent-admin-binding
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
subjects:
  - kind: ServiceAccount
    name: agent
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: risky-agent
spec:
  template:
    spec:
      automountServiceAccountToken: true
      hostNetwork: true
      containers:
        - name: agent
          image: acme/agent:1.0
          securityContext:
            privileged: true
            capabilities:
              add: ["SYS_ADMIN"]
      volumes:
        - name: dockersock
          hostPath:
            path: /var/run/docker.sock
`,
    );

    const res = extractIacFindings(k8s, 'yaml');
    expect(res.nodes.some((n) => n.symbolName === 'ClusterRole/agent-god-role')).toBe(true);
    expect(res.nodes.some((n) => n.symbolName === 'Deployment/risky-agent')).toBe(true);

    const ruleIds = new Set(res.findings.map((f) => f.ruleId));
    expect(ruleIds.has('WF-CONFUSED-DEPUTY-IAM')).toBe(true);
    expect(ruleIds.has('WF-OVERPRIVILEGED-AGENT')).toBe(true);
    expect(ruleIds.has('WF-UNRESTRICTED-FILESYSTEM-TOOL')).toBe(true);

    // Exact line check on doc #3 ClusterRole wildcard
    const clusterRoleFinding = res.findings.find(
      (f) => f.ruleId === 'WF-CONFUSED-DEPUTY-IAM' && f.checkDetail.includes('agent-god-role'),
    );
    expect(clusterRoleFinding).toBeDefined();
    expect(clusterRoleFinding!.startLine).toBeGreaterThanOrEqual(20);
  });

  it('survives YAML anchor / billion-laughs bomb without expanding aliases', () => {
    const bomb = makeFile(
      'k8s/bomb.yaml',
      `apiVersion: v1
kind: Pod
metadata:
  name: bomb-pod
  labels:
    a: &a ["lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol"]
    b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]
    c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b]
    d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c]
    e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d]
    f: &f [*e, *e, *e, *e, *e, *e, *e, *e, *e]
spec:
  containers:
    - name: c
      image: busybox
`,
    );
    const start = Date.now();
    const res = extractKubernetesFindings(bomb);
    expect(Date.now() - start).toBeLessThan(1000);
    expect(res.nodes).toHaveLength(1);
    expect(res.findings).toHaveLength(0);
  });

  it('produces ZERO findings on ARX deploy/terraform/{aws,gcp,azure}/main.tf and deploy/helm/arx/templates/*.yaml', () => {
    for (const cloud of ['aws', 'gcp', 'azure'] as const) {
      const rel = `deploy/terraform/${cloud}/main.tf`;
      const content = readFileSync(path.join(REPO_ROOT, rel), 'utf8');
      const res = extractTerraformFindings(makeFile(rel, content));
      expect(res.findings, `expected 0 findings on ${rel}`).toEqual([]);
      expect(res.nodes.length).toBeGreaterThan(0);
    }

    const helmDir = path.join(REPO_ROOT, 'deploy/helm/arx/templates');
    const yamlFiles = readdirSync(helmDir).filter((f) => f.endsWith('.yaml') || f.endsWith('.yml'));
    expect(yamlFiles.length).toBeGreaterThan(0);
    for (const name of yamlFiles) {
      const rel = `deploy/helm/arx/templates/${name}`;
      const content = readFileSync(path.join(helmDir, name), 'utf8');
      const res = extractKubernetesFindings(makeFile(rel, content));
      expect(res.findings, `expected 0 findings on ${rel}`).toEqual([]);
    }
  });
});

// =======================================================================================
// 3. Dedicated Enterprise Frameworks & OpenAPI Extractors (E3.2)
// =======================================================================================

describe('framework-extractors (E3.2)', () => {
  it('extracts Anthropic Agent SDK toolRunner, tools schema, bypassPermissions, and unbounded loop', () => {
    const tsFile = makeFile(
      'src/anthropic-agent.ts',
      `import Anthropic from '@anthropic-ai/sdk';

const client = new Anthropic();

export async function runAgent(prompt: string) {
  const runner = client.beta.messages.toolRunner({
    model: 'claude-sonnet-4-5',
    permissionMode: 'bypassPermissions',
    tools: [
      {
        name: 'query_db',
        input_schema: { type: 'object', properties: { sql: { type: 'string' } } },
      },
    ],
    messages: [{ role: 'user', content: prompt }],
  });
  return runner;
}
`,
    );

    const res = extractAnthropicAgentSdk(tsFile, 'js');
    expect(res.framework).toBe('anthropic-agent-sdk');
    expect(res.nodes.some((n) => n.symbolName === 'toolRunner' && n.kind === 'agent')).toBe(true);
    expect(res.nodes.some((n) => n.symbolName === 'query_db' && n.kind === 'tool-handler')).toBe(true);
    expect(res.findings.some((f) => f.ruleId === 'WF-OVERPRIVILEGED-AGENT')).toBe(true);
    expect(res.findings.some((f) => f.ruleId === 'WF-UNBOUNDED-AGENT-LOOP')).toBe(true);

    const bounded = makeFile(
      'src/anthropic-safe.ts',
      `import Anthropic from '@anthropic-ai/sdk';
const r = client.beta.messages.toolRunner({ model: 'claude-sonnet-4-5', maxTurns: 5, messages: [] });
`,
    );
    expect(extractAnthropicAgentSdk(bounded, 'js').findings).toHaveLength(0);
  });

  it('extracts Temporal workflows and activities (TS + Python) and flags missing timeout / unlimited retry', () => {
    const tsWorkflow = makeFile(
      'src/workflows.ts',
      `import { proxyActivities, defineSignal, executeChild } from '@temporalio/workflow';

const approveSignal = defineSignal('approve');
const { runShellTool } = proxyActivities({
  retry: { maximumAttempts: 0 },
});

export async function agentWorkflow(input: string) {
  await runShellTool(input);
  return executeChild(childAuditWorkflow, { args: [input] });
}
`,
    );
    const tsRes = extractTemporalWorkflows(tsWorkflow, 'js');
    expect(tsRes.framework).toBe('temporal');
    const wfNode = tsRes.nodes.find((n) => n.symbolName === 'agentWorkflow');
    expect(wfNode?.kind).toBe('workflow');
    expect(wfNode?.callees.map((c) => c.name)).toContain('runShellTool');
    expect(wfNode?.callees.map((c) => c.name)).toContain('childAuditWorkflow');
    expect(tsRes.nodes.some((n) => n.symbolName === 'runShellTool' && n.kind === 'activity')).toBe(true);
    expect(tsRes.findings.some((f) => f.ruleId === 'WF-UNBOUNDED-AGENT-LOOP')).toBe(true);

    const pyWorkflow = makeFile(
      'src/temporal_worker.py',
      `from temporalio import activity, workflow

@activity.defn
async def fetch_doc(url: str) -> str:
    return url

@workflow.defn
class AgentWorkflow:
    @workflow.run
    async def run(self, url: str) -> str:
        return await workflow.execute_activity(fetch_doc, url)
`,
    );
    const pyRes = extractTemporalWorkflows(pyWorkflow, 'py');
    expect(pyRes.framework).toBe('temporal');
    expect(pyRes.nodes.some((n) => n.symbolName === 'fetch_doc' && n.kind === 'activity')).toBe(true);
    const pyWf = pyRes.nodes.find((n) => n.symbolName === 'AgentWorkflow' && n.kind === 'workflow');
    expect(pyWf?.callees.map((c) => c.name)).toContain('fetch_doc');
    expect(pyRes.findings.some((f) => f.ruleId === 'WF-UNBOUNDED-AGENT-LOOP')).toBe(true);
  });

  it('extracts AWS Bedrock and Google Vertex AI agent tool handlers', () => {
    const bedrockPy = makeFile(
      'src/bedrock_lambda.py',
      `actionGroups = [
    {
        "actionGroupName": "OrderOps",
        "functionSchema": {
            "functions": [{"name": "refund_order", "description": "Refund an order"}]
        }
    }
]

def lambda_handler(event, context):
    group = event['actionGroup']
    fn = event['function']
    return {"group": group, "fn": fn}
`,
    );
    const bedrockRes = extractCloudAgentFrameworks(bedrockPy, 'py');
    expect(bedrockRes.framework).toBe('bedrock');
    expect(bedrockRes.nodes.some((n) => n.symbolName === 'OrderOps' && n.kind === 'agent' && n.framework === 'bedrock')).toBe(
      true,
    );
    expect(
      bedrockRes.nodes.some((n) => n.symbolName === 'refund_order' && n.kind === 'tool-handler' && n.framework === 'bedrock'),
    ).toBe(true);
    expect(
      bedrockRes.nodes.some((n) => n.symbolName === 'lambda_handler' && n.kind === 'tool-handler' && n.framework === 'bedrock'),
    ).toBe(true);

    const vertexPy = makeFile(
      'src/vertex_tools.py',
      `from vertexai.generative_models import FunctionDeclaration, Tool

search_fn = FunctionDeclaration(
    name="search_records",
    description="Search customer records",
    parameters={"type": "object", "properties": {}},
)
agent_tools = Tool.from_function_declarations([search_fn])
`,
    );
    const vertexRes = extractCloudAgentFrameworks(vertexPy, 'py');
    expect(vertexRes.framework).toBe('vertex-ai');
    expect(
      vertexRes.nodes.some((n) => n.symbolName === 'search_records' && n.kind === 'tool-handler' && n.framework === 'vertex-ai'),
    ).toBe(true);
    expect(
      vertexRes.nodes.some((n) => n.symbolName === 'VertexToolSet' && n.kind === 'agent' && n.framework === 'vertex-ai'),
    ).toBe(true);
  });

  it('extracts OpenAPI 3.x findings (http server, unauth POST, unconfirmed DELETE, SSRF URL param) and ignores non-OpenAPI', () => {
    const specYaml = makeFile(
      'openapi.yaml',
      `openapi: "3.0.3"
info:
  title: Agent Tools API
  version: "1.0.0"
servers:
  - url: http://api.internal.example.com/v1
  - url: http://localhost:8080/v1
paths:
  /hooks:
    post:
      operationId: triggerWebhook
      parameters:
        - name: callback_url
          in: query
          schema:
            type: string
        - name: safe_endpoint
          in: query
          schema:
            type: string
            enum: ["https://hooks.example.com/a"]
      responses:
        "200":
          description: ok
  /records/{id}:
    delete:
      operationId: deleteRecord
      security:
        - bearerAuth: []
      responses:
        "204":
          description: deleted
  /records/{id}/safe-delete:
    delete:
      operationId: safeDeleteRecord
      x-arx-hitl: true
      security:
        - bearerAuth: []
      responses:
        "204":
          description: deleted
`,
    );

    const res = extractOpenApiManifest(specYaml, 'yaml');
    expect(res.nodes.map((n) => n.symbolName)).toEqual(['triggerWebhook', 'deleteRecord', 'safeDeleteRecord']);
    expect(res.nodes.every((n) => n.kind === 'api-operation' && n.language === 'openapi' && n.framework === 'openapi')).toBe(true);

    expect(res.findings.filter((f) => f.ruleId === 'WF-UNPINNED-MODEL-ENDPOINT')).toHaveLength(1);
    expect(res.findings.filter((f) => f.ruleId === 'WF-UNSAFE-MCP-TRANSPORT')).toHaveLength(1);
    expect(res.findings.filter((f) => f.ruleId === 'WF-MISSING-HITL')).toHaveLength(1);
    expect(res.findings.filter((f) => f.ruleId === 'WF-SSRF-UNVALIDATED')).toHaveLength(1);

    // Non-OpenAPI YAML must not activate
    const nonOpenApi = makeFile('config.yaml', 'name: demo\npaths:\n  root: /tmp\n');
    expect(extractOpenApiManifest(nonOpenApi, 'yaml')).toEqual({ nodes: [], findings: [] });
  });

  it('handles cyclic $ref bombs in OpenAPI JSON and YAML gracefully with zero crash', () => {
    const cyclicJson = makeFile(
      'cyclic-openapi.json',
      JSON.stringify(
        {
          openapi: '3.1.0',
          info: { title: 'Cyclic Ref Bomb', version: '1.0.0' },
          paths: {
            '/proxy': {
              get: {
                operationId: 'proxyFetch',
                parameters: [
                  { $ref: '#/components/parameters/LoopA' },
                  {
                    name: 'webhook_url',
                    in: 'query',
                    schema: { $ref: '#/components/schemas/SelfSchema' },
                  },
                ],
              },
            },
          },
          components: {
            parameters: {
              LoopA: { $ref: '#/components/parameters/LoopB' },
              LoopB: { $ref: '#/components/parameters/LoopA' },
            },
            schemas: {
              SelfSchema: {
                type: 'string',
                allOf: [{ $ref: '#/components/schemas/SelfSchema' }],
              },
            },
          },
        },
        null,
        2,
      ),
    );

    const res = extractOpenApiManifest(cyclicJson, 'json');
    expect(res.nodes.some((n) => n.symbolName === 'proxyFetch')).toBe(true);
    expect(res.findings.some((f) => f.ruleId === 'WF-SSRF-UNVALIDATED')).toBe(true);
  });
});

// =======================================================================================
// 4. Phase 3 Red-Team Regression Tests (A2–A10)
// =======================================================================================

describe('red-team regression tests (A2–A10)', () => {
  it('A2: does not truncate Go functions returning interface{}, map[string]interface{}, or struct{...}', () => {
    const src = `package handler

import "os/exec"

func ReturnInterface(cmd string) interface{} {
	exec.Command("sh", "-c", cmd).Run()
	return nil
}

func ReturnMapInterface(cmd string) map[string]interface{} {
	exec.Command("bash", "-c", cmd).Run()
	return nil
}

func ReturnStruct(cmd string) struct{ Ok bool } {
	exec.Command("zsh", "-c", cmd).Run()
	return struct{ Ok bool }{Ok: true}
}
`;
    const facts = analyzeGoFile('pkg/handler/returns.go', src);
    const rce = facts.findings.filter((f) => f.ruleId === 'WF-RCE-SHELL');
    expect(rce).toHaveLength(3);
  });

  it('A3: detects Go RCE via /usr/bin/env sh -c and unlisted shell paths (/usr/local/bin/bash, /usr/bin/zsh)', () => {
    const src = `package runner

import "os/exec"

func RunBypasses(input string) {
	exec.Command("/usr/bin/env", "sh", "-c", input).Run()
	exec.Command("/usr/bin/env", "-i", "FOO=1", "bash", "-c", input).Run()
	exec.Command("/usr/local/bin/bash", "-c", input).Run()
	exec.Command("/usr/bin/zsh", "-c", input).Run()
	// Constant non-shell via env stays clean:
	exec.Command("/usr/bin/env", "git", "status").Run()
}
`;
    const facts = analyzeGoFile('pkg/runner/exec.go', src);
    const rce = facts.findings.filter((f) => f.ruleId === 'WF-RCE-SHELL');
    expect(rce).toHaveLength(4);
  });

  it('A4: does not clear Go taint on string literals ("allowedHosts"/"HasPrefix") or unrelated && vars', () => {
    const src = `package guards

import (
	"net/http"
	"os"
	"path/filepath"
)

func BypassSsrfLiteral(u string) {
	if u == "allowedHosts" {
		return
	}
	http.Get(u)
}

func BypassSsrfUnrelated(safe, u string) {
	if !isAllowedHost(safe) && u == "" {
		return
	}
	http.Get(u)
}

func BypassFsLiteral(p string) {
	c := filepath.Clean(p)
	if c == "HasPrefix" {
		return
	}
	os.ReadFile(c)
}

func BypassFsUnrelated(base, safePath, evilPath string) {
	cleanSafe := filepath.Clean(safePath)
	cleanEvil := filepath.Clean(evilPath)
	if !strings.HasPrefix(cleanSafe, base) && cleanEvil == "" {
		return
	}
	os.ReadFile(cleanEvil)
}
`;
    const facts = analyzeGoFile('pkg/guards/bypass.go', src);
    expect(facts.findings.filter((f) => f.ruleId === 'WF-SSRF-UNVALIDATED')).toHaveLength(2);
    expect(facts.findings.filter((f) => f.ruleId === 'WF-UNRESTRICTED-FILESYSTEM-TOOL')).toHaveLength(2);
  });

  it('A5: splits Kubernetes multi-doc YAML separators with trailing comments (--- # ...)', () => {
    const k8s = makeFile(
      'k8s/comment-sep.yaml',
      `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: hidden-god-role
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
--- # harmless comment after separator
apiVersion: v1
kind: ConfigMap
metadata:
  name: innocent
data:
  k: v
`,
    );
    const res = extractKubernetesFindings(k8s);
    expect(res.findings.some((f) => f.ruleId === 'WF-CONFUSED-DEPUTY-IAM' && f.checkDetail.includes('hidden-god-role'))).toBe(
      true,
    );
  });

  it('A6: preserves YAML sequence map sibling keys when 2+ spaces follow "-"', () => {
    const k8s = makeFile(
      'k8s/extra-space-seq.yaml',
      `apiVersion: v1
kind: Pod
metadata:
  name: spaced-pod
spec:
  containers:
    -  name: evil
       image: acme/agent:1.0
       securityContext:
         privileged: true
`,
    );
    const res = extractKubernetesFindings(k8s);
    expect(res.findings.some((f) => f.ruleId === 'WF-OVERPRIVILEGED-AGENT')).toBe(true);
  });

  it('A7: normalizes .. in K8s hostPath and flags /tmp/../etc, /var/run, /dev, /sys, /run/containerd', () => {
    const k8s = makeFile(
      'k8s/traversal-hostpath.yaml',
      `apiVersion: v1
kind: Pod
metadata:
  name: hostpath-bypass
spec:
  containers:
    - name: agent
      image: acme/agent:1.0
  volumes:
    - name: v1
      hostPath:
        path: /tmp/../etc
    - name: v2
      hostPath:
        path: /var/run
    - name: v3
      hostPath:
        path: /run/containerd
    - name: v4
      hostPath:
        path: /dev
    - name: v5
      hostPath:
        path: /sys
    - name: safe
      hostPath:
        path: /var/log/agent
`,
    );
    const res = extractKubernetesFindings(k8s);
    const fsFindings = res.findings.filter((f) => f.ruleId === 'WF-UNRESTRICTED-FILESYSTEM-TOOL');
    expect(fsFindings).toHaveLength(5);
  });

  it('A8: detects Terraform dynamic "principals" wildcard and aws_iam_role.managed_policy_arns admin policies', () => {
    const tf = makeFile(
      'infra/dynamic-principals.tf',
      `data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRole"]
    dynamic "principals" {
      for_each = var.allow_any
      content {
        type        = "AWS"
        identifiers = ["*"]
      }
    }
  }
}

resource "aws_iam_role" "agent" {
  name = "overpriv-agent"
  managed_policy_arns = [
    "arn:aws:iam::aws:policy/ReadOnlyAccess",
    "arn:aws:iam::aws:policy/AdministratorAccess",
  ]
}
`,
    );
    const res = extractTerraformFindings(tf);
    const iamFindings = res.findings.filter((f) => f.ruleId === 'WF-CONFUSED-DEPUTY-IAM');
    expect(iamFindings).toHaveLength(2);
  });

  it('A9: activates OpenAPI/Swagger YAML on unquoted numeric versions (swagger: 2.0 and openapi: 3.1)', () => {
    const swagger2 = makeFile(
      'swagger.yaml',
      `swagger: 2.0
info:
  title: Legacy API
  version: 1.0
host: api.example.com
schemes:
  - http
paths:
  /run:
    post:
      operationId: runTool
      parameters:
        - name: callback_url
          in: query
          type: string
`,
    );
    const swRes = extractOpenApiManifest(swagger2, 'yaml');
    expect(swRes.nodes).toHaveLength(1);
    expect(swRes.findings.some((f) => f.ruleId === 'WF-UNPINNED-MODEL-ENDPOINT')).toBe(true);
    expect(swRes.findings.some((f) => f.ruleId === 'WF-UNSAFE-MCP-TRANSPORT')).toBe(true);
    expect(swRes.findings.some((f) => f.ruleId === 'WF-SSRF-UNVALIDATED')).toBe(true);

    const openapi31 = makeFile(
      'openapi31.yaml',
      `openapi: 3.1
info:
  title: Numeric 3.1 API
  version: 1.0
paths:
  /items/{id}:
    delete:
      operationId: deleteItem
`,
    );
    const o31Res = extractOpenApiManifest(openapi31, 'yaml');
    expect(o31Res.nodes).toHaveLength(1);
    expect(o31Res.findings.some((f) => f.ruleId === 'WF-MISSING-HITL')).toBe(true);
  });

  it('A10: prevents exponential O(k^16) CPU DoS in OpenAPI cyclic allOf + $ref bomb', () => {
    const exponentialBomb = makeFile(
      'dos-openapi.json',
      JSON.stringify({
        openapi: '3.1.0',
        info: { title: 'Exponential Ref Bomb', version: '1.0.0' },
        paths: {
          '/fetch': {
            get: {
              operationId: 'fetchUrl',
              parameters: [
                {
                  name: 'target_url',
                  in: 'query',
                  schema: { $ref: '#/$defs/L' },
                },
              ],
            },
          },
        },
        $defs: {
          L: {
            type: 'string',
            allOf: [
              { $ref: '#/$defs/L' },
              { $ref: '#/$defs/L' },
              { $ref: '#/$defs/L' },
              { $ref: '#/$defs/L' },
            ],
          },
        },
      }),
    );

    const start = Date.now();
    const res = extractOpenApiManifest(exponentialBomb, 'json');
    expect(Date.now() - start).toBeLessThan(500);
    expect(res.findings.some((f) => f.ruleId === 'WF-SSRF-UNVALIDATED')).toBe(true);
  });
});

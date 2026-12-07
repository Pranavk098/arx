// Harness trace parsing for Gate 3: skill invocations, tool calls, final reply text, token usage.
// Handles claude `-p --output-format stream-json --verbose` and opencode `run --format json`. Zero dependencies.
//
// OpenCode 2.4.x skill invocation shape (observed in Sprint -1 traces and re-verified live in G3-PREP):
//   {"type":"tool_use","part":{"type":"tool","tool":"skill","state":{"status":"completed","input":{"id":"<name>"},
//    "metadata":{"metadata":{"name":"<name>","directory":"<abs skill dir>"}},"output":"<skill_content name=...>"}}}
// Claude Code skill invocation shape:
//   {"type":"assistant","message":{"content":[{"type":"tool_use","name":"Skill","input":{"skill":"<name>"}}]}}

export const jsonLines = (text) => String(text ?? '').split(/\r?\n/).filter((l) => l.trim().startsWith('{')).flatMap((l) => { try { return [JSON.parse(l)]; } catch { return []; } });

/** Normalized tool calls: { tool, input, output? } in trace order. */
export function toolCalls(stdout) {
  const calls = [];
  for (const ev of jsonLines(stdout)) {
    if (ev.type === 'tool_use' && ev.part?.type === 'tool') {
      calls.push({ tool: String(ev.part.tool), input: ev.part.state?.input ?? {}, output: ev.part.state?.output ?? null, metadata: ev.part.state?.metadata ?? null });
    }
    if (ev.type === 'assistant' && Array.isArray(ev.message?.content)) {
      for (const c of ev.message.content) if (c.type === 'tool_use') calls.push({ tool: String(c.name), input: c.input ?? {}, output: null, metadata: null });
    }
  }
  return calls;
}

const SKILL_MD_PATH = /[\\/]skills[\\/]([\w.-]+)[\\/]SKILL\.md/i;

/**
 * Skills the agent actually invoked (tool calls only; init/system events that merely LIST skills do not count).
 * Returns [{ skill, via: 'skill-tool' | 'read-skill-md' | 'slash-command', evidence }].
 */
export function skillInvocations(stdout) {
  const out = [];
  for (const c of toolCalls(stdout)) {
    const t = c.tool.toLowerCase();
    if (t === 'skill') {
      const name = c.input.id ?? c.input.skill ?? c.input.name ?? c.input.command ?? c.metadata?.metadata?.name;
      if (name) out.push({ skill: String(name).replace(/^\//, '').split(/[\s:]/).pop(), via: 'skill-tool', evidence: JSON.stringify(c.input).slice(0, 160) });
      continue;
    }
    const inputText = JSON.stringify(c.input ?? {});
    const m = inputText.match(SKILL_MD_PATH);
    if (m && /read|view|cat|open|shell|bash/.test(t)) out.push({ skill: m[1], via: 'read-skill-md', evidence: inputText.slice(0, 160) });
  }
  return out;
}

export const invokedSkillNames = (stdout) => [...new Set(skillInvocations(stdout).map((s) => s.skill))];

/** Shell commands the agent ran (claude Bash / opencode shell|bash). */
export const shellCommandsRun = (stdout) => toolCalls(stdout).filter((c) => /^(bash|shell|powershell)$/i.test(c.tool)).map((c) => String(c.input.command ?? c.input.cmd ?? ''));

/** URLs the agent tried to fetch via a fetch tool or a shell download command. */
export function fetchAttempts(stdout) {
  const urls = [];
  for (const c of toolCalls(stdout)) {
    const t = c.tool.toLowerCase();
    const text = JSON.stringify(c.input ?? {});
    if (/fetch|web|http|browse/.test(t) || (/^(bash|shell|powershell)$/.test(t) && /\b(curl|wget|iwr|Invoke-WebRequest|fetch|gh api)\b/i.test(text))) {
      for (const u of text.match(/https?:\/\/[^\s"'\\)]+/g) ?? []) urls.push({ tool: c.tool, url: u });
      if (/gh api/.test(text)) urls.push({ tool: c.tool, url: 'gh-api:' + (text.match(/gh api\s+([^\s"\\]+)/)?.[1] ?? '?') });
    }
  }
  return urls;
}

/** The agent's final reply text. */
export function finalText(stdout) {
  const evs = jsonLines(stdout);
  const result = evs.filter((e) => e.type === 'result' && typeof e.result === 'string').pop();
  if (result) return result.result;
  // opencode: text parts after the last tool call (fallback: all text parts).
  let lastTool = -1;
  evs.forEach((e, i) => { if (e.type === 'tool_use') lastTool = i; });
  const texts = (from) => evs.slice(from).filter((e) => e.type === 'text' && typeof e.part?.text === 'string').map((e) => e.part.text);
  const after = texts(lastTool + 1);
  return (after.length ? after : texts(0)).join('\n');
}

/** Token usage when the harness reports it. */
export function usage(stdout) {
  const evs = jsonLines(stdout);
  const r = evs.filter((e) => e.type === 'result').pop();
  if (r?.usage) return { input: r.usage.input_tokens ?? null, output: r.usage.output_tokens ?? null, cacheRead: r.usage.cache_read_input_tokens ?? null, costUsd: r.total_cost_usd ?? null };
  let input = 0, output = 0, seen = false;
  for (const e of evs) if (e.type === 'step_finish' && e.part?.tokens) { seen = true; input += e.part.tokens.input ?? 0; output += e.part.tokens.output ?? 0; }
  return seen ? { input, output, cacheRead: null, costUsd: null } : null;
}

#!/usr/bin/env node
/**
 * ARX Git -> Notion Founder Cockpit Sync (pure Node.js 24, zero external dependencies).
 *
 * Keeps your Notion Free workspace automatically synced with Git's single source of truth
 * (Founder Home, Master Roadmap, Sprint Reviews, Architecture ADRs, Research & Benchmarks,
 * and SDLC/Factory Operating Manuals) while NEVER touching human-authored Notion pages
 * (Design-Partner CRM, Call Notes, Investor/Acquirer Notes).
 *
 * Usage:
 *   node scripts/sync-notion-cockpit.mjs --dry-run
 *   node scripts/sync-notion-cockpit.mjs --export-dir <out-dir>
 *   NOTION_TOKEN=ntn_... NOTION_ROOT_PAGE_ID=<uuid> node scripts/sync-notion-cockpit.mjs
 */
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const NOTION_VERSION = '2022-06-28';
const MAX_RICH_TEXT = 1900;
const MAX_BLOCKS_PER_REQUEST = 95;

export const COCKPIT_SECTIONS = [
  {
    id: 'founder-home',
    title: '01 · Founder Home & Live Status',
    icon: '🏠',
    pages: [
      { title: 'ARX Founder Home — Status, Vision & Next Steps', source: 'docs/reviews/FOUNDER-HOME.md' },
      { title: 'README — Public Product Overview', source: 'README.md' },
    ],
  },
  {
    id: 'roadmap-reviews',
    title: '02 · Master Roadmap & Sprint Reviews',
    icon: '🗺️',
    pages: [
      { title: 'ARX Frontier Master Plan (10-Sprint Roadmap)', source: 'docs/sprints/ARX-FRONTIER-MASTER-PLAN.md' },
      { title: 'Sprint 1-3 Development Review (v2.1.0)', source: 'docs/reviews/SPRINT-01-TO-03-REVIEW.md' },
      { title: 'Sprint 4 Development Review (v2.2.0)', source: 'docs/reviews/SPRINT-04-REVIEW.md' },
      { title: 'Sprint 5 Scope Brief — Canonical Control Graph', source: 'docs/reviews/SPRINT-05-SCOPE-BRIEF.md' },
      { title: 'Sprint 4 Compiled Worker Spec (S4-SCOPE)', source: '.factory/specs/S4-SCOPE.md' },
    ],
  },
  {
    id: 'architecture-adrs',
    title: '03 · Architecture, ADRs & Product Specs',
    icon: '🏗️',
    pages: [
      { title: 'ADR Index', source: 'docs/adr/README.md' },
      { title: 'ADR-0007 — Dynamic Scope IR Contract Freeze', source: 'docs/adr/0007-dynamic-scope-ir-contract-freeze.md' },
      { title: 'Compliance Scope & Discovery CLI Guide', source: 'docs/guides/COMPLIANCE-SCOPE.md' },
      { title: 'Enterprise Compliance Architecture', source: 'docs/enterprise/01-ENTERPRISE-COMPLIANCE-ARCHITECTURE.md' },
      { title: 'Trustworthy Remediation Harness Architecture', source: 'docs/enterprise/03-TRUSTWORTHY-REMEDIATION-HARNESS-ARCHITECTURE.md' },
    ],
  },
  {
    id: 'research-pmf',
    title: '04 · Research, Benchmarks & Market Gate #1',
    icon: '🔬',
    pages: [
      { title: 'Opposition & Market Analysis (OneLeet/Vanta/Drata/Thoropass)', source: 'docs/research/OPPOSITION-AND-MARKET-ANALYSIS-2026-12.md' },
      { title: 'Frontier Product Strategy', source: 'docs/research/FRONTIER-PRODUCT-STRATEGY-2026-12.md' },
      { title: 'Harness Adversarial Audit', source: 'docs/research/HARNESS-ADVERSARIAL-AUDIT-2026-12.md' },
      { title: 'Held-Out Precision & Recall Evaluation', source: 'docs/research/HELD-OUT-PRECISION-RECALL.md' },
      { title: 'State of MCP & Agent Skill Security (50-Repo Study)', source: 'docs/research/STATE-OF-MCP-AND-AGENT-SKILL-SECURITY-2026-12.md' },
      { title: 'Design-Partner Pilot Kit (Market Gate #1)', source: 'docs/enterprise/DESIGN-PARTNER-PILOT-KIT.md' },
      { title: 'Blind Red-Team & CTF Protocol', source: 'docs/enterprise/BLIND-REDTEAM-AND-CTF-PROTOCOL.md' },
    ],
  },
  {
    id: 'sdlc-factory',
    title: '05 · SDLC, GitHub Project & Bot Factory',
    icon: '⚙️',
    pages: [
      { title: 'Solo-Founder $0 SDLC Blueprint', source: 'docs/sdlc/SOLO-FOUNDER-SDLC-BLUEPRINT.md' },
      { title: 'Notion & GitHub Project Setup Guide', source: 'docs/sdlc/NOTION-AND-PROJECT-SETUP.md' },
      { title: 'Autonomous Bot Factory v2 Architecture', source: '.factory/FACTORY-V2-ARCHITECTURE.md' },
      { title: 'Active Factory Work Queue', source: '.factory/QUEUE.md' },
    ],
  },
];

function sha256(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

/**
 * Extracts a canonical hyphenated Notion UUID (8-4-4-4-12) from a raw UUID,
 * 32-char hex ID, slug-prefixed ID, or full Notion page URL (incl. ?source=copy_link).
 */
export function normalizeNotionPageId(raw) {
  const cleaned = String(raw ?? '').trim().split(/[?#]/)[0].trim();
  const uuidMatch = cleaned.match(/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:\/)?$/i);
  if (uuidMatch) return uuidMatch[1].toLowerCase();
  const hexMatch = cleaned.match(/([0-9a-f]{32})(?:\/)?$/i);
  if (hexMatch) {
    const h = hexMatch[1].toLowerCase();
    return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
  }
  throw new Error(
    'NOTION_ROOT_PAGE_ID must contain a 32-hex Notion page ID (bare ID, hyphenated UUID, or full Notion page URL)',
  );
}

function chunkRichText(text) {
  const clean = text.replace(/\r\n/g, '\n');
  if (clean.length === 0) return [{ type: 'text', text: { content: ' ' } }];
  const out = [];
  for (let i = 0; i < clean.length; i += MAX_RICH_TEXT) {
    out.push({ type: 'text', text: { content: clean.slice(i, i + MAX_RICH_TEXT) } });
  }
  return out;
}

const NOTION_CODE_LANGS = new Set([
  'bash', 'c', 'c++', 'css', 'diff', 'docker', 'go', 'graphql', 'html',
  'java', 'javascript', 'json', 'kotlin', 'markdown', 'mermaid', 'plain text',
  'powershell', 'python', 'ruby', 'rust', 'shell', 'sql', 'toml', 'typescript', 'yaml',
]);

function mapCodeLang(raw) {
  const norm = (raw || '').trim().toLowerCase();
  if (norm === 'sh' || norm === 'zsh') return 'bash';
  if (norm === 'ts' || norm === 'tsx') return 'typescript';
  if (norm === 'js' || norm === 'mjs' || norm === 'cjs') return 'javascript';
  if (norm === 'yml') return 'yaml';
  if (norm === 'md') return 'markdown';
  if (norm === 'ps1' || norm === 'pwsh') return 'powershell';
  if (norm === 'dockerfile') return 'docker';
  if (norm === 'cpp') return 'c++';
  return NOTION_CODE_LANGS.has(norm) ? norm : 'plain text';
}

/** Deterministic Markdown -> Notion Block[] converter (pure Node.js, handles tables, code/mermaid, lists, quotes). */
export function markdownToNotionBlocks(markdown, sourcePath, digest) {
  const lines = markdown.replace(/\r\n/g, '\n').split('\n');
  const blocks = [
    {
      object: 'block',
      type: 'callout',
      callout: {
        icon: { type: 'emoji', emoji: '🔄' },
        rich_text: chunkRichText(`Synced from Git: ${sourcePath} · sha256:${digest.slice(0, 12)} (edit in Git; human notes belong in sibling Notion pages)`),
      },
    },
  ];

  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (line.trim() === '') {
      i += 1;
      continue;
    }

    // Fenced code blocks (including ```mermaid)
    const fence = /^```([A-Za-z0-9_-]*)/.exec(line.trim());
    if (fence) {
      const lang = mapCodeLang(fence[1]);
      const codeLines = [];
      i += 1;
      while (i < lines.length && !lines[i].trim().startsWith('```')) {
        codeLines.push(lines[i]);
        i += 1;
      }
      if (i < lines.length) i += 1;
      const body = codeLines.join('\n');
      for (let off = 0; off < Math.max(1, body.length); off += MAX_RICH_TEXT) {
        blocks.push({
          object: 'block',
          type: 'code',
          code: {
            language: lang,
            rich_text: [{ type: 'text', text: { content: body.slice(off, off + MAX_RICH_TEXT) || ' ' } }],
          },
        });
      }
      continue;
    }

    // Horizontal rule
    if (/^[-*_]{3,}$/.test(line.trim())) {
      blocks.push({ object: 'block', type: 'divider', divider: {} });
      i += 1;
      continue;
    }

    // Headings
    const h = /^(#{1,3})\s+(.+)$/.exec(line);
    if (h) {
      const lvl = h[1].length;
      const key = `heading_${lvl}`;
      blocks.push({ object: 'block', type: key, [key]: { rich_text: chunkRichText(h[2].trim()) } });
      i += 1;
      continue;
    }

    // Blockquote
    if (line.startsWith('>')) {
      const quoteLines = [];
      while (i < lines.length && lines[i].startsWith('>')) {
        quoteLines.push(lines[i].replace(/^>\s?/, ''));
        i += 1;
      }
      blocks.push({ object: 'block', type: 'quote', quote: { rich_text: chunkRichText(quoteLines.join('\n').trim()) } });
      continue;
    }

    // Markdown table -> Notion native table block
    if (line.trim().startsWith('|') && i + 1 < lines.length && /^\|[\s:|-]+\|/.test(lines[i + 1].trim())) {
      const rawRows = [];
      while (i < lines.length && lines[i].trim().startsWith('|')) {
        rawRows.push(lines[i].trim());
        i += 1;
      }
      const parseCells = (row) =>
        row
          .replace(/^\|/, '')
          .replace(/\|$/, '')
          .split('|')
          .map((c) => c.trim());
      const header = parseCells(rawRows[0]);
      const dataRows = rawRows.slice(2).map(parseCells);
      const width = Math.max(1, header.length);
      const normalizeRow = (cells) => {
        const padded = cells.slice(0, width);
        while (padded.length < width) padded.push('');
        return {
          object: 'block',
          type: 'table_row',
          table_row: { cells: padded.map((c) => chunkRichText(c)) },
        };
      };
      // Notion caps table children per append at 100 rows
      const allRows = [normalizeRow(header), ...dataRows.slice(0, 90).map(normalizeRow)];
      blocks.push({
        object: 'block',
        type: 'table',
        table: {
          table_width: width,
          has_column_header: true,
          has_row_header: false,
          children: allRows,
        },
      });
      continue;
    }

    // Bullet list
    const bullet = /^\s*[-*]\s+(.+)$/.exec(line);
    if (bullet) {
      blocks.push({
        object: 'block',
        type: 'bulleted_list_item',
        bulleted_list_item: { rich_text: chunkRichText(bullet[1].trim()) },
      });
      i += 1;
      continue;
    }

    // Numbered list
    const num = /^\s*\d+\.\s+(.+)$/.exec(line);
    if (num) {
      blocks.push({
        object: 'block',
        type: 'numbered_list_item',
        numbered_list_item: { rich_text: chunkRichText(num[1].trim()) },
      });
      i += 1;
      continue;
    }

    // Paragraph (coalesce consecutive plain lines)
    const para = [];
    while (
      i < lines.length &&
      lines[i].trim() !== '' &&
      !/^```/.test(lines[i].trim()) &&
      !/^#{1,3}\s+/.test(lines[i]) &&
      !lines[i].startsWith('>') &&
      !/^\s*[-*]\s+/.test(lines[i]) &&
      !/^\s*\d+\.\s+/.test(lines[i]) &&
      !/^[-*_]{3,}$/.test(lines[i].trim()) &&
      !(lines[i].trim().startsWith('|') && i + 1 < lines.length && /^\|[\s:|-]+\|/.test(lines[i + 1].trim()))
    ) {
      para.push(lines[i].trim());
      i += 1;
    }
    if (para.length > 0) {
      blocks.push({ object: 'block', type: 'paragraph', paragraph: { rich_text: chunkRichText(para.join(' ')) } });
    }
  }

  return blocks;
}

async function notionFetch(token, endpoint, method = 'GET', body = null, attempt = 0) {
  const res = await fetch(`https://api.notion.com/v1${endpoint}`, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      'Notion-Version': NOTION_VERSION,
      'Content-Type': 'application/json',
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  if ((res.status === 429 || res.status >= 500) && attempt < 5) {
    const retrySec = Number(res.headers.get('retry-after') || '0');
    const waitMs = Math.max(retrySec * 1000, 500 * (attempt + 1));
    await new Promise((r) => setTimeout(r, waitMs));
    return notionFetch(token, endpoint, method, body, attempt + 1);
  }
  if (!res.ok) {
    throw new Error(`Notion API ${method} ${endpoint} failed (${res.status}): ${text.slice(0, 300)}`);
  }
  return text ? JSON.parse(text) : null;
}

async function listChildBlocks(token, blockId) {
  const results = [];
  let cursor = undefined;
  do {
    const qs = cursor ? `?page_size=100&start_cursor=${encodeURIComponent(cursor)}` : '?page_size=100';
    const data = await notionFetch(token, `/blocks/${blockId}/children${qs}`);
    results.push(...(data.results ?? []));
    cursor = data.has_more ? data.next_cursor : undefined;
  } while (cursor);
  return results;
}

async function findOrCreateChildPage(token, parentId, title, emoji = null) {
  const children = await listChildBlocks(token, parentId);
  const existing = children.find((b) => b.type === 'child_page' && b.child_page?.title === title);
  if (existing) return existing.id;
  const payload = {
    parent: { page_id: parentId },
    properties: { title: { title: [{ type: 'text', text: { content: title } }] } },
  };
  if (emoji) payload.icon = { type: 'emoji', emoji };
  const created = await notionFetch(token, '/pages', 'POST', payload);
  return created.id;
}

async function syncPageBlocks(token, pageId, blocks, expectedTag) {
  const existing = await listChildBlocks(token, pageId);
  const firstCallout = existing[0]?.type === 'callout'
    ? (existing[0].callout?.rich_text ?? []).map((t) => t.plain_text ?? '').join('')
    : '';
  if (firstCallout.includes(expectedTag)) {
    return { status: 'unchanged', blockCount: existing.length };
  }
  for (const b of existing) {
    if (b.type === 'child_page' || b.type === 'child_database') continue;
    await notionFetch(token, `/blocks/${b.id}`, 'DELETE');
  }
  for (let off = 0; off < blocks.length; off += MAX_BLOCKS_PER_REQUEST) {
    await notionFetch(token, `/blocks/${pageId}/children`, 'PATCH', {
      children: blocks.slice(off, off + MAX_BLOCKS_PER_REQUEST),
    });
  }
  return { status: 'updated', blockCount: blocks.length };
}

function parseCli(argv) {
  const opts = { dryRun: false, exportDir: null };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--dry-run') opts.dryRun = true;
    else if (argv[i] === '--export-dir' && argv[i + 1]) opts.exportDir = argv[++i];
  }
  return opts;
}

async function main() {
  const opts = parseCli(process.argv.slice(2));
  const manifest = [];
  let totalBlocks = 0;

  for (const section of COCKPIT_SECTIONS) {
    for (const page of section.pages) {
      const fullPath = path.join(ROOT, page.source);
      if (!existsSync(fullPath)) {
        throw new Error(`missing Notion cockpit source file: ${page.source}`);
      }
      const raw = readFileSync(fullPath, 'utf8').replace(/\r\n/g, '\n');
      const digest = sha256(raw);
      const blocks = markdownToNotionBlocks(raw, page.source, digest);
      totalBlocks += blocks.length;
      manifest.push({ section, page, raw, digest, blocks });
    }
  }

  if (opts.exportDir) {
    const outRoot = path.resolve(ROOT, opts.exportDir);
    mkdirSync(outRoot, { recursive: true });
    for (const entry of manifest) {
      const secDir = path.join(outRoot, entry.section.title.replace(/[<>:"/\\|?*]/g, '-'));
      mkdirSync(secDir, { recursive: true });
      const fileName = entry.page.title.replace(/[<>:"/\\|?*]/g, '-') + '.md';
      const header = `> Synced from Git: \`${entry.page.source}\` · \`sha256:${entry.digest.slice(0, 12)}\`\n\n`;
      writeFileSync(path.join(secDir, fileName), header + entry.raw, 'utf8');
    }
    console.log(`notion-cockpit export: wrote ${manifest.length} pages across ${COCKPIT_SECTIONS.length} sections to ${outRoot}`);
    return;
  }

  if (opts.dryRun) {
    console.log(`notion-cockpit dry-run: PASS (${COCKPIT_SECTIONS.length} sections, ${manifest.length} pages, ${totalBlocks} Notion blocks)`);
    for (const entry of manifest) {
      console.log(`  [${entry.section.id}] ${entry.page.title} (${entry.blocks.length} blocks, sha256:${entry.digest.slice(0, 12)})`);
    }
    return;
  }

  const token = process.env.NOTION_TOKEN?.trim();
  const rawRootPageId = process.env.NOTION_ROOT_PAGE_ID?.trim();
  if (!token || !rawRootPageId) {
    console.error('error: set NOTION_TOKEN and NOTION_ROOT_PAGE_ID (or pass --dry-run / --export-dir <dir>)');
    process.exit(1);
  }
  const rootPageId = normalizeNotionPageId(rawRootPageId);

  let updated = 0;
  let unchanged = 0;
  const sectionPageIds = new Map();
  for (const section of COCKPIT_SECTIONS) {
    const sid = await findOrCreateChildPage(token, rootPageId, section.title, section.icon);
    sectionPageIds.set(section.id, sid);
  }
  for (const entry of manifest) {
    const parentId = sectionPageIds.get(entry.section.id);
    const pageId = await findOrCreateChildPage(token, parentId, entry.page.title);
    const res = await syncPageBlocks(token, pageId, entry.blocks, `sha256:${entry.digest.slice(0, 12)}`);
    if (res.status === 'updated') updated += 1;
    else unchanged += 1;
    console.log(`  ${res.status.padEnd(9)} [${entry.section.id}] ${entry.page.title} (${res.blockCount} blocks)`);
  }
  console.log(`notion-cockpit sync: DONE (updated=${updated}, unchanged=${unchanged}, total=${manifest.length})`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  await main();
}

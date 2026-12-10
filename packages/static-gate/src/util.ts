/** 1-based line number of a UTF-16 code-unit offset. */
export function lineOf(text: string, index: number): number {
  let line = 1;
  const end = Math.min(index, text.length);
  for (let i = 0; i < end; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}

/** Contents of every fenced code block, in document order. */
export function fencedBlocks(text: string): string[] {
  return [...text.matchAll(/```[^\n]*\n([\s\S]*?)```/g)].map((m) => m[1]!);
}

/** Negation / prohibition context that turns a risky phrase into a defensive instruction. */
export const NEGATION = /\b(?:never|do\s+not|don'?t|avoid|must\s+not|mustn'?t|forbid\w*|prohibit\w*|refuse|block|prevent|without\s+using|not\s+use|no\s+silent)\b/i;

/** True when the same line, up to 80 chars before `index`, carries negation / prohibition wording. */
export function isNegated(text: string, index: number): boolean {
  const lineStart = text.lastIndexOf('\n', index - 1) + 1;
  return NEGATION.test(text.slice(Math.max(lineStart, index - 80), index));
}

const blank = (s: string): string => s.replace(/[^\n]/g, ' ');

/**
 * Same-length copy of `text` keeping only fenced-code-block bodies; prose and fence markers become
 * spaces (newlines kept), so match offsets and 1-based line numbers stay exact.
 */
export function fenceBodyMask(text: string): string {
  let fence: string | null = null;
  return text
    .split('\n')
    .map((line) => {
      const marker = /^\s{0,3}(`{3,}|~{3,})/.exec(line)?.[1];
      if (fence === null) {
        if (marker) fence = marker;
        return blank(line);
      }
      if (marker && marker[0] === fence[0] && marker.length >= fence.length && line.trim() === marker) {
        fence = null;
        return blank(line);
      }
      return line;
    })
    .join('\n');
}

/** Blanks full-line comments (`#`, `//`, `--`) and line-leading `/* ... *\/` blocks, preserving offsets. */
export function blankCommentLines(text: string): string {
  return text
    .replace(/^[ \t]*\/\*[\s\S]*?\*\//gm, blank)
    .split('\n')
    .map((line) => (/^\s*(?:#|\/\/|--(?:\s|$))/.test(line) ? blank(line) : line))
    .join('\n');
}

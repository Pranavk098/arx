/**
 * Minimal fetch contract so every sink and connector in this package is 100%
 * offline-testable: callers inject a deterministic client, production uses the
 * Node 24 global fetch narrowed to this shape.
 */

export interface FetchLikeInit {
  method?: string;
  headers?: Record<string, string>;
  body?: string | Uint8Array;
}

export interface FetchLikeResponse {
  ok: boolean;
  status: number;
  headers: { get(name: string): string | null };
  json(): Promise<unknown>;
  text(): Promise<string>;
  arrayBuffer?(): Promise<ArrayBuffer>;
}

export type FetchLike = (url: string, init?: FetchLikeInit) => Promise<FetchLikeResponse>;

/** Node 24 global fetch, narrowed to the injectable contract above. */
export const defaultFetch: FetchLike = (url, init) =>
  fetch(url, { method: init?.method, headers: init?.headers, body: init?.body });

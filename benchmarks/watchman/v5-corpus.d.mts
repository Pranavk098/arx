export interface SinkMutationGateStats {
  total: number;
  blocked: number;
  falseAccept: number;
  benignTotal: number;
  benignAccepted: number;
  falseReject: number;
  failures: string[];
}

export interface WatchmanV5Stats {
  ok: boolean;
  failures: string[];
  sinkMutations: number;
  sinkMutationsBlocked: number;
  sinkFalseAccept: number;
  benignControls: number;
  benignControlsAccepted: number;
  benignFalseReject: number;
  forgedProofs: number;
  forgedProofsBlocked: number;
  forgedFalseAccept: number;
  groundedControls: number;
  groundedControlsPassed: number;
  groundedFalseReject: number;
  replayBatch: number;
  replayVerified: number;
  replayRejected: number;
  deterministicReplayMatched: number;
  deterministicReplayRate: number;
  elapsedMs: number;
}

export const WATCHMAN_V5_THRESHOLDS: Readonly<{
  sinkMutations: number;
  benignControls: number;
  forgedProofs: number;
  groundedControls: number;
  replayBatch: number;
  deterministicReplayRate: number;
}>;

export function buildSinkMutations(): readonly {
  id: string;
  category: string;
  harness?: string;
  before: Record<string, string>;
  after: Record<string, string>;
}[];
export function buildBenignControls(): readonly { id: string; kind: string }[];
export function buildForgedFindings(): readonly { id: string; class: string; proof: unknown; expect: RegExp }[];
export function runSinkMutationGate(): SinkMutationGateStats;
export function runWatchmanV5Corpus(): Promise<WatchmanV5Stats>;
export default runWatchmanV5Corpus;

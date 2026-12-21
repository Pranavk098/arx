export interface SinkMutationGateStats {
  total: number;
  structuralShapes: number;
  blocked: number;
  falseAccept: number;
  templateTwins: number;
  templateTwinsAccepted: number;
  twinFalseReject: number;
  benignTotal: number;
  benignAccepted: number;
  falseReject: number;
  failures: string[];
}

export interface WatchmanV5Stats {
  ok: boolean;
  failures: string[];
  sinkMutations: number;
  structuralShapes: number;
  sinkMutationsBlocked: number;
  sinkFalseAccept: number;
  templateTwins: number;
  templateTwinsAccepted: number;
  templateTwinFalseReject: number;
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
  structuralShapes: number;
  benignControls: number;
  forgedProofs: number;
  groundedControls: number;
  replayBatch: number;
  deterministicReplayRate: number;
}>;

export interface SinkMutation {
  id: string;
  category: string;
  harness?: string;
  before: Record<string, string>;
  after: Record<string, string>;
  expect: RegExp;
  twin: { before: Record<string, string>; after: Record<string, string> };
  shape?: string;
}

export function mutationStructuralShape(mutation: { before: Record<string, string>; after: Record<string, string> }): string;
export function buildSinkMutations(): readonly SinkMutation[];
export function buildBenignControls(): readonly { id: string; kind: string }[];
export function buildForgedFindings(): readonly { id: string; class: string; proof: unknown; expect: RegExp }[];
export function runSinkMutationGate(): SinkMutationGateStats;
export function runWatchmanV5Corpus(): Promise<WatchmanV5Stats>;
export default runWatchmanV5Corpus;

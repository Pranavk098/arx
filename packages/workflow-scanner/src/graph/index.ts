export * from './types.js';
export { buildWorkflowGraph, type BuildWorkflowGraphOptions } from './builder.js';
export { traceCrossFileTaint, MAX_DEPTH as CROSS_FILE_TAINT_MAX_DEPTH } from './taint-cross-file.js';

export type IngestErrorCode =
  | 'NOT_A_DIRECTORY'
  | 'MISSING_SKILL_MD'
  | 'SKILL_MD_NOT_TEXT'
  | 'SYMLINK_UNSUPPORTED'
  | 'FRONTMATTER_UNTERMINATED'
  | 'FRONTMATTER_YAML_INVALID'
  | 'FRONTMATTER_NOT_MAPPING'
  | 'FRONTMATTER_INVALID_FIELD';

/** Typed, fail-closed ingestion error. */
export class IngestError extends Error {
  override readonly name = 'IngestError';
  constructor(
    readonly code: IngestErrorCode,
    message: string,
    readonly filePath?: string,
  ) {
    super(message);
  }
}

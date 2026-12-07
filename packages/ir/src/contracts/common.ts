import { z } from 'zod';

export const Sha256HexSchema = z.string().regex(/^[a-f0-9]{64}$/, 'expected lowercase hex sha256');
export const GitShaSchema = z.string().regex(/^[a-f0-9]{40}$/, 'expected 40-char lowercase git commit sha');
export const SemverSchema = z.string().regex(/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/, 'expected semver');
export const SlugSchema = z.string().regex(/^[a-z0-9][a-z0-9._-]*$/, 'expected lowercase slug');
export const IsoDateTimeSchema = z.iso.datetime({ offset: true });
export const ProbabilitySchema = z.number().min(0).max(1);
export const CountSchema = z.number().int().nonnegative();

export type JsonValue = string | number | boolean | null | JsonValue[] | { [key: string]: JsonValue };

export const JsonValueSchema: z.ZodType<JsonValue> = z.lazy(() =>
  z.union([
    z.string(),
    z.number().refine(Number.isFinite, 'expected finite number'),
    z.boolean(),
    z.null(),
    z.array(JsonValueSchema),
    z.record(z.string(), JsonValueSchema),
  ]),
);

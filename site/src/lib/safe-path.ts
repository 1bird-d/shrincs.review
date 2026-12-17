// Build-time path-segment & baseline-ID allowlist helpers (SEC-39, T-25).
// Prevents untrusted record IDs, snapshot fields, or baseline names from escaping
// their intended route directory or CONTENT_ROOT/baseline/ during static generation.

const SAFE_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
const SAFE_LABEL_SEGMENT_RE = /^[A-Za-z0-9](?:[A-Za-z0-9._ -]*[A-Za-z0-9._-])?$/;
const SAFE_BASELINE_RE = /^[A-Za-z0-9_-]+$/;

/** True when `value` is a safe single URL/filesystem path segment (no `/`, `\`, `..`, `%`, NUL, or leading dots). */
export function isSafeSegment(value: unknown): value is string {
  return typeof value === "string" && SAFE_SEGMENT_RE.test(value) && !value.includes("..");
}

/** Asserts `value` is a safe single path segment; throws with context otherwise. */
export function assertSafeSegment(value: string, ctx: string): string {
  if (!isSafeSegment(value)) {
    throw new Error(`Unsafe path segment in ${ctx}: ${JSON.stringify(value)}`);
  }
  return value;
}

/**
 * True when `value` is a safe single path segment that may contain internal ASCII spaces
 * (used for display-label facets such as model company names like "Moonshot AI" or "Zhipu AI").
 */
export function isSafeLabelSegment(value: unknown): value is string {
  return typeof value === "string" && SAFE_LABEL_SEGMENT_RE.test(value) && !value.includes("..");
}

/** Asserts `value` is a safe single label path segment; throws with context otherwise. */
export function assertSafeLabelSegment(value: string, ctx: string): string {
  if (!isSafeLabelSegment(value)) {
    throw new Error(`Unsafe label path segment in ${ctx}: ${JSON.stringify(value)}`);
  }
  return value;
}

/** True when `value` is a valid baseline directory name (e.g. `R0`, `R4`). */
export function isSafeBaseline(value: unknown): value is string {
  return typeof value === "string" && SAFE_BASELINE_RE.test(value) && !value.includes("..");
}

/** Asserts `value` is a valid baseline directory name before joining under `CONTENT_ROOT/baseline/`. */
export function assertSafeBaseline(value: string, ctx: string): string {
  if (!isSafeBaseline(value)) {
    throw new Error(`Unsafe baseline identifier in ${ctx}: ${JSON.stringify(value)}`);
  }
  return value;
}

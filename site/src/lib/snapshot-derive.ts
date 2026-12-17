// Optional DeriveContext lookups read from the API snapshot when present.
// Kept pure (no top-level I/O) so unit tests exercise them in O(1) milliseconds.
import type { DeriveContext } from "@shrincs/checker";

export interface SnapshotDeriveExtras {
  human_confirmations?: unknown;
  human_confirmed?: unknown;
  not_counted?: unknown;
  not_counted_reviews?: unknown;
  echo_reviews?: unknown;
  echo_review?: unknown;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function firstOwn(obj: Record<string, unknown>, keys: readonly string[]): { present: boolean; value: unknown } {
  for (const key of keys) {
    if (Object.hasOwn(obj, key) && obj[key] !== undefined) {
      return { present: true, value: obj[key] };
    }
  }
  return { present: false, value: undefined };
}

/**
 * `DeriveContext.humanConfirmed` from an API snapshot.
 * Returns `undefined` when the snapshot does not carry browser confirmation data yet (legacy fallback).
 * When present (even empty), verifies that `(reviewId, reviewer)` matches an API-recorded confirmation so
 * untrusted front-matter `human_confirmed: true` cannot self-certify as human expert review.
 */
export function humanConfirmedFromSnapshot(snapshot: SnapshotDeriveExtras): DeriveContext["humanConfirmed"] {
  const { present, value } = firstOwn(snapshot as Record<string, unknown>, ["human_confirmations", "human_confirmed"]);
  if (!present) return undefined;
  const byReview = new Map<string, number>();
  if (Array.isArray(value)) {
    for (const item of value) {
      if (!isPlainObject(item)) continue;
      const review = item.review;
      const person = item.person;
      if (typeof review === "string" && review.length > 0 && typeof person === "number" && Number.isInteger(person) && person > 0) {
        byReview.set(review, person);
      }
    }
    return (reviewId, reviewer) => byReview.get(reviewId) === reviewer;
  }
  if (isPlainObject(value)) {
    for (const review of Object.keys(value)) {
      const person = value[review];
      if (review.length > 0 && typeof person === "number" && Number.isInteger(person) && person > 0) {
        byReview.set(review, person);
      }
    }
    return (reviewId, reviewer) => byReview.get(reviewId) === reviewer;
  }
  return undefined;
}

/**
 * `DeriveContext.notCounted` from an API snapshot (e.g. linked-account or ring exclusions).
 * Returns `undefined` when absent from older snapshots.
 */
export function notCountedFromSnapshot(snapshot: SnapshotDeriveExtras): DeriveContext["notCounted"] {
  const { present, value } = firstOwn(snapshot as Record<string, unknown>, ["not_counted", "not_counted_reviews"]);
  if (!present) return undefined;
  const reasons = new Map<string, string>();
  if (Array.isArray(value)) {
    for (const item of value) {
      if (!isPlainObject(item)) continue;
      const review = item.review;
      const reason = item.reason;
      if (typeof review === "string" && review.length > 0 && typeof reason === "string" && reason.length > 0) {
        reasons.set(review, reason);
      }
    }
    return (reviewId) => reasons.get(reviewId);
  }
  if (isPlainObject(value)) {
    for (const review of Object.keys(value)) {
      const reason = value[review];
      if (review.length > 0 && typeof reason === "string" && reason.length > 0) {
        reasons.set(review, reason);
      }
    }
    return (reviewId) => reasons.get(reviewId);
  }
  return undefined;
}

/**
 * `DeriveContext.echoReview` from an API snapshot (`hygiene:echo-review` flagged reviews).
 * Returns `undefined` when absent from older snapshots.
 */
export function echoReviewFromSnapshot(snapshot: SnapshotDeriveExtras): DeriveContext["echoReview"] {
  const { present, value } = firstOwn(snapshot as Record<string, unknown>, ["echo_reviews", "echo_review"]);
  if (!present) return undefined;
  const flagged = new Set<string>();
  if (Array.isArray(value)) {
    for (const item of value) {
      if (typeof item === "string" && item.length > 0) flagged.add(item);
    }
    return (reviewId) => flagged.has(reviewId);
  }
  if (isPlainObject(value)) {
    for (const review of Object.keys(value)) {
      if (review.length > 0 && value[review] === true) flagged.add(review);
    }
    return (reviewId) => flagged.has(reviewId);
  }
  return undefined;
}

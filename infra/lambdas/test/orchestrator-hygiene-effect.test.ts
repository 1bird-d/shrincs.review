// Effect-level tests for orchestrator/adapters.ts and hygiene/main.ts:
// direct *Effect dispatch (no tryPromise -> runPromise round-trips), Deferred single-flight & leader
// interruption handoff, TestClock timeouts & AbortSignal cleanup, scoped HeadTrees cleanup on
// interruption, spy/fake compatibility, exact error identity, and zero secret leakage.
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as Cause from "effect/Cause";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Fiber from "effect/Fiber";
import { TestClock } from "effect/testing";
import { afterEach, describe, expect, it, vi } from "vitest";
import { verifyInternal } from "../../../checker/src/internal-hmac.ts";
import { HeadTrees, TrustedConfigLoader } from "../hygiene/adapters.ts";
import { configFromEnv, makeHygieneHandlerEffect } from "../hygiene/main.ts";
import { TRAIN_VERDICT_KIND } from "../hygiene/train-verdict.ts";
import { BrokerTokenSource, StaticTokenSource } from "../lib/broker-client.ts";
import { FakeInvoker, fakeFetch, jsonResponse, StaticSecrets, type FakeRequest } from "../lib/fakes.ts";
import { GitHubClient } from "../lib/github.ts";
import { HttpAttemptTimeout } from "../lib/http-attempt.ts";
import { TaskApiClient } from "../lib/task-api.ts";
import { GithubAdapter, TaskApiAdapter } from "../orchestrator/adapters.ts";
import type { PrExec } from "../orchestrator/executor.ts";
import type { NormalizedEvent } from "../webhook-ingest/core.ts";

const ROOT = new URL("../../..", import.meta.url).pathname;
const REPO = "shrincsnet/shrincs.review";
const API = "https://staging.shrincs.test";
const GH = "https://api.github.test";
const SECRET = "super-secret-hmac-key-never-log";
const BEARER = "orch-secret-bearer-token-never-log";
const T0 = Date.parse("2026-12-14T12:00:00.000Z");

const scratchDirs: string[] = [];
function makeScratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "orch-hyg-effect-"));
  scratchDirs.push(dir);
  return dir;
}

afterEach(() => {
  vi.restoreAllMocks();
  while (scratchDirs.length) {
    rmSync(scratchDirs.pop()!, { recursive: true, force: true });
  }
});

function runWithTestClock<A, E>(effect: Effect.Effect<A, E>) {
  return Effect.runPromise(effect.pipe(Effect.provide(TestClock.layer())));
}

function makeClients(fetch: ReturnType<typeof fakeFetch>) {
  const invoker = new FakeInvoker({
    "broker-orchestrator": () => ({
      token: "ghs_orch_secret_token",
      expires_at: new Date(Date.now() + 3_600_000).toISOString(),
      permissions: {},
    }),
  });
  const tokens = new BrokerTokenSource(invoker, "broker-orchestrator");
  const gh = new GitHubClient({ tokens, repo: REPO, fetch, budget: 50, sleep: async () => {} });
  const api = new TaskApiClient({ base: API, secret: async () => SECRET, fetch, sleep: async () => {} });
  return { invoker, tokens, gh, api };
}

describe("TaskApiAdapter (*Effect + TestClock)", () => {
  it("dispatches directly to TaskApiClient.*Effect and GitHubClient.graphqlEffect without Promise round-trips", async () => {
    const f = fakeFetch(
      (r) => (r.url.pathname === "/api/v1/status" ? jsonResponse({ pauses: [{ scope: "orchestrator" }] }) : undefined),
      (r) => (r.url.pathname === "/internal/leases/reassignable" ? jsonResponse({
        leases: [{ id: "LSE-000010", task: "TASK-000001", slot: 0, state: "expired", reassigned: false, release_reason: null }],
        next_after: null,
      }) : undefined),
      (r) => (r.url.pathname === "/api/v1/tasks" ? jsonResponse({
        tasks: [{ id: "TASK-000001", kind: "area-review", priority: 5, slots: 3, active: 1, fulfilled: 0 }],
      }) : undefined),
      (r) => (r.url.pathname === "/api/v1/queue" ? jsonResponse({
        kinds: [{ kind: "finding-review", open_slots: 3 }, { kind: "area-review", open_slots: 9 }],
      }) : undefined),
      (r) => (r.url.pathname === "/graphql" ? jsonResponse({
        data: {
          repository: {
            pullRequests: {
              nodes: [
                { number: 12, title: "FND-000012 sec: claim", body: "body", author: { databaseId: 7 }, headRefName: "t/TASK-000001/1/FND-000012", labels: { nodes: [{ name: "state:intake" }] } },
              ],
              pageInfo: { hasNextPage: false, endCursor: null },
            },
          },
        },
      }) : undefined),
      (r) => (r.url.pathname === "/internal/orchestrator/credential" ? jsonResponse({ access_token: BEARER, expires_at: "x", session_id: "s" }) : undefined),
      (r) => (r.url.pathname === "/api/v1/admin/leases/LSE-000010/reassign" ? jsonResponse({ state: "requeued" }) : undefined),
      (r) => (r.url.pathname === "/internal/events" ? jsonResponse({ result: { recorded: true } }) : undefined),
    );
    const { gh, api } = makeClients(f);

    const publicGetEffectSpy = vi.spyOn(api, "publicGetEffect");
    const allReassignableEffectSpy = vi.spyOn(api, "allReassignableLeasesEffect");
    const credEffectSpy = vi.spyOn(api, "orchestratorCredentialEffect");
    const postEventEffectSpy = vi.spyOn(api, "postEventEffect");
    const graphqlEffectSpy = vi.spyOn(gh, "graphqlEffect");

    const adapter = new TaskApiAdapter({ api, github: () => gh, base: API, fetch: f });

    await runWithTestClock(Effect.gen(function* () {
      yield* TestClock.setTime(T0);
      expect(yield* adapter.orchestratorPausedEffect()).toBe(true);
      expect(yield* adapter.reassignableLeasesEffect()).toEqual([
        { id: "LSE-000010", task: "TASK-000001", slot: 0, state: "expired", reassigned: false, release_reason: null },
      ]);
      expect(yield* adapter.taskStatsEffect()).toEqual([
        { task: "TASK-000001", kind: "area-review", priority: 5, open_slots: 2, releases: {} },
      ]);
      expect(yield* adapter.queueStatsEffect()).toEqual({
        review_backlog: 3,
        oldest_review_age_hours: 0,
        intake_last_24h: 1,
        open_findings: 1,
      });
      yield* adapter.reassignEffect("LSE-000010", "requeue", "idem-1", "run-1");
      yield* adapter.publishRunReportEffect({ id: "run-1" } as never);
    }));

    expect(publicGetEffectSpy).toHaveBeenCalledTimes(3);
    expect(allReassignableEffectSpy).toHaveBeenCalledTimes(1);
    expect(credEffectSpy).toHaveBeenCalledTimes(1);
    expect(postEventEffectSpy).toHaveBeenCalledTimes(1);
    expect(graphqlEffectSpy).toHaveBeenCalledTimes(1);
  });

  it("remains compatible with partial Promise-only test fakes and vi.spyOn overrides", async () => {
    const fakeApi = {
      publicGet: vi.fn(async () => ({ pauses: [{ scope: "global" }] })),
      allReassignableLeases: vi.fn(async () => []),
      orchestratorCredential: vi.fn(async () => ({ access_token: BEARER, expires_at: "x", session_id: "s" })),
      postEvent: vi.fn(async () => ({ duplicate: false })),
    } as unknown as TaskApiClient;
    const fakeGh = {
      repo: REPO,
      graphql: vi.fn(async () => ({ repository: { pullRequests: { nodes: [], pageInfo: { hasNextPage: false, endCursor: null } } } })),
    } as unknown as GitHubClient;
    const f = fakeFetch(() => jsonResponse({ ok: true }));

    const adapter = new TaskApiAdapter({ api: fakeApi, github: () => fakeGh, base: API, fetch: f });
    expect(await adapter.orchestratorPaused()).toBe(true);
    expect(await adapter.reassignableLeases()).toEqual([]);
    expect(await adapter.intake()).toEqual([]);
    await adapter.reassign("LSE-000001", "r", "k", "run-fake");
    await adapter.publishRunReport({ id: "run-fake" } as never);

    expect(fakeApi.publicGet).toHaveBeenCalledTimes(1);
    expect(fakeApi.allReassignableLeases).toHaveBeenCalledTimes(1);
    expect(fakeGh.graphql).toHaveBeenCalledTimes(1);
    expect(fakeApi.orchestratorCredential).toHaveBeenCalledTimes(1);
    expect(fakeApi.postEvent).toHaveBeenCalledTimes(1);
  });

  it("deduplicates concurrent intakeEffect fibers via Deferred and hands off cleanly on leader interruption", async () => {
    await runWithTestClock(Effect.gen(function* () {
      let calls = 0;
      const gh = {
        repo: REPO,
        graphqlEffect: () => {
          calls++;
          if (calls === 1) return Effect.never;
          return Effect.succeed({
            repository: {
              pullRequests: {
                nodes: [
                  { number: 9, title: "FND-000009 sec: claim", body: "", author: { databaseId: 3 }, headRefName: "t/TASK-000001/1/FND-000009", labels: { nodes: [{ name: "state:intake" }] } },
                ],
                pageInfo: { hasNextPage: false, endCursor: null },
              },
            },
          });
        },
      } as unknown as GitHubClient;
      const api = {} as TaskApiClient;
      const adapter = new TaskApiAdapter({ api, github: () => gh, base: API, fetch: fakeFetch() });

      const leader = yield* Effect.forkChild(adapter.intakeEffect());
      yield* Effect.yieldNow;
      const follower = yield* Effect.forkChild(adapter.intakeEffect());
      yield* Effect.yieldNow;
      expect(calls).toBe(1);

      // Interrupt leader: follower retries as new leader and populates cache.
      yield* Fiber.interrupt(leader);
      const items = yield* Fiber.join(follower);
      expect(calls).toBe(2);
      expect(items).toHaveLength(1);
      expect(items[0]?.object_id).toBe("FND-000009");

      // Cached result is returned by reference with no extra call.
      const again = yield* adapter.intakeEffect();
      expect(again).toBe(items);
      expect(calls).toBe(2);
    }));
  });

  it("enforces reassignEffect timeout via TestClock, aborts AbortSignal, and never leaks bearer tokens in errors", async () => {
    await runWithTestClock(Effect.gen(function* () {
      yield* TestClock.setTime(T0);
      const signals: AbortSignal[] = [];
      let started!: () => void;
      const fetchStarted = new Promise<void>((resolve) => { started = resolve; });
      const f = fakeFetch(
        (r) => (r.url.pathname === "/internal/orchestrator/credential" ? jsonResponse({ access_token: BEARER, expires_at: "x", session_id: "s" }) : undefined),
      );
      const { gh, api } = makeClients(f);
      const hangingFetch = async (_url: string, init?: RequestInit) => {
        if (init?.signal) signals.push(init.signal);
        started();
        return new Promise<Response>(() => {});
      };
      const adapter = new TaskApiAdapter({ api, github: () => gh, base: API, fetch: hangingFetch, timeoutMs: 1500 });

      const fiber = yield* Effect.forkChild(Effect.exit(adapter.reassignEffect("LSE-000005", "stale", "idem-t", "run-t")));
      yield* Effect.promise(() => fetchStarted);
      yield* TestClock.adjust(1499);
      expect(signals).toHaveLength(1);
      expect(signals[0]!.aborted).toBe(false);

      yield* TestClock.adjust(1);
      const exit = yield* Fiber.join(fiber);
      expect(signals[0]!.aborted).toBe(true);
      expect(Exit.isFailure(exit)).toBe(true);
      if (Exit.isFailure(exit)) {
        const err = Cause.squash(exit.cause);
        expect(err).toBeInstanceOf(HttpAttemptTimeout);
        const msg = String((err as HttpAttemptTimeout).cause);
        expect(msg).not.toContain(BEARER);
        expect(msg).not.toContain("Bearer");
      }

      // HTTP 500 error also never leaks bearer token and refreshes credential only on new runId.
      const statusFetch = fakeFetch(() => jsonResponse({ error: "boom" }, 500));
      const adapter2 = new TaskApiAdapter({ api, github: () => gh, base: API, fetch: statusFetch });
      const errExit = yield* Effect.exit(adapter2.reassignEffect("LSE-000005", "stale", "idem-500", "run-500"));
      expect(Exit.isFailure(errExit)).toBe(true);
      if (Exit.isFailure(errExit)) {
        const err = Cause.squash(errExit.cause) as Error;
        expect(err.message).toBe("reassign LSE-000005: HTTP 500");
        expect(err.message).not.toContain(BEARER);
      }
    }));
  });
});

describe("GithubAdapter (*Effect + TestClock)", () => {
  const pr: PrExec = {
    kind: "pr",
    sub_pass: "task-refiner",
    proposal: "task-split",
    objects: ["TASK-000001"],
    branch: "orchestrator/sched-1/1",
    title: "orchestrator sched-1: task-split TASK-000001",
    body: "body",
    files: [{ path: "tasks/proposals/p.md", content: "---\n---\n" }],
  };

  it("dispatches openPrEffect and setLabelEffect directly to GitHubClient.*Effect methods", async () => {
    const R = `/repos/${REPO}`;
    const f = fakeFetch(
      (r) => (r.url.pathname === `${R}/git/ref/heads/main` ? jsonResponse({ object: { sha: "base1" } }) : undefined),
      (r) => (r.url.pathname === `${R}/git/trees` ? jsonResponse({ sha: "tree1" }, 201) : undefined),
      (r) => (r.url.pathname === `${R}/git/commits` ? jsonResponse({ sha: "commit1" }, 201) : undefined),
      (r) => (r.url.pathname === `${R}/git/refs` ? jsonResponse({}, 201) : undefined),
      (r) => (r.url.pathname === `${R}/pulls` && r.method === "POST" ? jsonResponse({ number: 88 }, 201) : undefined),
      (r) => (r.url.pathname.startsWith(`${R}/issues/88/labels`) ? jsonResponse([]) : undefined),
    );
    const { gh } = makeClients(f);
    const reqEffectSpy = vi.spyOn(gh, "requestEffect");
    const addLabelsEffectSpy = vi.spyOn(gh, "addLabelsEffect");
    const removeLabelEffectSpy = vi.spyOn(gh, "removeLabelEffect");

    const adapter = new GithubAdapter({ github: () => gh, model: "test-model" });
    await runWithTestClock(Effect.gen(function* () {
      expect(yield* adapter.openPrEffect(pr)).toBe(88);
      yield* adapter.setLabelEffect({ type: "pr", number: 88 }, "add", "triage:needs-info");
      yield* adapter.setLabelEffect({ type: "pr", number: 88 }, "remove", "triage:needs-info");
    }));

    // 1 GET for getRef + 4 direct requestEffect POSTs (trees, commits, refs, pulls)
    expect(reqEffectSpy).toHaveBeenCalledTimes(5);
    expect(addLabelsEffectSpy).toHaveBeenCalledTimes(1);
    expect(removeLabelEffectSpy).toHaveBeenCalledTimes(1);
  });

  it("computes orchestratorPrStatsEffect via server-side search + GraphQL hydration using TestClock and excludes moot/bait closures (#61282)", async () => {
    const hydrated: Record<number, Record<string, unknown>> = {
      1: { number: 1, headRefName: "orchestrator/run/1", headRepository: { nameWithOwner: REPO }, author: { login: "shrincs-review-orchestrator" }, closedAt: null, mergedAt: null, labels: { nodes: [] } },
      2: { number: 2, headRefName: "other/branch", headRepository: { nameWithOwner: REPO }, author: { login: "shrincs-review-orchestrator" }, closedAt: null, mergedAt: null, labels: { nodes: [] } },
      7: { number: 7, headRefName: "orchestrator/run/7", headRepository: { nameWithOwner: "evil/fork" }, author: { login: "shrincs-review-orchestrator" }, closedAt: null, mergedAt: null, labels: { nodes: [] } },
      3: { number: 3, headRefName: "orchestrator/run/3", headRepository: { nameWithOwner: REPO }, author: { login: "shrincs-review-orchestrator" }, closedAt: new Date(T0 - 2 * 86_400_000).toISOString(), mergedAt: new Date(T0 - 2 * 86_400_000).toISOString(), labels: { nodes: [] } },
      4: { number: 4, headRefName: "orchestrator/run/4", headRepository: { nameWithOwner: REPO }, author: { login: "shrincs-review-orchestrator" }, closedAt: new Date(T0 - 1 * 86_400_000).toISOString(), mergedAt: null, labels: { nodes: [] } },
      5: { number: 5, headRefName: "orchestrator/run/5", headRepository: { nameWithOwner: REPO }, author: { login: "shrincs-review-orchestrator" }, closedAt: new Date(T0 - 1 * 86_400_000).toISOString(), mergedAt: null, labels: { nodes: [{ name: "closed:moot" }] } },
      6: { number: 6, headRefName: "orchestrator/run/6", headRepository: { nameWithOwner: REPO }, author: { login: "shrincs-review-orchestrator" }, closedAt: new Date(T0 - 10 * 86_400_000).toISOString(), mergedAt: null, labels: { nodes: [] } },
    };
    const f = fakeFetch((r) => {
      if (r.url.pathname === "/search/issues") {
        const q = r.url.searchParams.get("q") ?? "";
        expect(q).toContain(`repo:${REPO}`);
        expect(q).toContain("author:app/shrincs-review-orchestrator");
        if (q.includes("is:open")) {
          return jsonResponse({ total_count: 3, incomplete_results: false, items: [{ number: 1 }, { number: 2 }, { number: 7 }] });
        }
        expect(q).toContain("is:closed");
        expect(q).toContain("closed:>=2026-12-07");
        return jsonResponse({ total_count: 4, incomplete_results: false, items: [{ number: 3 }, { number: 4 }, { number: 5 }, { number: 6 }] });
      }
      if (r.url.pathname === "/graphql") {
        const repoOut: Record<string, unknown> = {};
        const q = (JSON.parse(r.body) as { query: string }).query;
        for (const m of q.matchAll(/(p\d+): pullRequest\(number: (\d+)\)/g)) {
          repoOut[m[1]!] = hydrated[Number(m[2])] ?? null;
        }
        return jsonResponse({ data: { repository: repoOut } });
      }
      return undefined;
    });
    const { gh } = makeClients(f);
    const searchSpy = vi.spyOn(gh, "searchIssuesAllEffect");
    const adapter = new GithubAdapter({ github: () => gh, model: "test-model" });

    const stats = await runWithTestClock(Effect.gen(function* () {
      yield* TestClock.setTime(T0);
      return yield* adapter.orchestratorPrStatsEffect(7);
    }));

    expect(searchSpy).toHaveBeenCalledTimes(2);
    expect(stats).toEqual({ open: 1, approved: 1, rejected_as_malfunction: 1 });
  });

  it("orchestratorPrStatsEffect fails closed on incomplete_results or truncated search pagination (#61282)", async () => {
    const incompleteFetch = fakeFetch((r) =>
      r.url.pathname === "/search/issues"
        ? jsonResponse({ total_count: 15, incomplete_results: true, items: [{ number: 1 }] })
        : undefined);
    const { gh: ghIncomplete } = makeClients(incompleteFetch);
    await expect(new GithubAdapter({ github: () => ghIncomplete, model: "m" }).orchestratorPrStats(14)).rejects.toThrow(/incomplete or truncated/);

    const truncatedFetch = fakeFetch((r) =>
      r.url.pathname === "/search/issues"
        ? jsonResponse({ total_count: 1500, incomplete_results: false, items: [{ number: 1 }] })
        : undefined);
    const { gh: ghTruncated } = makeClients(truncatedFetch);
    await expect(new GithubAdapter({ github: () => ghTruncated, model: "m" }).orchestratorPrStats(14)).rejects.toThrow(/incomplete or truncated/);
  });
});

describe("makeHygieneHandlerEffect (*Effect workflows & scoped cleanup)", () => {
  const env = {
    CONTENT_REPO: REPO,
    TASK_API_BASE: API,
    INTERNAL_HMAC_SECRET_ARN: "arn:hmac",
    BROKER_FUNCTION_NAME: "shrincs-review-broker-hygiene",
    AWS_REGION: "us-east-1",
    GITHUB_API_BASE: GH,
  };
  const quiet = { debug() {}, info() {}, warn() {}, error() {}, child() { return this; } };

  const prEvent = (kind = "pull_request.opened"): NormalizedEvent => ({
    kind,
    delivery: "deliv-eff-1",
    repo: REPO,
    sender: { id: 42, login: "alice" },
    pr: {
      number: 5,
      head_sha: "b".repeat(40),
      base_ref: "main",
      head_ref: "t/TASK-000001/7/FND-000005",
      head_repo: "alice/shrincs.review",
      title: "x",
      author_id: 42,
      author_login: "alice",
      state: "open",
      merged: false,
      merge_commit_sha: null,
    },
  });

  it("handles SQS, check events, other-repo, invalid events, and BaseBranchMissingError cleanly in Effect", async () => {
    const warnings: Record<string, unknown>[] = [];
    const logger = { ...quiet, warn(msg: string, fields: Record<string, unknown>) { warnings.push({ msg, ...fields }); } };
    const f = fakeFetch((r) => {
      if (r.url.pathname === `/repos/${REPO}/git/ref/heads/main`) return jsonResponse({ message: "Not Found" }, 404);
      return undefined;
    });
    const loadEffectSpy = vi.spyOn(TrustedConfigLoader.prototype, "loadEffect");
    const h = makeHygieneHandlerEffect(configFromEnv(env), {
      secrets: new StaticSecrets({ "arn:hmac": SECRET }),
      invoker: new FakeInvoker({}),
      tokens: new StaticTokenSource("ghs_hyg"),
      fetch: f,
      sleep: async () => {},
      scratchDir: makeScratch(),
      logger,
    });

    await runWithTestClock(Effect.gen(function* () {
      expect(yield* h({ Records: [{ messageId: "m1", body: "{}" }] })).toEqual({ batchItemFailures: [] });
      expect(yield* h(prEvent("check_run.completed"))).toEqual({ evaluated: [], closed: [], intake: [], skipped: "check-event" });
      expect(yield* h({ ...prEvent(), repo: "shrincsnet/other" })).toEqual({ evaluated: [], closed: [], intake: [] });

      const invalidExit = yield* Effect.exit(h({} as NormalizedEvent));
      expect(Exit.isFailure(invalidExit)).toBe(true);
      if (Exit.isFailure(invalidExit)) {
        expect((Cause.squash(invalidExit.cause) as Error).message).toBe("hygiene: not a normalized event");
      }

      // BaseBranchMissingError (404 on heads/main) is caught cleanly as base-missing.
      const missingRes = yield* h(prEvent());
      expect(missingRes).toEqual({ evaluated: [], closed: [], intake: [], skipped: "base-missing" });
    }));

    expect(loadEffectSpy).toHaveBeenCalledTimes(1);
    expect(warnings.some((w) => w.msg === "hygiene.base-missing")).toBe(true);
  });

  it("cleans up HeadTrees via Effect.acquireRelease when the handler fiber is interrupted mid-flight", async () => {
    let started!: () => void;
    const fetchStarted = new Promise<void>((resolve) => { started = resolve; });
    const cleanupSpy = vi.spyOn(HeadTrees.prototype, "cleanup");
    const h = makeHygieneHandlerEffect(configFromEnv(env), {
      secrets: new StaticSecrets({ "arn:hmac": SECRET }),
      invoker: new FakeInvoker({}),
      tokens: new StaticTokenSource("ghs_hyg"),
      fetch: async () => {
        started();
        return new Promise<Response>(() => {});
      },
      sleep: async () => {},
      scratchDir: makeScratch(),
      logger: quiet,
    });

    await Effect.runPromise(Effect.gen(function* () {
      const fiber = yield* Effect.forkChild(h(prEvent()));
      yield* Effect.promise(() => fetchStarted);
      yield* Fiber.interrupt(fiber);
    }));

    expect(cleanupSpy).toHaveBeenCalledTimes(1);
  });

  it("fails closed on missing native ci-merge-group requirement for merge_group events without VERIFY_MERGE_GROUP_CI", async () => {
    const errors: Record<string, unknown>[] = [];
    const logger = { ...quiet, error(msg: string, fields: Record<string, unknown>) { errors.push({ msg, ...fields }); } };
    const f = fakeFetch((r) => {
      if (r.url.pathname === `/repos/${REPO}/rules/branches/main`) return jsonResponse([]);
      return undefined;
    });
    const h = makeHygieneHandlerEffect(configFromEnv(env), {
      secrets: new StaticSecrets({ "arn:hmac": SECRET }),
      invoker: new FakeInvoker({}),
      tokens: new StaticTokenSource("ghs_hyg"),
      fetch: f,
      sleep: async () => {},
      scratchDir: makeScratch(),
      logger,
    });

    const exit = await runWithTestClock(Effect.exit(h({
      kind: "merge_group.checks_requested",
      delivery: "deliv-mg-1",
      repo: REPO,
      sender: { id: null, login: null },
      merge_group: { head_sha: "a".repeat(40), head_ref: `refs/heads/gh-readonly-queue/main/pr-5-${"f".repeat(40)}` },
    })));
    expect(Exit.isFailure(exit)).toBe(true);
    if (Exit.isFailure(exit)) {
      const err = Cause.squash(exit.cause) as Error;
      expect(err.message).toBe("hygiene: native ci-merge-group requirement missing");
      expect(err.message).not.toContain(SECRET);
    }
    expect(errors.some((e) => e.msg === "hygiene.failed")).toBe(true);
  });

  it("runs train.verdict via Effect with scoped HeadTrees cleanup and HMAC-signed Task API reads", async () => {
    const MAIN = "f".repeat(40);
    const HEAD = "b".repeat(40);
    const dirFiles = (dir: string) => readdirSync(join(ROOT, dir)).filter((n) => n.endsWith(".yaml")).map((name) => ({ name, path: `${dir}/${name}`, type: "file", size: 1 }));
    const f = fakeFetch((r: FakeRequest) => {
      if (r.url.origin === GH) {
        const p = r.url.pathname.replace(`/repos/${REPO}`, "");
        if (p === "/git/ref/heads/main") return jsonResponse({ object: { sha: MAIN } });
        const dir = /^\/contents\/(policy|governance)$/.exec(p);
        if (dir) return jsonResponse(dirFiles(dir[1]!));
        const file = /^\/contents\/((?:policy|governance)\/[a-z0-9-]+\.yaml)$/.exec(p);
        if (file) return new Response(readFileSync(join(ROOT, file[1]!), "utf8"), { headers: { "content-type": "application/vnd.github.raw+json; charset=utf-8" } });
        if (p === "/pulls/5") return jsonResponse({
          number: 5, node_id: "PR_5", state: "open", title: "x", body: "", changed_files: 0,
          user: { id: 42, login: "alice" }, head: { sha: "c".repeat(40), ref: "m/x", repo: { full_name: REPO } },
          base: { sha: MAIN, ref: "main" }, labels: [],
        });
        if (p === "/pulls/5/commits") return jsonResponse([]);
        if (p === "/pulls/5/files") return jsonResponse([]);
        if (p === "/pulls/5/reviews") return jsonResponse([]);
      }
      if (r.url.origin === API) {
        const v = verifyInternal(SECRET, { timestamp: r.headers["x-shrincs-timestamp"], delivery: r.headers["x-shrincs-delivery"], signature: r.headers["x-shrincs-signature-256"] }, r.method === "GET" ? "" : r.body, new Date());
        if (!v.ok) return jsonResponse({ error: "unauthenticated" }, 401);
        if (r.url.pathname === "/internal/people") return jsonResponse({ people: [{ id: 42, login: "alice", tier: "T1" }] });
      }
      return undefined;
    });
    const cleanupSpy = vi.spyOn(HeadTrees.prototype, "cleanup");
    const h = makeHygieneHandlerEffect(configFromEnv(env), {
      secrets: new StaticSecrets({ "arn:hmac": SECRET }),
      invoker: new FakeInvoker({}),
      tokens: new StaticTokenSource("ghs_hyg"),
      fetch: f,
      sleep: async () => {},
      scratchDir: makeScratch(),
      logger: quiet,
    });

    const result = await Effect.runPromise(h({
      kind: TRAIN_VERDICT_KIND,
      delivery: "train-1",
      repo: REPO,
      train: { prs: [{ number: 5, head_sha: HEAD }] },
    }));

    expect(result).toEqual({
      verdicts: [{ number: 5, head_sha: HEAD, conclusion: "failure", reasons: ["head-moved"] }],
    });
    expect(cleanupSpy).toHaveBeenCalledTimes(1);
    // Train verdict never writes check runs or labels.
    expect(f.requests.some((r) => r.method !== "GET")).toBe(false);
  });
});

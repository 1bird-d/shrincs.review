import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import { afterAll, describe, expect, it } from "vitest";
import { buildBatch, historyOffence, mergeMessage } from "../src/batch.ts";
import { TrainGit } from "../src/git.ts";

const dir = mkdtempSync(join(tmpdir(), "train-batch-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));
const sh = (...args: string[]) => execFileSync("git", ["-C", dir, ...args], { encoding: "utf8", env: { ...process.env, GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@e", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@e", GIT_CONFIG_NOSYSTEM: "1", HOME: dir } }).trim();
const write = (path: string, text: string) => {
  mkdirSync(join(dir, path, ".."), { recursive: true });
  writeFileSync(join(dir, path), text);
};
const TRAILERS = "Agent: test/none\nTask: none\nSigned-off-by: t <t@e>";

sh("init", "-q", "-b", "main");
write("README.md", "x\n");
sh("add", "-A");
sh("commit", "-qm", "init");
const old = sh("rev-parse", "HEAD");

/** A PR branch off `from` adding `files`, published as refs/pull/<n>/head like GitHub does. */
function pr(n: number, from: string, files: Record<string, string>): string {
  sh("checkout", "-q", "--detach", from);
  for (const [p, t] of Object.entries(files)) write(p, t);
  sh("add", "-A");
  sh("commit", "-qm", `PR ${n}\n\n${TRAILERS}`);
  const head = sh("rev-parse", "HEAD");
  sh("update-ref", `refs/pull/${n}/head`, head);
  return head;
}

// main moves on after the PRs branch (as it does all the time).
sh("checkout", "-q", "main");
write("site/x.ts", "1\n");
sh("add", "-A");
sh("commit", "-qm", "platform change");
const base = sh("rev-parse", "main");

const h1 = pr(1, old, { "reviews/REV-000001.md": "one\n" });
const h2 = pr(2, old, { "reviews/REV-000002.md": "two\n", "findings/FND-000002/evidence/a.log": "e\n" });
const h3 = pr(3, old, { "reviews/REV-000001.md": "different\n" }); // same path as PR 1, other content
const h4 = pr(4, old, { "README.md": "edited\n" }); // not a record
const h5 = pr(5, old, { "reviews/REV-000001.md": "one\n" }); // byte-identical duplicate of PR 1
const h6 = pr(6, old, { "graph/code/COD-x.md": "g\n" });
const who = { name: "shrincs-review-train[bot]", email: "1+shrincs-review-train[bot]@users.noreply.github.com", when: 1_800_000_000 };
const c = (number: number, headOid: string) => ({ number, headOid, title: `PR ${number}` });
const gitLayer = TrainGit.layer(dir);

describe("buildBatch (ADR 5098)", async () => {
  const batch = await Effect.runPromise(
    buildBatch(base, [c(1, h1), c(2, h2), c(3, h3), c(4, h4), c(5, h5), c(6, h6), c(7, h1), c(8, "f".repeat(40))], who).pipe(
      Effect.provide(gitLayer),
    ),
  );

  it("merges the record PRs and drops the others, each alone", () => {
    expect(batch.entries.map((e) => e.number)).toEqual([1, 2, 6]);
    expect(batch.dropped).toEqual([
      { number: 3, reason: "conflict" },
      { number: 4, reason: "not-record-only", detail: "not a regular-file addition: README.md" },
      { number: 5, reason: "empty" },
      { number: 7, reason: "head-missing" },
      { number: 8, reason: "head-missing" },
    ]);
    expect(batch.scope).toEqual({ records: true, graph: true });
  });

  it("each entry is a merge commit: first parent the previous tip, second the gated head", () => {
    let prev = base;
    for (const e of batch.entries) {
      expect(sh("rev-parse", `${e.commit}^1`)).toBe(prev);
      expect(sh("rev-parse", `${e.commit}^2`)).toBe(e.headOid);
      prev = e.commit;
    }
    expect(batch.tip).toBe(prev);
    expect(sh("merge-base", "--is-ancestor", base, batch.tip)).toBe("");
    expect(sh("log", "--first-parent", "--format=%s", `${base}..${batch.tip}`).split("\n")).toEqual(["PR 6 (#6)", "PR 2 (#2)", "PR 1 (#1)"]);
    expect(sh("log", "-1", "--format=%B", batch.entries[0]!.commit)).toBe(`PR 1 (#1)\n\n${TRAILERS}`);
    // The contributor is the author, the train the committer, both at the cycle's fixed time.
    expect(sh("log", "-1", "--format=%an <%ae> %at | %cn <%ce> %ct", batch.tip)).toBe(`t <t@e> ${who.when} | ${who.name} <${who.email}> ${who.when}`);
  });

  it("is deterministic: the same inputs give the same commits", async () => {
    const again = await Effect.runPromise(
      buildBatch(base, [c(1, h1), c(2, h2), c(3, h3), c(4, h4), c(5, h5), c(6, h6)], who).pipe(
        Effect.provide(gitLayer),
      ),
    );
    expect(again.tip).toBe(batch.tip);
  });

  it("drops a PR whose fetched head moved past the gated head", async () => {
    const moved = await Effect.runPromise(
      buildBatch(base, [c(1, h2)], who).pipe(Effect.provide(gitLayer)),
    );
    expect(moved.dropped).toEqual([{ number: 1, reason: "head-moved", detail: h1 }]);
    expect(moved.tip).toBe(base);
  });

  it("keeps the title on one line", () => {
    expect(mergeMessage({ number: 9, title: "a\nb" }, "")).toBe("a b (#9)\n");
  });
});

describe("historyOffence when commit dates on main are out of order (2026-12-15: 351 PRs parked)", () => {
  const skew = mkdtempSync(join(tmpdir(), "train-skew-"));
  afterAll(() => rmSync(skew, { recursive: true, force: true }));
  const at = (when: number, ...args: string[]) => execFileSync("git", ["-C", skew, ...args], { encoding: "utf8", env: {
    ...process.env, GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@e", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@e",
    GIT_AUTHOR_DATE: `${when} +0000`, GIT_COMMITTER_DATE: `${when} +0000`, GIT_CONFIG_NOSYSTEM: "1", HOME: skew } }).trim();
  const commit = (when: number, path: string, text: string) => {
    mkdirSync(join(skew, path, ".."), { recursive: true });
    writeFileSync(join(skew, path), text);
    at(when, "add", "-A");
    at(when, "commit", "-qm", path);
    return at(when, "rev-parse", "HEAD");
  };
  const NEW = 1_800_000_000;
  const OLD = 1_700_000_000;
  at(OLD, "init", "-q", "-b", "main");
  commit(NEW, "README.md", "x\n");
  const fork = commit(NEW + 1, "site/platform.ts", "1\n"); // a platform commit, on main before the PRs branch
  for (let i = 0; i < 30; i++) commit(OLD + i, `reviews/REV-1${String(i).padStart(5, "0")}.md`, `${i}\n`);
  const tip = at(NEW, "rev-parse", "main");
  at(NEW, "checkout", "-q", "--detach", fork);
  const good = commit(NEW + 2, "reviews/REV-000001.md", "one\n");
  const twoGood = commit(NEW + 3, "reviews/REV-000002.md", "two\n");
  at(NEW, "checkout", "-q", "--detach", fork);
  commit(NEW + 2, "site/hidden.ts", "secret\n");
  at(NEW, "rm", "-q", "site/hidden.ts");
  const bad = commit(NEW + 3, "reviews/REV-000003.md", "three\n");
  const offence = (head: string) => Effect.runPromise(historyOffence(tip, head).pipe(Effect.provide(TrainGit.layer(skew))));

  it("git itself lists commits main already has (the premise)", () => {
    expect(at(NEW, "rev-list", `${tip}..${good}`).split("\n").length).toBeGreaterThan(1);
    expect(at(NEW, "merge-base", "--is-ancestor", fork, tip)).toBe("");
  });

  it("accepts record-only PRs of one or two commits", async () => {
    expect(Option.isNone(await offence(good))).toBe(true);
    expect(Option.isNone(await offence(twoGood))).toBe(true);
  });

  it("still refuses a platform file added and removed inside the PR", async () => {
    expect(Option.getOrThrow(await offence(bad))).toContain("touches site/hidden.ts");
  });
});

describe("fast-import parity with mergeSingle (#60539)", () => {
  const dfDir = mkdtempSync(join(tmpdir(), "train-df-"));
  afterAll(() => rmSync(dfDir, { recursive: true, force: true }));
  const dfSh = (...args: string[]) => execFileSync("git", ["-C", dfDir, ...args], {
    encoding: "utf8",
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "t",
      GIT_AUTHOR_EMAIL: "t@e",
      GIT_COMMITTER_NAME: "t",
      GIT_COMMITTER_EMAIL: "t@e",
      GIT_CONFIG_NOSYSTEM: "1",
      HOME: dfDir,
    },
  }).trim();
  const dfWrite = (path: string, text: string) => {
    mkdirSync(join(dfDir, path, ".."), { recursive: true });
    writeFileSync(join(dfDir, path), text);
  };
  const dfPr = (n: number, from: string, files: Record<string, string>): string => {
    dfSh("checkout", "-q", "--detach", from);
    for (const [p, t] of Object.entries(files)) dfWrite(p, t);
    dfSh("add", "-A");
    dfSh("commit", "-qm", `PR ${n}\n\n${TRAILERS}`);
    const head = dfSh("rev-parse", "HEAD");
    dfSh("update-ref", `refs/pull/${n}/head`, head);
    return head;
  };

  dfSh("init", "-q", "-b", "main");
  dfWrite("README.md", "x\n");
  dfSh("add", "-A");
  dfSh("commit", "-qm", "init");
  const rootCommit = dfSh("rev-parse", "HEAD");

  // Commit an already-merged PR head that added an evidence file, then delete it on main,
  // and also place a base blob at findings/FND-000001/evidence/base-file for D/F testing.
  dfWrite("findings/FND-000001/evidence/deleted.txt", "was here\n");
  dfSh("add", "-A");
  dfSh("commit", "-qm", `PR 10\n\n${TRAILERS}`);
  const mergedThenDeletedHead = dfSh("rev-parse", "HEAD");
  dfSh("update-ref", "refs/pull/10/head", mergedThenDeletedHead);

  dfSh("rm", "-q", "findings/FND-000001/evidence/deleted.txt");
  dfWrite("findings/FND-000001/evidence/base-file", "blob in base\n");
  dfSh("add", "-A");
  dfSh("commit", "-qm", "delete evidence and add base blob");
  const dfBase = dfSh("rev-parse", "main");

  const dfBaseConflict = dfPr(11, rootCommit, { "findings/FND-000001/evidence/base-file/child.txt": "child\n" });
  const dfClean = dfPr(12, rootCommit, { "reviews/REV-000012.md": "clean\n" });
  const dfBatchFile = dfPr(13, rootCommit, { "findings/FND-000002/evidence/foo": "file\n" });
  const dfBatchUnderFile = dfPr(14, rootCommit, { "findings/FND-000002/evidence/foo/bar": "under\n" });
  const dfBatchDir = dfPr(15, rootCommit, { "findings/FND-000003/evidence/dir/bar": "inside\n" });
  const dfBatchOverDir = dfPr(16, rootCommit, { "findings/FND-000003/evidence/dir": "file over dir\n" });
  const dfGitLayer = TrainGit.layer(dfDir);

  it("drops base D/F conflicts cleanly instead of replacing base blobs and tripping batchScope", async () => {
    const batch = await Effect.runPromise(
      buildBatch(dfBase, [c(11, dfBaseConflict), c(12, dfClean)], who).pipe(Effect.provide(dfGitLayer)),
    );
    expect(batch.entries.map((e) => e.number)).toEqual([12]);
    expect(batch.dropped).toEqual([{ number: 11, reason: "conflict" }]);
    expect(batch.scope).toEqual({ records: true, graph: false });
    expect(dfSh("cat-file", "-t", `${batch.tip}:findings/FND-000001/evidence/base-file`)).toBe("blob");
  });

  it("drops same-batch D/F conflicts in both file-then-dir and dir-then-file orders without losing the first PR's file", async () => {
    const batch = await Effect.runPromise(
      buildBatch(
        dfBase,
        [c(13, dfBatchFile), c(14, dfBatchUnderFile), c(15, dfBatchDir), c(16, dfBatchOverDir)],
        who,
      ).pipe(Effect.provide(dfGitLayer)),
    );
    expect(batch.entries.map((e) => e.number)).toEqual([13, 15]);
    expect(batch.dropped).toEqual([
      { number: 14, reason: "conflict" },
      { number: 16, reason: "conflict" },
    ]);
    expect(dfSh("show", `${batch.tip}:findings/FND-000002/evidence/foo`)).toBe("file");
    expect(dfSh("show", `${batch.tip}:findings/FND-000003/evidence/dir/bar`)).toBe("inside");
  });

  it("drops an already-merged ancestor head as empty instead of resurrecting its deleted file", async () => {
    const batch = await Effect.runPromise(
      buildBatch(dfBase, [c(10, mergedThenDeletedHead), c(12, dfClean)], who).pipe(Effect.provide(dfGitLayer)),
    );
    expect(batch.entries.map((e) => e.number)).toEqual([12]);
    expect(batch.dropped).toEqual([{ number: 10, reason: "empty" }]);
    const lsTree = dfSh("ls-tree", "-r", "--name-only", batch.tip).split("\n");
    expect(lsTree).not.toContain("findings/FND-000001/evidence/deleted.txt");
    expect(lsTree).toContain("reviews/REV-000012.md");
  });
});

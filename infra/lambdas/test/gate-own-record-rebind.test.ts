// #58180: A merged graveyard record edited later by its own author must keep its `task`, `lease`, and any
// task-naming `subject` (`TASK-*`), so an author cannot repoint a merged record to retire another open task or
// tamper with lease-scoped prior-work exemptions.
import { describe, expect, it } from "vitest";
import { loadPolicy } from "../../../checker/src/policy.ts";
import { AUTHOR_CHECK_PR_NUMBER_MIN, evaluateGate, type GateInput } from "../hygiene/gate.ts";

const policy = loadPolicy(new URL("../../..", import.meta.url).pathname);
const TASK = "TASK-001001";
const GRV = "graveyard/GRV-000057.md";
const trailers = (subject: string, task: string) => `${subject}\n\nbody\n\nAgent: test-tool/test-model\nTask: ${task}\nSigned-off-by: A <a@example.org>\n`;
// The record as merged: answer to TASK-001001 on lease LSE-000933, by person 100.
const merged = (over: Record<string, string> = {}) => {
  const f = { task: TASK, subject: TASK, lease: "LSE-000933", ...over };
  return `---\nid: GRV-000057\ntype: graveyard\nkind: null-result\ntask: ${f.task}\nsubject: ${f.subject}\nlease: ${f.lease}\nauthors:\n  - 100\ncreated: 2026-12-10\n---\nbody\n`;
};

/** A later lead-research pull request by `authorId`, on lease 950 for the same task. */
function pr(authorId: number, files: GateInput["files"], contents: Record<string, string>, baseContents: Record<string, string>): GateInput {
  return {
    event: "pull_request",
    pr: { number: AUTHOR_CHECK_PR_NUMBER_MIN + 10, head_sha: "b".repeat(40), branch: `t/${TASK}/950`, title: `${TASK} lead-research: null result`, body: "- [x] No writes outside the `shrincsnet` organisation: ok.\n", author_id: authorId, author_login: "contrib" },
    commits: [{ sha: "c".repeat(40), message: trailers(`${TASK} lead-research: null result`, TASK) }],
    files, contents, baseContents,
    author: { tier: "T1", open_prs: 1, maintainer: false },
    lease: { status: "active", lease: "LSE-000950", task_kind: "lead-research" },
    approvals: [], treeIssues: [], now: "2026-12-16T12:00:00Z",
  };
}
const rules = (input: GateInput) => evaluateGate(input, policy).issues.filter((i) => i.path === GRV).map((i) => i.rule);
const edit = (authorId: number, head: string) => pr(authorId, [{ path: GRV, status: "modified", bytes: 300 }], { [GRV]: head }, { [GRV]: merged() });
const add = (head: string) => pr(100, [{ path: GRV, status: "added", bytes: 300 }], { [GRV]: head }, {});

describe("controls", () => {
  it("a NEW record naming another task or another lease is refused", () => {
    expect(rules(add(merged({ task: "TASK-000777", subject: "TASK-000777", lease: "LSE-000950" })))).toContain("record.task-mismatch");
    expect(rules(add(merged({ lease: "LSE-000001" })))).toContain("record.lease-mismatch");
  });
  it("another person changing task, subject or lease of the record is refused", () => {
    expect(rules(edit(999, merged({ task: "TASK-000777" })))).toContain("gate.foreign-payout-fields");
    expect(rules(edit(999, merged({ lease: "LSE-000001" })))).toContain("gate.foreign-payout-fields");
  });
  it("the author editing only the body is accepted", () => {
    expect(rules(edit(100, merged().replace("body", "edited body")))).toEqual([]);
  });
});

describe("the author moving a merged record to another task or lease (#58180)", () => {
  it("changing `task` is refused", () => {
    expect(rules(edit(100, merged({ task: "TASK-000777" })))).toContain("gate.immutable-metadata");
  });
  it("changing a `subject` that names a task is refused", () => {
    expect(rules(edit(100, merged({ subject: "TASK-000777" })))).toContain("gate.immutable-metadata");
  });
  it("changing `lease` is refused", () => {
    expect(rules(edit(100, merged({ lease: "LSE-000001" })))).toContain("gate.immutable-metadata");
  });
});

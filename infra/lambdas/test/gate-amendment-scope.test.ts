// #57933: An amendment (a/<FND-id>) of a finding that passed the scope gate as a new file must not introduce what
// rules 0 (pins required), B1 (RPC paths), and C (excluded pins) reject, while older merged findings keep what their
// base copy already had. Protocol 6.2 / ADR-1002 also allows amending once (review_round 1 -> 2).
import { describe, expect, it } from "vitest";
import { stringify } from "yaml";
import { checkFindingRecordScope } from "../../../checker/src/finding-scope.ts";
import { loadPolicy } from "../../../checker/src/policy.ts";
import { evaluateGate, type GateInput } from "../hygiene/gate.ts";

const policy = loadPolicy(new URL("../../..", import.meta.url).pathname);
const TICK = "- [x] No writes outside the `shrincsnet` organisation: neither I nor my agent created anything outside it.\n";
const FND = "findings/FND-090001/finding.md";
const trailers = (subject: string, task: string) => `${subject}\n\nbody\n\nAgent: test-tool/test-model\nTask: ${task}\nSigned-off-by: A <a@example.org>\n`;

const md = (data: Record<string, unknown>): string =>
  `---\n${stringify({
    id: "FND-090001", type: "finding", baseline: "R4", task: "unsolicited-finding", lease: "LSE-000007", authors: [42],
    created: "2026-12-16", finding_type: "sec", claimed_severity: "medium", ...data,
  })}---\nDetails.\n`;

// What was merged: an in-scope node finding, pinned to a file the upgrade changed.
const merged = md({
  title: "CheckSignetBlockSolution omits SCRIPT_VERIFY_P2MR on signet block validation",
  summary: "In src/validation.cpp, signet solution verification omits SCRIPT_VERIFY_P2MR.",
  claim: "In shrincsnet/bitcoin-dev, P2MR signet challenges bypass witness v2 script verification.",
  targets: ["IMP-net-node"],
  pins: [{ pin: "PIN-R4-net-node", path: "src/validation.cpp", symbol: "CheckSignetBlockSolution" }],
});

const shared = { author: { tier: "T1", open_prs: 1, maintainer: false }, approvals: [], treeIssues: [], now: "2026-12-16T23:00:00Z" } as const;

const asNew = (head: string): GateInput => ({
  ...shared, event: "pull_request",
  pr: { number: 900, head_sha: "b".repeat(40), branch: "t/unsolicited-finding/7/FND-090001", title: "FND-090001 sec: finding scope check",
    body: `## Record\n\n\`\`\`\ntask: unsolicited-finding\nlease: 7\nfinding: FND-090001\n\`\`\`\n\n${TICK}`, author_id: 42, author_login: "alice" },
  commits: [{ sha: "c".repeat(40), message: trailers("FND-090001 sec: finding scope check", "unsolicited-finding") }],
  files: [{ path: FND, status: "added", bytes: head.length }], contents: { [FND]: head },
  lease: { status: "active", lease: "LSE-000007", owns_finding_id: true, task_kind: "unsolicited-finding", reserved_ids: ["FND-090001"] },
});

const asAmendment = (head: string, base = merged): GateInput => ({
  ...shared, event: "pull_request",
  pr: { number: 901, head_sha: "d".repeat(40), branch: "a/FND-090001", title: "FND-090001 amend: clarify", body: TICK, author_id: 42, author_login: "alice" },
  commits: [{ sha: "e".repeat(40), message: trailers("FND-090001 amend: clarify", "none") }],
  files: [{ path: FND, status: "modified", bytes: head.length }], contents: { [FND]: head }, baseContents: { [FND]: base },
  lease: { status: "none" }, amendmentBase: { reviews: 0, decisions: 0, withdrawn: false },
});

const scopeRules = (input: GateInput) => evaluateGate(input, policy).issues.map((i) => i.rule).filter((r) => r.startsWith("finding."));

// Three heads that the gate rejects when they arrive as new findings.
const noPins = md({
  title: "CWallet::AbandonTransaction leaves a stale entry", summary: "A wallet entry stays after abandon. Seen while testing SHRINCS spends.",
  claim: "In shrincsnet/bitcoin-dev, CWallet::AbandonTransaction does not clear the entry.", targets: ["IMP-net-node"], pins: [],
});
const excludedPin = md({
  title: "Rue verifier accepts a short signature", summary: "The Rue verifier does not check the signature length.",
  claim: "In the Rue implementation, verify() accepts a signature one byte short.", targets: ["IMP-impl-rue"],
  pins: [{ pin: "PIN-R1-impl-rue", path: "src/verify.rs" }],
});
const rpcOnly = md({
  title: "getpeerinfo omits a field for P2MR peers", summary: "The peer listing drops a field. P2MR relay is unaffected.",
  claim: "In shrincsnet/bitcoin-dev, getpeerinfo omits the field.", targets: ["IMP-net-node"],
  pins: [{ pin: "PIN-R4-net-node", path: "src/rpc/net.cpp" }],
});

describe("controls: what the gate does with each shape as a new finding", () => {
  it("accepts the in-scope finding", () => {
    const r = evaluateGate(asNew(merged), policy);
    expect(r.conclusion).toBe("success");
    expect(scopeRules(asNew(merged))).toEqual([]);
  });
  it("rejects the finding without pins", () => expect(scopeRules(asNew(noPins))).toContain("finding.pin-required"));
  it("rejects the finding on an excluded pin", () => expect(scopeRules(asNew(excludedPin))).toContain("finding.out-of-scope-excluded-pin"));
  it("rejects the finding on an unmodified RPC file", () => expect(scopeRules(asNew(rpcOnly))).toContain("finding.out-of-scope-rpc"));
  it("accepts a body-only amendment of the in-scope finding", () => {
    expect(scopeRules(asAmendment(merged.replace("Details.", "Details, clarified.")))).toEqual([]);
  });
});

describe("the same shapes, arriving as an amendment of the in-scope finding", () => {
  it("an amendment that removes every pin is rejected", () => {
    expect(scopeRules(asAmendment(noPins))).toContain("finding.pin-required");
  });
  it("an amendment that moves the finding onto an excluded pin is rejected", () => {
    expect(scopeRules(asAmendment(excludedPin))).toContain("finding.out-of-scope-excluded-pin");
  });
  it("an amendment that moves the finding onto an unmodified RPC file is rejected", () => {
    const rules = scopeRules(asAmendment(rpcOnly));
    expect(rules.some((r) => r === "finding.out-of-scope-rpc" || r === "finding.out-of-scope-generic-node")).toBe(true);
  });
  it("amendment mode without baseContents does not double-suppress Rule B2 when Rule B1 is suppressed", () => {
    const issues = checkFindingRecordScope(
      FND,
      {
        id: "FND-090001",
        title: "getpeerinfo omits a field for P2MR peers",
        summary: "The peer listing drops a field. P2MR relay is unaffected.",
        claim: "In shrincsnet/bitcoin-dev, getpeerinfo omits the field.",
        targets: ["IMP-net-node"],
        pins: [{ pin: "PIN-R4-net-node", path: "src/rpc/net.cpp" }],
      },
      { policy, amendment: true },
    );
    expect(issues.map((i) => i.rule)).toContain("finding.out-of-scope-generic-node");
  });
});

describe("what must keep working: a finding merged before the rules stays correctable", () => {
  it("an old finding without pins can be amended without adding pins", () => {
    expect(scopeRules(asAmendment(noPins.replace("Details.", "Details, clarified."), noPins))).not.toContain("finding.pin-required");
  });
  it("an old finding on an excluded pin can be amended", () => {
    expect(scopeRules(asAmendment(excludedPin.replace("Details.", "Details, clarified."), excludedPin))).not.toContain("finding.out-of-scope-excluded-pin");
  });
  it("an old finding on an unmodified RPC file can be amended without adding pins", () => {
    expect(scopeRules(asAmendment(rpcOnly.replace("Details.", "Details, clarified."), rpcOnly))).toEqual([]);
  });
});

describe("\"once\" (protocol 6.2, CONTRIBUTING)", () => {
  it("a second amendment of a finding that was already amended (review_round 2) is rejected", () => {
    const amendedOnce = merged.replace("claimed_severity: medium", "claimed_severity: medium\nreview_round: 2");
    const r = evaluateGate(asAmendment(amendedOnce.replace("Details.", "Details, changed again."), amendedOnce), policy);
    expect(r.issues.map((i) => i.rule)).toContain("gate.amendment-already-amended");
  });
  it("lowering review_round in an amendment is rejected", () => {
    const baseRound1 = merged.replace("claimed_severity: medium", "claimed_severity: medium\nreview_round: 1");
    const lowered = merged.replace("claimed_severity: medium", "claimed_severity: medium\nreview_round: 0");
    const r = evaluateGate(asAmendment(lowered, baseRound1), policy);
    expect(r.issues.map((i) => i.rule)).toContain("gate.immutable-metadata");
  });
});

// #55940: Backdating a new record's `created` field must not disable `prior-work.citation-required` when checked
// against the server UTC submission date, and the gate slack window is tightened from 3 days to 2 days (48h).
import { describe, expect, it } from "vitest";
import { stringify } from "yaml";
import { evaluateGate, type GateInput } from "../../infra/lambdas/hygiene/gate.ts";
import { checkPriorWorkCitations, validateContent } from "../src/validate.ts";
import { common, emptyRepo, policy, rec } from "./fixtures.ts";

const agent = {
  tool: "codex",
  model: "gpt-6-sol",
  autonomy: "supervised" as const,
  operator_reviewed: true,
  protocol_version: "0.3.9",
  guardrail_encountered: false,
};
const grv = (id: string, created: string, lease: string, protocolVersion = "0.3.9") =>
  rec(`graveyard/${id}.md`, {
    ...common(id, "graveyard"),
    created,
    updated: created,
    agent: { ...agent, protocol_version: protocolVersion },
    kind: "null-result" as const,
    subject: "SPC-root",
    reason_code: "claim-survived" as const,
    what_was_tried: "Checked boundary.",
    where_it_broke: "Held.",
    lease,
    links: [{ type: "about" as const, target: "SPC-root" }],
  });

// Earlier work on SPC-root, dated two days before the new record is submitted on 2026-12-16.
const earlier = grv("GRV-000001", "2026-12-14", "LSE-000001");
const citationRules = (created: string, submissionDate?: string, protocolVersion = "0.3.9") =>
  checkPriorWorkCitations(
    emptyRepo({ graveyard: [earlier, grv("GRV-000900", created, "LSE-000777", protocolVersion)] as never }),
    undefined,
    new Set(["graveyard/GRV-000900.md"]),
    submissionDate,
  )
    .filter((i) => i.path === "graveyard/GRV-000900.md")
    .map((i) => i.rule);

const TICK = "- [x] No writes outside the `shrincsnet` organisation: neither I nor my agent created anything outside it.\n";
function gateRules(created: string): string[] {
  const md = `---\n${stringify({
    id: "GRV-090001",
    type: "graveyard",
    kind: "null-result",
    task: "TASK-000001",
    lease: "LSE-000007",
    created,
    subject: "SPC-root",
    reason_code: "claim-survived",
    title: "t",
    summary: "s",
    what_was_tried: "x",
    where_it_broke: "y",
    authors: [42],
    links: [{ type: "about", target: "SPC-root" }],
  })}---\nDetails.\n`;
  const title = "TASK-000001 lead-research: probe";
  return evaluateGate(
    {
      event: "pull_request",
      now: "2026-12-16T18:00:00Z",
      pr: {
        number: 90000,
        head_sha: "b".repeat(40),
        branch: "t/TASK-000001/7",
        title,
        body: `## Record\n\n\`\`\`\ntask: TASK-000001\nlease: 7\n\`\`\`\n\n${TICK}`,
        author_id: 42,
        author_login: "alice",
      },
      commits: [
        {
          sha: "c".repeat(40),
          message: `${title}\n\nbody\n\nAgent: test-tool/test-model\nTask: TASK-000001\nSigned-off-by: A <a@example.org>\n`,
        },
      ],
      files: [{ path: "graveyard/GRV-090001.md", status: "added", bytes: md.length }],
      contents: { "graveyard/GRV-090001.md": md },
      author: { tier: "T1", open_prs: 1, maintainer: false },
      lease: { status: "active", lease: "LSE-000007", task_kind: "lead-research", reserved_ids: ["GRV-090001"] },
      approvals: [],
      treeIssues: [],
    } as unknown as GateInput,
    policy,
  ).issues.map((i) => i.rule);
}

describe("prior-work citation and backdated created dates (#55940)", () => {
  it("control: dated the day it is submitted, the record must cite the earlier record", () => {
    expect(citationRules("2026-12-16", "2026-12-16")).toEqual(["prior-work.citation-required"]);
  });

  it("the gate rejects created dates more than 2 days (48h) before submission, while allowing yesterday", () => {
    expect(gateRules("2026-12-14T18:00:01Z")).not.toContain("gate.created-stale");
    expect(gateRules("2026-12-14T17:59:59Z")).toContain("gate.created-stale");
    expect(gateRules("2026-12-13T18:00:01Z")).toContain("gate.created-stale");
  });

  it("backdating created past an earlier merged record still triggers prior-work.citation-required under submissionDate", () => {
    expect(citationRules("2026-12-13T18:00:01Z", "2026-12-16")).toEqual(["prior-work.citation-required"]);
    expect(citationRules("2026-12-14T18:00:01Z", "2026-12-16")).toEqual(["prior-work.citation-required"]);
  });

  it("backdating created with an older protocol_version on or after PRIOR_WORK_CITATION_FROM still requires citation", () => {
    expect(citationRules("2026-12-14", "2026-12-17", "0.3.6")).toEqual(["prior-work.citation-required"]);
  });

  it("untouched historical records outside citationSubmissionPaths stay unaffected by submissionDate", () => {
    const repo = emptyRepo({ graveyard: [earlier, grv("GRV-000900", "2026-12-14", "LSE-000777")] as never });
    const issues = validateContent(repo, policy, {
      citationSubmissionPaths: new Set(["graveyard/GRV-099999.md"]),
      submissionDate: "2026-12-16",
    }).filter((i) => i.rule === "prior-work.citation-required");
    // Same-day earlier seq stays a non-blocking flag instead of being upgraded to a blocking error by submissionDate.
    expect(issues.map((i) => i.level)).toEqual(["flag"]);
  });
});

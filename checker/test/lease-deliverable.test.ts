// #51238: Protocol 6.1 deliverable cardinality (G3) and task-target overlap binding on newly added records (G4).
import { describe, expect, it } from "vitest";
import { stringify } from "yaml";
import { evaluateGate, type GateInput } from "../../infra/lambdas/hygiene/gate.ts";
import { checkPaths, checkRecordTaskBinding, parseBranch } from "../src/pr.ts";
import { policy } from "./fixtures.ts";

const TICK = "- [x] No writes outside the `shrincsnet` organisation: neither I nor my agent created anything outside it.\n";
const fm = (data: Record<string, unknown>) => `---\n${stringify(data)}---\nDetails.\n`;

function gate(
  files: Record<string, string>,
  opts: { finding?: string; taskKind?: string; taskTargets?: string[] } = {},
): ReturnType<typeof evaluateGate> {
  const { finding, taskKind = "lead-research", taskTargets } = opts;
  const branch = finding ? `t/TASK-000001/7/${finding}` : "t/TASK-000001/7";
  const title = finding ? `${finding} impl-bug: probe` : `TASK-000001 ${taskKind}: probe`;
  return evaluateGate(
    {
      event: "pull_request",
      pr: {
        number: 900,
        head_sha: "b".repeat(40),
        branch,
        title,
        body: `## Record\n\n\`\`\`\ntask: TASK-000001\nlease: 7\n${finding ? `finding: ${finding}\n` : ""}\`\`\`\n\n${TICK}`,
        author_id: 42,
        author_login: "alice",
      },
      commits: [
        {
          sha: "c".repeat(40),
          message: `${title}\n\nbody\n\nAgent: test-tool/test-model\nTask: TASK-000001\nSigned-off-by: A <a@example.org>\n`,
        },
      ],
      files: Object.entries(files).map(([path, md]) => ({ path, status: "added", bytes: md.length })),
      contents: files,
      author: { tier: "T1", open_prs: 1, maintainer: false },
      lease: {
        status: "active",
        lease: "LSE-000007",
        task_kind: taskKind,
        reserved_ids: ["FND-090001", "GRV-090001", "GRV-090002"],
        ...(finding ? { owns_finding_id: true } : {}),
        ...(taskTargets ? { task_targets: taskTargets } : {}),
      },
      approvals: [],
      treeIssues: [],
    } as unknown as GateInput,
    policy,
  );
}

const nullResult = (id: string, extra: Record<string, unknown> = {}) =>
  fm({
    id,
    type: "graveyard",
    kind: "null-result",
    task: "TASK-000001",
    lease: "LSE-000007",
    subject: "SPC-root",
    reason_code: "claim-survived",
    title: "t",
    summary: "s",
    what_was_tried: "x",
    where_it_broke: "y",
    links: [{ type: "about", target: "SPC-root" }],
    ...extra,
  });

describe("what a lease delivers (#51238)", () => {
  it("G3 (protocol 6.1): a pull request delivers one null result, not two", () => {
    const ok = gate({ "graveyard/GRV-090001.md": nullResult("GRV-090001") });
    expect(ok.conclusion).toBe("success");

    const two = gate({
      "graveyard/GRV-090001.md": nullResult("GRV-090001"),
      "graveyard/GRV-090002.md": nullResult("GRV-090002"),
    });
    expect(two.conclusion).toBe("failure");
    expect(two.reasons).toContain("paths");
    expect(two.issues).toContainEqual({ path: "graveyard/GRV-090002.md", rule: "paths.too-many-deliverables" });
  });

  it("G3 (protocol 6.1): enforces caps on coverage notes, explainer modules, and graph-curation (max 10 nodes)", () => {
    const twoCov = checkPaths(
      "area-review",
      [
        { path: "findings/coverage/COV-000007.md", status: "added" },
        { path: "findings/coverage/COV-000008.md", status: "added" },
      ],
      policy,
      { deliverable: true },
    );
    expect(twoCov.map((i) => i.rule)).toContain("paths.too-many-deliverables");

    const twoExp = checkPaths(
      "explainer-module",
      [
        { path: "explainer/modules/EXP-01-a.md", status: "added" },
        { path: "explainer/modules/EXP-02-b.md", status: "added" },
      ],
      policy,
      { deliverable: true },
    );
    expect(twoExp.map((i) => i.rule)).toContain("paths.too-many-deliverables");

    const tenNodes = Array.from({ length: 10 }, (_, idx) => ({ path: `graph/concepts/CON-n${idx}.md`, status: "added" as const }));
    expect(checkPaths("graph-curation", tenNodes, policy, { deliverable: true })).toEqual([]);

    const elevenNodes = [...tenNodes, { path: "graph/concepts/CON-n10.md", status: "added" as const }];
    expect(checkPaths("graph-curation", elevenNodes, policy, { deliverable: true }).map((i) => i.rule)).toEqual([
      "paths.too-many-deliverables",
    ]);
  });

  it("G4 (task targets): a newly added record under a leased task must overlap at least one task target", () => {
    const offTarget = nullResult("GRV-090001", {
      subject: "SPC-other",
      links: [{ type: "about", target: "SPC-other" }],
    });
    const failed = gate({ "graveyard/GRV-090001.md": offTarget }, { taskTargets: ["SPC-root"] });
    expect(failed.conclusion).toBe("failure");
    expect(failed.issues).toContainEqual({ path: "graveyard/GRV-090001.md", rule: "record.target-mismatch" });

    // Matching via subject, targets, links, or pins passes.
    expect(gate({ "graveyard/GRV-090001.md": nullResult("GRV-090001") }, { taskTargets: ["SPC-root"] }).conclusion).toBe("success");
    const byPin = nullResult("GRV-090001", {
      subject: "SPC-other",
      links: [{ type: "about", target: "SPC-other" }],
      pins: [{ pin: "PIN-R4-bip", path: "SHRINCS.md" }],
    });
    expect(gate({ "graveyard/GRV-090001.md": byPin }, { taskTargets: ["PIN-R4-bip"] }).conclusion).toBe("success");

    // Unsolicited findings and tasks with no targets are not rejected.
    const unsolicitedBranch = parseBranch("t/unsolicited-finding/7/FND-090001");
    const fndPath = "findings/FND-090001/finding.md";
    expect(
      checkRecordTaskBinding(
        unsolicitedBranch,
        [{ path: fndPath, status: "added" }],
        { [fndPath]: fm({ id: "FND-090001", task: "unsolicited-finding", lease: "LSE-000007", targets: ["SPC-other"] }) },
        { taskTargets: ["SPC-root"] },
      ),
    ).toEqual([]);
  });
});

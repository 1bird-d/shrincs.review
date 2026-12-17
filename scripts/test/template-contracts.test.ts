// Backlog Dec 16 template fixes: plain-writing sections in finding templates, GRV and proposal ID reservations,
// and template version headers matching the current protocol.
import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { PLAIN_SECTIONS, PLAIN_WORDS_HEADINGS, parsePlainSections } from "../../checker/src/plain-writing.ts";

const ROOT = resolve(import.meta.dirname, "..", "..");
const TEMPLATES = join(ROOT, "protocol", "templates");
const read = (f: string) => readFileSync(join(TEMPLATES, f), "utf8");
const files = readdirSync(TEMPLATES).filter((f) => f.endsWith(".md")).sort();

describe("finding templates: plain words first", () => {
  const findingTemplates = ["area-review.md", "lead-research.md", "refute-attempt.md", "unsolicited-finding.md"];

  it("teaches the five opening sections the checker requires", () => {
    for (const file of findingTemplates) {
      const text = read(file);
      expect(text, file).toContain("## Writing the finding: plain words first");
      const skeleton = /```markdown\n([\s\S]*?)\n```/.exec(text)?.[1];
      expect(skeleton, file).toBeTruthy();
      const parsed = parsePlainSections(skeleton!);
      expect(parsed, file).not.toBeNull();
      expect(Object.keys(parsed!.sections), file).toEqual(PLAIN_SECTIONS.map((s) => s.key));
      expect(parsed!.words, file).toBe("");
      for (const heading of [...PLAIN_SECTIONS.map((s) => s.heading), PLAIN_WORDS_HEADINGS[0]]) {
        expect(skeleton!, file).toContain(`## ${heading}`);
      }
      expect(text, file).toContain("40 to 250 words");
      expect(text, file).toContain("at most 110 characters");
      expect(text, file).toContain("Words I introduce");
    }
  });
});

describe("templates: reserve record IDs before opening the PR", () => {
  it("lead-research and refute-attempt reserve GRV IDs with POST /api/v1/ids/reserve", () => {
    for (const file of ["lead-research.md", "refute-attempt.md"]) {
      const text = read(file);
      expect(text, file).toMatch(/POST \/api\/v1\/ids\/reserve.*"prefix":"GRV"/);
      expect(text, file).toMatch(/before (opening|the PR)/i);
      expect(text, file).toContain("do not choose a number by hand");
      expect(text, file).toMatch(/graveyard\/GRV-<id>\.md[^\n]*returned by `POST \/api\/v1\/ids\/reserve`/);
    }
  });

  it("triage reserves TASK and LEAD IDs and keeps proposals unsubmitted when reservation fails", () => {
    const text = read("triage.md");
    expect(text).toContain("POST /api/v1/ids/reserve");
    expect(text).toContain('{"prefix":"TASK","count":1}');
    expect(text).toContain('{"prefix":"LEAD","count":1}');
    expect(text).toContain("no `lease` field");
    expect(text).toContain("do not choose a free number by hand");
    expect(text).toContain("leave the proposal unsubmitted");
    expect(text).toContain("id-not-reserved");
  });
});

describe("lead-research single-PR finding closure (#42787) and finding-review scope rules (#40738)", () => {
  it("lead-research.md and generate-templates.ts do not force a null-result graveyard PR after a finding PR", () => {
    const lr = read("lead-research.md");
    expect(lr).not.toContain("Submit any findings (finding form), then close with a `null-result` graveyard PR");
    expect(lr).toContain("Do NOT submit a `null-result` graveyard PR");
    expect(lr).toContain('"closing": true');
    expect(lr).toContain('POST /api/v1/leases/<id>/submissions');
    expect(lr).toContain('POST /api/v1/leases/<id>/release');
    expect(lr).toContain('{"reason":"submitted"}');

    const seedGen = readFileSync(join(ROOT, "scripts", "seed", "generate-templates.ts"), "utf8");
    expect(seedGen).not.toContain("Submit any findings (finding form), then close with a `null-result` graveyard PR");
    expect(seedGen).toContain("do NOT submit a `null-result` graveyard PR");
    expect(seedGen).toContain('\\"closing\\": true');
    expect(seedGen).toContain('{\\"reason\\":\\"submitted\\"}');
  });

  it("finding-review.md documents out-of-scope verdict rules for non-corpus bitcoin-dev and excluded pins", () => {
    const fr = read("finding-review.md");
    expect(fr).toContain("### Scope and verdict rules");
    expect(fr).toContain("`out-of-scope`");
    expect(fr).toContain("shrincsnet/bitcoin-dev");
    expect(fr).toContain("bitcoin-qt");
    expect(fr).toContain("replenish.excluded_pin_keys");
    expect(fr).toContain("checker/src/finding-scope.ts");
    expect(fr).toContain("`trivial`");
    expect(fr).toContain("§7.3");
    expect(fr).toContain("§10.2");
  });

  it("CONTRIBUTING.md documents single-PR finding closure (#42787) and bulk-seed ID recheck (#37192)", () => {
    const contrib = readFileSync(join(ROOT, "CONTRIBUTING.md"), "utf8");
    expect(contrib).toContain('"closing": true');
    expect(contrib).toContain('POST /api/v1/leases/<id>/release');
    expect(contrib).toContain('{"reason":"submitted"}');
    expect(contrib).toContain("do **not** open a separate `null-result` graveyard PR");
    expect(contrib).toContain("do not expire in the Task");
    expect(contrib).toContain("bulk-seed");
    expect(contrib).toContain("recheck `main`");
  });
});

describe("template version headers", () => {
  it("all 17 templates name the current protocol version", () => {
    const protocol = readFileSync(join(ROOT, "protocol", "protocol.txt"), "utf8");
    const version = /^Version: (\S+)$/m.exec(protocol)?.[1];
    expect(version).toBeTruthy();
    expect(files.length).toBe(17);
    for (const file of files) {
      const text = read(file);
      expect(text, file).toContain(`Template version: ${version} (protocol ${version}).`);
      expect(text, file).not.toContain("Template version: 0.3.0");
    }
  });
});

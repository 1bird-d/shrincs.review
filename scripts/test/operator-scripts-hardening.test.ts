// Regression tests for #62316 (campaign scripts input validation, site/build.ts dangerous --outDir guard)
// and #37192 (bulk-seed safety buffer documentation).
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { validateInitManifest } from "../campaigns/init.ts";
import { parseStartId, validateSeedManifest } from "../campaigns/seed.ts";
import { parseOutDirArg, resolveSafeOutDir } from "../site/build.ts";

const ROOT = resolve(import.meta.dirname, "..", "..");
const SITE_DIR = join(ROOT, "site");

function baseCampaignYaml(overrides: {
  id?: string;
  owner?: string;
  pin_key?: string;
  repo?: string;
  commit?: string;
  zero_outside_writes?: string;
} = {}): string {
  return `id: ${JSON.stringify(overrides.id ?? "demo-camp")}
title: "Demo Campaign"
status: "active"
owner: ${overrides.owner ?? "6456095"}
stratum: "core-protocol"
subject: "analysis"
targets:
  - pin_key: ${JSON.stringify(overrides.pin_key ?? "ext-demo")}
    repo: ${JSON.stringify(overrides.repo ?? "example/demo")}
    commit: ${JSON.stringify(overrides.commit ?? "a".repeat(40))}
    constant_time_claim: false
seeding:
  seed_count: 1
  task_kind: "lead-research"
  min_tier: "T1"
  slots: 1
  priority: 75
  skill_tracks: ["engineering"]
  scope_author_maintainer: true
fan_out:
  enabled: false
  max_depth: 0
  per_task_min: 0
  per_task_max: 0
  child_priority: 70
  child_slots: 1
  child_inline_prompt: false
  terminal_follow_ups: "forbid"
  total_task_cap: 10
  bypass_daily_asker_cap: false
dispatch:
  replenish_auto_source: false
safety:
  zero_outside_writes: ${overrides.zero_outside_writes ?? "true"}
  allow_local_execution: "none"
`;
}

describe("scripts/campaigns/seed.ts hardening (#62316, #37192)", () => {
  it("parseStartId rejects NaN, floats, zero, negative, and non-numeric values", () => {
    for (const bad of [undefined, "", "abc", "5.5", "0", "-1", "1e5", " 42", "42 ", "Infinity", "NaN"]) {
      expect(parseStartId(bad), String(bad)).toBeNull();
    }
    expect(parseStartId("1")).toBe(1);
    expect(parseStartId("45401")).toBe(45401);
  });

  it("CLI rejects --start-id abc and --start-id 5.5 with usage exit 2", () => {
    const tmp = mkdtempSync(join(tmpdir(), "shrincs-seed-cli-"));
    try {
      const qPath = join(tmp, "q.json");
      writeFileSync(qPath, "[]\n", "utf8");
      const manifest = join(ROOT, "campaigns/bdk-hashcover/campaign.yaml");
      for (const bad of ["abc", "5.5", "0", "-3"]) {
        const res = spawnSync(
          "bun",
          [join(ROOT, "scripts/campaigns/seed.ts"), manifest, "--questions", qPath, "--start-id", bad, "--dry-run"],
          { encoding: "utf8" },
        );
        expect(res.status, `bad=${bad} stderr=${res.stderr}`).toBe(2);
        expect(res.stderr).toContain("Usage:");
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("validateSeedManifest accepts live campaign manifests and rejects path traversal, git option injection, and bad owner", () => {
    for (const rel of ["campaigns/bdk-hashcover/campaign.yaml", "campaigns/ecc-primitives/campaign.yaml"]) {
      const res = validateSeedManifest(readFileSync(join(ROOT, rel), "utf8"), rel);
      expect(res.errors, rel).toEqual([]);
      expect(res.file?.data.id).toBeTruthy();
    }

    const valid = validateSeedManifest(baseCampaignYaml(), "campaigns/demo-camp/campaign.yaml");
    expect(valid.errors).toEqual([]);

    const badPinKey = validateSeedManifest(baseCampaignYaml({ pin_key: "../../evil" }), "campaigns/demo-camp/campaign.yaml");
    expect(badPinKey.file).toBeNull();
    expect(badPinKey.errors.some((e) => e.includes("campaign.target-pin-key"))).toBe(true);

    const badCommit = validateSeedManifest(baseCampaignYaml({ commit: "--upload-pack=sh" }), "campaigns/demo-camp/campaign.yaml");
    expect(badCommit.file).toBeNull();
    expect(badCommit.errors.some((e) => e.includes("campaign.target-commit"))).toBe(true);

    const badRepoTraversal = validateSeedManifest(baseCampaignYaml({ repo: "../evil" }), "campaigns/demo-camp/campaign.yaml");
    expect(badRepoTraversal.file).toBeNull();
    expect(badRepoTraversal.errors.some((e) => e.includes("campaign.target-repo"))).toBe(true);

    const badOwner = validateSeedManifest(baseCampaignYaml({ owner: '"1, evil"' }), "campaigns/demo-camp/campaign.yaml");
    expect(badOwner.file).toBeNull();
    expect(badOwner.errors.some((e) => e.includes("campaign.owner"))).toBe(true);

    const badSafety = validateSeedManifest(baseCampaignYaml({ zero_outside_writes: "false" }), "campaigns/demo-camp/campaign.yaml");
    expect(badSafety.file).toBeNull();
    expect(badSafety.errors.some((e) => e.includes("campaign.safety"))).toBe(true);
  });

  it("CLI rejects an invalid campaign manifest before loading the repo", () => {
    const tmp = mkdtempSync(join(tmpdir(), "shrincs-seed-manifest-"));
    try {
      const mPath = join(tmp, "campaign.yaml");
      const qPath = join(tmp, "q.json");
      writeFileSync(mPath, baseCampaignYaml({ pin_key: "../../evil", commit: "--option" }), "utf8");
      writeFileSync(qPath, "[]\n", "utf8");
      const res = spawnSync(
        "bun",
        [join(ROOT, "scripts/campaigns/seed.ts"), mPath, "--questions", qPath, "--dry-run"],
        { encoding: "utf8" },
      );
      expect(res.status).toBe(1);
      expect(res.stderr).toContain("Invalid campaign manifest");
      expect(res.stderr).toContain("campaign.target-pin-key");
      expect(res.stderr).toContain("campaign.target-commit");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe("scripts/campaigns/init.ts hardening (#62316)", () => {
  it("validateInitManifest accepts live manifests and rejects unsafe target fields", () => {
    for (const rel of ["campaigns/bdk-hashcover/campaign.yaml", "campaigns/ecc-primitives/campaign.yaml"]) {
      const res = validateInitManifest(readFileSync(join(ROOT, rel), "utf8"), rel);
      expect(res.errors, rel).toEqual([]);
    }

    const bad = validateInitManifest(
      baseCampaignYaml({ pin_key: "../escape", repo: "owner/repo --config", commit: "-r" }),
      "campaigns/demo-camp/campaign.yaml",
    );
    expect(bad.file).toBeNull();
    expect(bad.errors.some((e) => e.includes("campaign.target-pin-key"))).toBe(true);
    expect(bad.errors.some((e) => e.includes("campaign.target-repo"))).toBe(true);
    expect(bad.errors.some((e) => e.includes("campaign.target-commit"))).toBe(true);
  });

  it("CLI rejects an invalid manifest before invoking git or writing pins", () => {
    const tmp = mkdtempSync(join(tmpdir(), "shrincs-init-manifest-"));
    try {
      const mPath = join(tmp, "campaign.yaml");
      writeFileSync(mPath, baseCampaignYaml({ pin_key: "../escape", commit: "--upload-pack=x" }), "utf8");
      const res = spawnSync("bun", [join(ROOT, "scripts/campaigns/init.ts"), mPath], { encoding: "utf8" });
      expect(res.status).toBe(1);
      expect(res.stderr).toContain("Invalid campaign manifest");
      expect(res.stderr).toContain("campaign.target-pin-key");
      expect(res.stderr).toContain("campaign.target-commit");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe("scripts/site/build.ts dangerous outDir guard (#62316)", () => {
  it("parseOutDirArg parses --outDir forms and rejects missing value", () => {
    expect(parseOutDirArg(["--outDir", "dist-test"], undefined)).toEqual({ outDir: "dist-test", passthrough: [] });
    expect(parseOutDirArg(["--outDir=dist-eq", "--verbose"], undefined)).toEqual({
      outDir: "dist-eq",
      passthrough: ["--verbose"],
    });
    expect(parseOutDirArg([], "custom-dist")).toEqual({ outDir: "custom-dist", passthrough: [] });
    expect(() => parseOutDirArg(["--outDir"], undefined)).toThrow(/--outDir requires a value/);
  });

  it("resolveSafeOutDir rejects SITE_DIR, REPO_ROOT, ancestors, root, and empty strings", () => {
    for (const dangerous of [".", "./", "", "  ", "..", "../..", "/", "../site", SITE_DIR, ROOT]) {
      expect(() => resolveSafeOutDir(dangerous, SITE_DIR, ROOT), `dangerous=${dangerous}`).toThrow(/Refusing/);
    }
    expect(resolveSafeOutDir("dist", SITE_DIR, ROOT)).toBe(join(SITE_DIR, "dist"));
    expect(resolveSafeOutDir("dist-sample", SITE_DIR, ROOT)).toBe(join(SITE_DIR, "dist-sample"));
    expect(resolveSafeOutDir("/tmp/shrincs-site-dist", SITE_DIR, ROOT)).toBe("/tmp/shrincs-site-dist");
  });

  it("CLI refuses --outDir . and SITE_OUT_DIR=.. without deleting site/", () => {
    const resDot = spawnSync("bun", [join(ROOT, "scripts/site/build.ts"), "--outDir", "."], { encoding: "utf8" });
    expect(resDot.status).not.toBe(0);
    expect(resDot.stderr).toContain("Refusing to clean dangerous outDir");
    expect(existsSync(join(SITE_DIR, "astro.config.mjs"))).toBe(true);

    const resParent = spawnSync("bun", [join(ROOT, "scripts/site/build.ts")], {
      encoding: "utf8",
      env: { ...process.env, SITE_OUT_DIR: ".." },
    });
    expect(resParent.status).not.toBe(0);
    expect(resParent.stderr).toContain("Refusing to clean dangerous outDir");
    expect(existsSync(join(SITE_DIR, "astro.config.mjs"))).toBe(true);
  });
});

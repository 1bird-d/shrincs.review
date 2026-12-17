// Regression tests for lane `task-pin-data`:
// Issues #43694, #57162, #58711, #58722, #58828, #59813, #60424,
// #61740, #62014, #62689, #63038, #64124, #64362.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { parseFrontMatter } from "../src/frontmatter.ts";
import type { PinFrontMatter, PinRef } from "../src/model.ts";
import { buildPinMap, checkNodePinCitations } from "../src/pins.ts";
import { ROOT } from "./fixtures.ts";

function readDoc(rel: string) {
  const raw = readFileSync(join(ROOT, rel), "utf8");
  const parsed = parseFrontMatter(raw, rel);
  return { raw, data: parsed.data as Record<string, unknown>, body: parsed.body };
}

function loadPins(rels: string[]) {
  const pins = rels.map((rel) => readDoc(rel).data as unknown as PinFrontMatter);
  return buildPinMap(pins);
}

const PIN_MAP = loadPins([
  "baseline/R4/PIN-R4-bip.md",
  "baseline/R4/PIN-R4-net-node.md",
  "baseline/external/PIN-EXT-ext-aws-lc-p521.md",
  "baseline/external/PIN-EXT-ext-golditree-bips.md",
  "baseline/external/PIN-EXT-ext-libdecaf.md",
  "baseline/external/PIN-EXT-ext-rfc9496-decaf448.md",
  "baseline/external/PIN-EXT-ext-s2n-bignum-p521.md",
  "baseline/external/PIN-EXT-ext-schnorr448.md",
]);

const checkPins = (rel: string, baseline: string, refs: PinRef[]) =>
  checkNodePinCitations(rel, baseline, refs, PIN_MAP).map((i) => `${i.level}:${i.rule}`);

describe("task-pin-data cleanout regressions", () => {
  it("#43694: PIN-R4-bip qualifies PR 2407 head and upstream state as a pin-time snapshot without mutating pin hashes", () => {
    const { data, body } = readDoc("baseline/R4/PIN-R4-bip.md");
    expect(data.commit).toBe("7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de");
    expect(data.date_pinned).toBe("2026-12-14");
    expect(Object.keys(data.paths as Record<string, string>)).toHaveLength(11);
    expect(String(data.summary)).toContain("at pin time (2026-12-14");
    expect(String(data.role)).toContain("at pin time 2026-12-14");
    expect(String(data.upstream_state)).toContain("snapshot at pin time 2026-12-14");
    expect(body).toContain("head at pin time 2026-12-14");
    expect(body).toContain("snapshot at pin time 2026-12-14");
  });

  it("#57162: PIN-EXT-ext-aws-lc-p521 inventories verified crypto/fipsmodule/ec/felem.c blob", () => {
    const { data, body } = readDoc("baseline/external/PIN-EXT-ext-aws-lc-p521.md");
    const paths = data.paths as Record<string, string>;
    expect(paths["crypto/fipsmodule/ec/felem.c"]).toBe("f1a368010fb566b442972de37c9a2e5e66aa39e0");
    expect(Object.keys(paths)).toHaveLength(10);
    expect(body).toContain("Verified file blobs: 10");
    expect(body).toContain(
      "https://github.com/aws/aws-lc/blob/3b08e1a903935429bbcaeb7d7f16f137b216406e/crypto/fipsmodule/ec/felem.c",
    );
    expect(
      checkPins("graveyard/GRV-999999.md", "R4", [
        {
          pin: "PIN-EXT-ext-aws-lc-p521",
          path: "crypto/fipsmodule/ec/felem.c",
          blob: "f1a368010fb566b442972de37c9a2e5e66aa39e0",
        },
      ]),
    ).toEqual([]);
  });

  it("#64124 & #62689: SPC-nist-sp800-186-p521 anchors on first-party PIN-R4-net-node, cites SEC 2 §2.6.1, and states the 40-bit W_0 head rule", () => {
    const spc = readDoc("graph/spec/SPC-nist-sp800-186-p521.md");
    const pins = spc.data.pins as PinRef[];
    expect(pins.every((p) => p.pin === "PIN-R4-net-node")).toBe(true);
    expect(pins.some((p) => p.path === "src/crypto/p521.cpp")).toBe(true);
    expect(checkPins("graph/spec/SPC-nist-sp800-186-p521.md", "R4", pins)).toEqual([]);

    const links = spc.data.links as { type: string; target: string }[];
    expect(links.some((l) => l.type === "part-of" && l.target === "PIN-R4-net-node")).toBe(true);
    expect(links.some((l) => l.target === "PIN-EXT-ext-aws-lc-p521")).toBe(false);

    for (const rel of [
      "graph/spec/SPC-nist-sp800-186-p521.md",
      "graph/concepts/CON-ecc-primitives-p521-vs-decaf448.md",
      "graph/concepts/CON-lit-d09-bitcoin-pq-p521-shor.md",
    ]) {
      const { body } = readDoc(rel);
      expect(body).not.toContain("2.5.1");
      expect(body).toContain("2.6.1");
    }

    expect(spc.body).toContain("w = l - 160v - 1 = 40");
    expect(spc.body).toContain("mod 2^520");
    expect(spc.body).toContain("41-bit `W_0` head");

    const w2 = readDoc("tasks/TASK-074986.md");
    expect(String(w2.data.scope)).toContain("40-bit W_0 head, mod 2^520");
    expect(String(w2.data.scope)).toContain("41-bit W_0 head (mod 2^521) is non-canonical");
  });

  it("#58722: mis-pinned third-party production crypto tasks across leaked waves are paused", () => {
    for (const tid of [
      "TASK-056143",
      "TASK-056179",
      "TASK-058157",
      "TASK-058161",
      "TASK-058165",
      "TASK-058167",
      "TASK-058173",
      "TASK-058251",
      "TASK-061259",
      "TASK-056154",
      "TASK-057056",
      "TASK-057540",
      "TASK-057606",
    ]) {
      const { data } = readDoc(`tasks/${tid}.md`);
      expect(data.paused, `${tid} must be paused under CVD policy`).toBe(true);
    }
  });

  it("#61740: TASK-057678 binds to PIN-EXT-ext-schnorr448 include/schnorr448.h and remains active", () => {
    const { data, body } = readDoc("tasks/TASK-057678.md");
    expect(data.paused).not.toBe(true);
    expect(data.retired).not.toBe(true);
    const pins = data.pins as PinRef[];
    expect(pins).toEqual([
      {
        pin: "PIN-EXT-ext-schnorr448",
        path: "include/schnorr448.h",
        blob: "56882da8c8b8f608b5ac078170f5919a707eefa6",
        lines: "7-12",
        symbol: "Freestanding C99/C11 header dependencies",
      },
    ]);
    expect(data.targets).toEqual(["COD-ext-schnorr448-c-api", "IMP-ext-schnorr448", "SPC-golditree-schnorr448"]);
    expect(body).toContain("ext-schnorr448:include/schnorr448.h");
    expect(checkPins("tasks/TASK-057678.md", "R4", pins)).toEqual([]);
  });

  it("#62014: TASK-057740 rebinds to PIN-EXT-ext-libdecaf src/goldilocks.c and is paused under CVD policy", () => {
    const { data } = readDoc("tasks/TASK-057740.md");
    expect(data.paused).toBe(true);
    const pins = data.pins as PinRef[];
    expect(pins).toEqual([
      {
        pin: "PIN-EXT-ext-libdecaf",
        path: "src/goldilocks.c",
        blob: "0fb8205beadaa5ce65e237f6bc6362c3153a5ab2",
        lines: "937-939",
        symbol: "API_NS(point_mul_by_ratio_and_encode_like_eddsa)",
      },
    ]);
    expect(data.targets).toEqual(["COD-ext-libdecaf-goldilocks", "IMP-ext-libdecaf"]);
    expect(checkPins("tasks/TASK-057740.md", "R4", pins)).toEqual([]);
  });

  it("#64362: TASK-057532 binds to PIN-R4-net-node doc/p2mr-pqc.md and PIN-EXT-ext-golditree-bips bip-leafscript.md", () => {
    const pinDoc = readDoc("baseline/external/PIN-EXT-ext-golditree-bips.md");
    expect((pinDoc.data.paths as Record<string, string>)["bip-leafscript.md"]).toBe(
      "b951490480902225a865b700b78fc67902bfc650",
    );

    const { data, body } = readDoc("tasks/TASK-057532.md");
    const pins = data.pins as PinRef[];
    expect(pins.some((p) => p.pin === "PIN-R4-net-node" && p.path === "doc/p2mr-pqc.md" && p.lines === "142-156")).toBe(
      true,
    );
    expect(
      pins.some((p) => p.pin === "PIN-EXT-ext-golditree-bips" && p.path === "bip-leafscript.md" && p.lines === "222-235"),
    ).toBe(true);
    expect(data.targets).toEqual([
      "SPC-net-node-p521-schnorr",
      "SPC-golditree-schnorr448",
      "CON-ecc-primitives-p521-vs-decaf448",
    ]);
    expect(body).toContain("net-node:doc/p2mr-pqc.md");
    expect(checkPins("tasks/TASK-057532.md", "R4", pins)).toEqual([]);
  });

  it("#58711: TASK-055049 attaches lines 76-76 and symbol p_521 to bignum_mod_p521_9.ml", () => {
    const { data } = readDoc("tasks/TASK-055049.md");
    expect(data.paused).toBe(true);
    const pins = data.pins as PinRef[];
    const inv = pins.find((p) => p.path === "x86/proofs/bignum_inv_p521.ml");
    const mod = pins.find((p) => p.path === "x86/proofs/bignum_mod_p521_9.ml");
    expect(inv?.lines).toBeUndefined();
    expect(inv?.symbol).toBeUndefined();
    expect(mod?.lines).toBe("76-76");
    expect(mod?.symbol).toBe("p_521");
    expect(checkPins("tasks/TASK-055049.md", "R4", pins)).toEqual([]);
  });

  it("#58828: TASK-047832 and sibling TASK-047432 cite Decaf448 sections rather than ristretto255", () => {
    const t1 = readDoc("tasks/TASK-047832.md");
    const p1 = t1.data.pins as PinRef[];
    expect(p1[0]?.lines).toBe("664-674");
    expect(p1[0]?.symbol).toBe("### Decode {#decoding448}");
    expect(checkPins("tasks/TASK-047832.md", "R4", p1)).toEqual([]);

    const t2 = readDoc("tasks/TASK-047432.md");
    const p2 = t2.data.pins as PinRef[];
    expect(p2[0]?.lines).toBe("578-583");
    expect(p2[0]?.symbol).toBe("# decaf448 {#decaf448}");
    expect(checkPins("tasks/TASK-047432.md", "R4", p2)).toEqual([]);
  });

  it("#59813: TASK-073125 is paused with corrected p521-seed-01 metadata (and sibling TASK-073105 aligned)", () => {
    const t1 = readDoc("tasks/TASK-073125.md");
    expect(t1.data.paused).toBe(true);
    expect(String(t1.data.summary)).toContain("p521-seed-01");
    expect(t1.body).toContain("Slice: `p521-seed-01`");
    expect(t1.body).not.toContain("p521-seed-13");

    const t2 = readDoc("tasks/TASK-073105.md");
    expect(String(t2.data.summary)).toContain("p521-seed-01");
    expect(t2.body).toContain("Slice: `p521-seed-01`");
  });

  it("#60424: self-contradictory constant-time tasks on constant_time_claim:false PIN-R4-net-node are retired", () => {
    const pin = readDoc("baseline/R4/PIN-R4-net-node.md");
    expect(pin.data.constant_time_claim).toBe(false);
    for (const tid of ["TASK-051471", "TASK-049841", "TASK-050083", "TASK-082018", "TASK-082421"]) {
      const { data } = readDoc(`tasks/${tid}.md`);
      expect(data.retired, `${tid} must be retired`).toBe(true);
    }
  });

  it("#63038: GRV-052672 applies all verified factual errata while preserving immutable record links/follow_ups", () => {
    const { data, body } = readDoc("graveyard/GRV-052672.md");
    expect(data.task).toBe("TASK-074024");
    expect(data.lease).toBe("LSE-082954");
    expect(data.authors).toEqual([186049434]);
    expect(data.follow_ups).toHaveLength(2);
    expect(String(data.summary)).toContain("composite even group order");
    expect(String(data.where_it_broke)).toContain("Each cubic has exactly one rational root");
    expect(String(data.where_it_broke)).toContain("N is composite and N/2 is composite on both signs (N ≡ 2 mod 4, so 4 ∤ N)");
    expect(String(data.where_it_broke)).not.toContain("N/2 and N/4");
    const flatBody = body.replace(/\s+/g, " ");
    expect(flatBody).toContain("e63d89bae73750070db04b3c9c7fd45321a80a0f");
    expect(flatBody).not.toContain("e63d89ba73750070db04b3c9c7fd45321a80a0f");
    expect(flatBody).not.toContain("splits modulo p");
    expect(flatBody).not.toContain("The two criteria agree on S_462");
    expect(flatBody).toContain("fires on `N(+b)` but not on `N(-b)`");
    expect(flatBody).not.toContain("the orders computed here are consistent with it (`N(+b) + N(-b) = 2p + 2`)");
  });
});

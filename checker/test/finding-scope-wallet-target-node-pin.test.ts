// #57986: A generic node finding (no upgrade word, pinned only to unmodified Bitcoin Core files of PIN-R4-net-node)
// must not bypass Rule B2 (`finding.out-of-scope-generic-node`) by naming only a core-library target.
import { describe, expect, it } from "vitest";
import { checkFindingRecordScope } from "../src/finding-scope.ts";
import { parseBranch } from "../src/pr.ts";
import { policy } from "./fixtures.ts";

const branch = parseBranch("t/TASK-000001/7/FND-090001");
const GENERIC = {
  title: "CWallet coin selection rounds the fee down",
  summary: "Legacy wallet fee rounding in upstream code.",
  claim: "The wallet rounds the fee down by one unit.",
};
const NODE_PIN = { pin: "PIN-R4-net-node", path: "src/wallet/spend.cpp" };
const finding = (extra: Record<string, unknown>) => ({
  id: "FND-090001", task: "TASK-000001", finding_type: "impl-bug", claimed_severity: "low", ...GENERIC, links: [], ...extra,
});
const rules = (data: Record<string, unknown>) =>
  checkFindingRecordScope("findings/FND-090001/finding.md", data, { branch, policy }).map((i) => i.rule);

describe("generic node finding, pinned only to node files (#57986)", () => {
  it("control: with the node as target it is rejected", () => {
    expect(rules(finding({ targets: ["IMP-net-node"], pins: [NODE_PIN] }))).toContain("finding.out-of-scope-generic-node");
  });
  it("control (#55520): with node and wallet as targets it is rejected", () => {
    expect(rules(finding({ targets: ["IMP-net-node", "IMP-net-wallet"], pins: [NODE_PIN] }))).toContain("finding.out-of-scope-generic-node");
  });
  it("with the wallet as its only target it is rejected", () => {
    expect(rules(finding({ targets: ["IMP-net-wallet"], pins: [NODE_PIN] }))).toContain("finding.out-of-scope-generic-node");
  });
  it("with a wallet code node as its only target it is rejected", () => {
    expect(rules(finding({ targets: ["COD-net-wallet-state"], pins: [NODE_PIN] }))).toContain("finding.out-of-scope-generic-node");
  });
  it("with miniscript as its only target it is rejected", () => {
    expect(rules(finding({ targets: ["IMP-net-miniscript"], pins: [NODE_PIN] }))).toContain("finding.out-of-scope-generic-node");
  });
  it("control: a wallet finding pinned to the wallet, which cites the node, stays exempt", () => {
    const data = finding({
      targets: ["IMP-net-wallet"],
      pins: [{ pin: "PIN-R4-net-wallet", path: "crates/wallet/src/psbt/mod.rs" }],
      links: [{ type: "cites", target: "IMP-net-node" }],
    });
    expect(rules(data)).toEqual([]);
  });
  it("control: a wallet finding that pins a node file beside its wallet pins stays exempt", () => {
    const data = finding({
      targets: ["IMP-net-wallet"],
      pins: [{ pin: "PIN-R4-net-wallet", path: "crates/wallet/src/psbt/mod.rs" }, NODE_PIN],
    });
    expect(rules(data)).toEqual([]);
  });
});

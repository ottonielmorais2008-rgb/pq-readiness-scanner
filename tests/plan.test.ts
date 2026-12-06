import { describe, expect, it } from "vitest";
import { buildRulesPlan } from "../src/lib/plan";
import { scanFiles } from "../src/lib/scan";

const files = [
  { path: "src/tls.ts", content: `createECDH("prime256v1");\ncreateECDH("secp384r1");\ncrypto.createHash("md5");` },
  { path: "src/sign.ts", content: `jwt.sign(p, k, { algorithm: "ES256" });\nconst alg = "Ed25519";` },
  { path: "src/keys.py", content: `key = RSA.generate(1024)` },
];

describe("buildRulesPlan", () => {
  const { findings } = scanFiles(files);
  const plan = buildRulesPlan(findings);

  it("orders weak-today findings first, then key exchange, then signatures, then low urgency", () => {
    const titles = plan.steps.map((step) => step.title);
    expect(titles[0]).toMatch(/^(Public key under 2048 bits|MD5)/);
    expect(titles.findIndex((t) => t.startsWith("ECDH"))).toBeLessThan(titles.findIndex((t) => t.startsWith("ECDSA")));
    expect(titles.findIndex((t) => t.startsWith("ECDSA"))).toBeLessThan(titles.findIndex((t) => t.startsWith("Ed25519")));
    expect(plan.steps.map((s) => s.priority)).toEqual(plan.steps.map((_, i) => i + 1));
  });

  it("groups every place that uses the same algorithm", () => {
    const ecdh = plan.steps.find((step) => step.title.startsWith("ECDH"))!;
    expect(ecdh.title).toBe("ECDH / ECDHE: 2 places in 1 file");
    expect(ecdh.findingIds).toHaveLength(2);
  });

  it("covers every finding exactly once", () => {
    const covered = plan.steps.flatMap((step) => step.findingIds).sort();
    expect(covered).toEqual(findings.map((f) => f.id).sort());
    expect(new Set(covered).size).toBe(covered.length);
  });

  it("names the replacement and marks the source as rules", () => {
    expect(plan.source).toBe("rules");
    expect(plan.steps.find((s) => s.title.startsWith("ECDH"))!.action).toContain("ML-KEM");
    expect(plan.steps.find((s) => s.title.startsWith("ECDSA"))!.action).toContain("ML-DSA");
    expect(plan.uncovered).toEqual([]);
  });

  it("handles no findings and carries a notice", () => {
    const empty = buildRulesPlan([], "note");
    expect(empty.steps).toEqual([]);
    expect(empty.summary).toMatch(/nothing to migrate/);
    expect(empty.notice).toBe("note");
  });

  it("counts singular and plural correctly", () => {
    const one = buildRulesPlan(scanFiles([{ path: "a.ts", content: `createHash("sha1")` }]).findings);
    expect(one.steps[0]!.title).toBe("SHA-1: 1 place in 1 file");
    expect(one.summary).toMatch(/^1 finding:/);
  });
});

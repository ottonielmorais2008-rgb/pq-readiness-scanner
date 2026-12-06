import { describe, expect, it } from "vitest";
import { requestAiPlan } from "../src/lib/client";
import { buildRulesPlan } from "../src/lib/plan";
import { buildMarkdownReport } from "../src/lib/report";
import { scanFiles } from "../src/lib/scan";
import { mockResponse } from "./helpers";

const { findings, summary } = scanFiles([{ path: "src/a|b.ts", content: `createHash("md5");\ncreateECDH("x");` }]);

describe("buildMarkdownReport", () => {
  it("lists findings and the plan, escaping table pipes", () => {
    const md = buildMarkdownReport("o/r", findings, summary, buildRulesPlan(findings));
    expect(md).toContain("# Post-quantum readiness: o/r");
    expect(md).toContain("2 finding(s) in 1 of 1 scanned file(s)");
    expect(md).toContain("`src/a\\|b.ts:2`");
    expect(md).toContain("## Migration plan (rules-only)");
    expect(md).toMatch(/1\. \*\*/);
  });

  it("says so when there are no findings", () => {
    const empty = scanFiles([{ path: "a.ts", content: "const a = 1;" }]);
    expect(buildMarkdownReport("x", empty.findings, empty.summary, buildRulesPlan(empty.findings))).toContain("No findings.");
  });
});

describe("requestAiPlan", () => {
  it("posts only ids, rules, files, lines and levels, capped at 150", async () => {
    let body = "";
    const fetchFn = (async (_url: string | URL | Request, init?: RequestInit) => {
      body = String(init?.body);
      return mockResponse(200, buildRulesPlan(findings));
    }) as typeof fetch;
    const many = Array.from({ length: 200 }, (_, i) => ({ ...findings[0]!, id: `F${i + 1}` }));
    await requestAiPlan(many, fetchFn);
    const sent = JSON.parse(body).findings as Record<string, unknown>[];
    expect(sent).toHaveLength(150);
    expect(Object.keys(sent[0]!).sort()).toEqual(["file", "id", "level", "line", "ruleId"]);
  });

  it("throws the server's error message", async () => {
    const fetchFn = (async () => mockResponse(429, { error: "Too many requests." })) as typeof fetch;
    await expect(requestAiPlan(findings, fetchFn)).rejects.toThrow("Too many requests.");
  });

  it("throws on a non-plan answer", async () => {
    const fetchFn = (async () => mockResponse(200, { nope: true })) as typeof fetch;
    await expect(requestAiPlan(findings, fetchFn)).rejects.toThrow(/HTTP 200/);
  });
});

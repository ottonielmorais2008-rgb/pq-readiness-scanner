import { beforeEach, describe, expect, it } from "vitest";
import { executePrioritize, handlePrioritizeHttp, PRIORITIZE_ATTEMPTS, PRIORITIZE_LIMIT } from "../src/lib/api";
import {
  buildUserPrompt,
  extractJson,
  finalizeModelOutput,
  isUngrounded,
  prioritizeInputSchema,
  type PrioritizeInput,
} from "../src/lib/prioritize";
import { resetRateLimit } from "../src/lib/rate-limit";
import { mockResponse } from "./helpers";

const input: PrioritizeInput = {
  findings: [
    { id: "F1", ruleId: "md5", file: "src/hash.ts", line: 4, level: "high" },
    { id: "F2", ruleId: "ecdh", file: "src/tls.ts", line: 10, level: "high" },
    { id: "F3", ruleId: "ecdsa", file: "src/sign.ts", line: 7, level: "medium" },
  ],
};

const goodReply = JSON.stringify({
  summary: "Fix the MD5 use first, then move key exchange to ML-KEM, then signatures.",
  steps: [
    { title: "Replace MD5", findingIds: ["F1"], action: "Use SHA-256 in src/hash.ts.", rationale: "MD5 is broken today." },
    { title: "Move ECDH to ML-KEM", findingIds: ["F2"], action: "Adopt ML-KEM (FIPS 203), hybrid with X25519 first.", rationale: "Recorded traffic can be decrypted later." },
    { title: "Plan signature migration", findingIds: ["F3"], action: "Move to ML-DSA (FIPS 204).", rationale: "Signatures are less urgent." },
  ],
});

function geminiReply(text: string) {
  return mockResponse(200, { candidates: [{ content: { parts: [{ text }] } }] });
}

const env = { GEMINI_API_KEY: "test-key" };
const noSleep = async () => undefined;

beforeEach(() => resetRateLimit());

describe("prioritizeInputSchema", () => {
  it("accepts valid findings and rejects unknown rules, bad ids and empty lists", () => {
    expect(prioritizeInputSchema.safeParse(input).success).toBe(true);
    expect(prioritizeInputSchema.safeParse({ findings: [] }).success).toBe(false);
    expect(prioritizeInputSchema.safeParse({ findings: [{ ...input.findings[0], ruleId: "made-up" }] }).success).toBe(false);
    expect(prioritizeInputSchema.safeParse({ findings: [{ ...input.findings[0], id: "x1" }] }).success).toBe(false);
    expect(prioritizeInputSchema.safeParse({ findings: [{ ...input.findings[0], level: "critical" }] }).success).toBe(false);
  });

  it("limits the number of findings", () => {
    const many = Array.from({ length: 151 }, (_, i) => ({ ...input.findings[0]!, id: `F${i + 1}` }));
    expect(prioritizeInputSchema.safeParse({ findings: many }).success).toBe(false);
  });
});

describe("buildUserPrompt", () => {
  it("lists only the matched rules and every finding, with no source code", () => {
    const prompt = buildUserPrompt(input);
    expect(prompt).toContain("- md5: MD5 (weak today, hash)");
    expect(prompt).toContain("F2 | high | ecdh | src/tls.ts:10");
    expect(prompt).not.toContain("- rsa:");
  });
});

describe("extractJson", () => {
  it("reads plain and fenced JSON and rejects text", () => {
    expect(extractJson('{"a":1}')).toEqual({ a: 1 });
    expect(extractJson('Here you go:\n```json\n{"a":2}\n```')).toEqual({ a: 2 });
    expect(() => extractJson("nothing")).toThrow();
  });
});

describe("isUngrounded", () => {
  const files = new Set(["src/hash.ts"]);
  it("flags unknown files and years, allows known files and key sizes", () => {
    expect(isUngrounded("Edit src/hash.ts now", files)).toBe(false);
    expect(isUngrounded("Edit hash.ts now", files)).toBe(false);
    expect(isUngrounded("Edit other.ts now", files)).toBe(true);
    expect(isUngrounded("Finish by 2030", files)).toBe(true);
    expect(isUngrounded("Use at least 3072 bits instead of 2048 bits", files)).toBe(false);
    expect(isUngrounded("Move away from 2048-bit keys", files)).toBe(false);
    expect(isUngrounded("Follow FIPS 203 and FIPS 204", files)).toBe(false);
  });
});

describe("finalizeModelOutput", () => {
  it("keeps grounded steps in the model's order and covers every finding", () => {
    const plan = finalizeModelOutput(input, goodReply);
    expect(plan.source).toBe("gemini");
    expect(plan.steps.map((s) => s.findingIds)).toEqual([["F1"], ["F2"], ["F3"]]);
    expect(plan.steps.map((s) => s.priority)).toEqual([1, 2, 3]);
    expect(plan.uncovered).toEqual([]);
    expect(plan.notice).toBeUndefined();
  });

  it("drops unknown finding ids and reports uncovered findings", () => {
    const reply = JSON.stringify({
      summary: "s",
      steps: [{ title: "a", findingIds: ["F1", "F99"], action: "Use SHA-256.", rationale: "r" }],
    });
    const plan = finalizeModelOutput(input, reply);
    expect(plan.steps[0]!.findingIds).toEqual(["F1"]);
    expect(plan.uncovered).toEqual(["F2", "F3"]);
    expect(plan.notice).toMatch(/2 finding/);
  });

  it("drops steps that only cite unknown ids, mention unknown files or give years", () => {
    const reply = JSON.stringify({
      summary: "s",
      steps: [
        { title: "ghost", findingIds: ["F42"], action: "x", rationale: "r" },
        { title: "wrong file", findingIds: ["F2"], action: "Edit src/other.ts.", rationale: "r" },
        { title: "dated", findingIds: ["F3"], action: "Do it before 2030.", rationale: "r" },
        { title: "ok", findingIds: ["F1"], action: "Use SHA-256.", rationale: "r" },
      ],
    });
    const plan = finalizeModelOutput(input, reply);
    expect(plan.steps.map((s) => s.title)).toEqual(["ok"]);
    expect(plan.uncovered).toEqual(["F2", "F3"]);
  });

  it("uses each finding in one step only", () => {
    const reply = JSON.stringify({
      summary: "s",
      steps: [
        { title: "a", findingIds: ["F1", "F2"], action: "x", rationale: "r" },
        { title: "b", findingIds: ["F2", "F3"], action: "y", rationale: "r" },
      ],
    });
    const plan = finalizeModelOutput(input, reply);
    expect(plan.steps.map((s) => s.findingIds)).toEqual([["F1", "F2"], ["F3"]]);
  });

  it("replaces a summary that states a year", () => {
    const reply = JSON.stringify({
      summary: "Everything must be done by 2031.",
      steps: [{ title: "a", findingIds: ["F1", "F2", "F3"], action: "x", rationale: "r" }],
    });
    expect(finalizeModelOutput(input, reply).summary).toMatch(/3 findings/);
  });

  it("rejects replies with the wrong shape or no grounded step", () => {
    expect(() => finalizeModelOutput(input, JSON.stringify({ summary: "s" }))).toThrow();
    expect(() => finalizeModelOutput(input, JSON.stringify({ summary: "s", steps: [{ title: "a", findingIds: ["F77"], action: "x", rationale: "r" }] }))).toThrow(/grounded/);
  });
});

describe("executePrioritize", () => {
  it("returns the Gemini plan and sends the key in a header, not the URL", async () => {
    const calls: { url: string; init: RequestInit }[] = [];
    const fetchFn = (async (url: string | URL | Request, init?: RequestInit) => {
      calls.push({ url: String(url), init: init ?? {} });
      return geminiReply(goodReply);
    }) as typeof fetch;
    const result = await executePrioritize(input, { env, fetchFn, sleep: noSleep });
    expect(result.ok && result.plan.source).toBe("gemini");
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).not.toContain("test-key");
    expect((calls[0]!.init.headers as Record<string, string>)["x-goog-api-key"]).toBe("test-key");
    expect(String(calls[0]!.init.body)).toContain("F2 | high | ecdh | src/tls.ts:10");
    expect(calls[0]!.url).toContain("models/gemini-3.5-flash-lite:generateContent");
  });

  it("falls back to the rules-only plan without a key, and never calls the model", async () => {
    let called = false;
    const fetchFn = (async () => {
      called = true;
      return geminiReply(goodReply);
    }) as typeof fetch;
    const result = await executePrioritize(input, { env: {}, fetchFn });
    expect(called).toBe(false);
    expect(result.ok && result.plan.source).toBe("rules");
    expect(result.ok && result.plan.notice).toMatch(/No Gemini key/);
    expect(result.ok && result.plan.steps.flatMap((s) => s.findingIds).sort()).toEqual(["F1", "F2", "F3"]);
  });

  it("retries after a 503 and then succeeds", async () => {
    let count = 0;
    const fetchFn = (async () => {
      count += 1;
      return count === 1 ? mockResponse(503, { error: "busy" }) : geminiReply(goodReply);
    }) as typeof fetch;
    const result = await executePrioritize(input, { env, fetchFn, sleep: noSleep });
    expect(count).toBe(2);
    expect(result.ok && result.plan.source).toBe("gemini");
  });

  it("falls back after repeated failures or unusable answers", async () => {
    let count = 0;
    const fetchFn = (async () => {
      count += 1;
      return count % 2 ? mockResponse(500, {}) : geminiReply("I cannot help");
    }) as typeof fetch;
    const result = await executePrioritize(input, { env, fetchFn, sleep: noSleep });
    expect(count).toBe(PRIORITIZE_ATTEMPTS);
    expect(result.ok && result.plan.source).toBe("rules");
    expect(result.ok && result.plan.notice).toMatch(/did not return a usable answer/);
  });

  it("rejects invalid bodies", async () => {
    const result = await executePrioritize({ findings: "nope" }, { env });
    expect(result).toMatchObject({ ok: false, status: 400 });
  });
});

describe("handlePrioritizeHttp", () => {
  function res() {
    const out: { status: number; body: unknown; headers: Record<string, string> } = { status: 200, body: undefined, headers: {} };
    const wrapper = {
      status(code: number) {
        out.status = code;
        return wrapper;
      },
      json(body: unknown) {
        out.body = body;
      },
      setHeader(name: string, value: string) {
        out.headers[name] = value;
      },
    };
    return { out, wrapper };
  }

  it("answers OPTIONS and rejects other methods", async () => {
    const options = res();
    await handlePrioritizeHttp({ method: "OPTIONS", headers: {} }, options.wrapper, { env: {} });
    expect(options.out.status).toBe(204);
    const get = res();
    await handlePrioritizeHttp({ method: "GET", headers: {} }, get.wrapper, { env: {} });
    expect(get.out.status).toBe(405);
  });

  it("rejects oversized and malformed bodies", async () => {
    const big = res();
    await handlePrioritizeHttp({ method: "POST", headers: { "content-length": "999999" }, body: "{}" }, big.wrapper, { env: {} });
    expect(big.out.status).toBe(413);
    const bad = res();
    await handlePrioritizeHttp({ method: "POST", headers: {}, body: "{nope" }, bad.wrapper, { env: {} });
    expect(bad.out.status).toBe(400);
  });

  it("returns the plan with no-store caching", async () => {
    const ok = res();
    await handlePrioritizeHttp({ method: "POST", headers: { "x-forwarded-for": "1.1.1.1" }, body: JSON.stringify(input) }, ok.wrapper, { env: {} });
    expect(ok.out.status).toBe(200);
    expect(ok.out.headers["Cache-Control"]).toBe("no-store");
    expect((ok.out.body as { source: string }).source).toBe("rules");
  });

  it("rate-limits per IP", async () => {
    const now = Date.now();
    for (let i = 0; i < PRIORITIZE_LIMIT; i += 1) {
      const r = res();
      await handlePrioritizeHttp({ method: "POST", headers: { "x-forwarded-for": "2.2.2.2" }, body: JSON.stringify(input) }, r.wrapper, { env: {}, now });
      expect(r.out.status).toBe(200);
    }
    const blocked = res();
    await handlePrioritizeHttp({ method: "POST", headers: { "x-forwarded-for": "2.2.2.2" }, body: JSON.stringify(input) }, blocked.wrapper, { env: {}, now });
    expect(blocked.out.status).toBe(429);
    const other = res();
    await handlePrioritizeHttp({ method: "POST", headers: { "x-forwarded-for": "3.3.3.3" }, body: JSON.stringify(input) }, other.wrapper, { env: {}, now });
    expect(other.out.status).toBe(200);
  });
});

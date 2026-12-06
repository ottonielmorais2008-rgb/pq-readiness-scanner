import { callGemini, getGeminiApiKey, getModelId, type EnvMap } from "./gemini.js";
import { cors, methodOf, readJsonBody, tooLarge, type HttpRequest, type HttpResponse } from "./http.js";
import type { MigrationPlan } from "./plan.js";
import { buildUserPrompt, fallbackPlan, finalizeModelOutput, PRIORITIZE_SYSTEM, prioritizeInputSchema } from "./prioritize.js";
import { allow, clientIp } from "./rate-limit.js";

export interface ApiDeps {
  env?: EnvMap;
  fetchFn?: typeof fetch;
  now?: number;
  sleep?: (ms: number) => Promise<void>;
}

export const PRIORITIZE_ATTEMPTS = 3;
export const PRIORITIZE_LIMIT = 8;
const defaultSleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

function guard(req: HttpRequest, res: HttpResponse, limit: number, now?: number): boolean {
  cors(res);
  const method = methodOf(req);
  if (method === "OPTIONS") {
    res.status(204).json(null);
    return false;
  }
  if (method !== "POST") {
    res.setHeader?.("Allow", "POST, OPTIONS");
    res.status(405).json({ error: "Use POST." });
    return false;
  }
  if (tooLarge(req)) {
    res.status(413).json({ error: "Request body is too large." });
    return false;
  }
  const ip = clientIp(req.headers ?? {}, req.socket?.remoteAddress);
  if (!allow(`prioritize:${ip}`, limit, 60_000, now)) {
    res.status(429).json({ error: "Too many requests. Wait a minute and try again." });
    return false;
  }
  return true;
}

export async function executePrioritize(
  body: unknown,
  deps: ApiDeps = {},
): Promise<{ ok: true; plan: MigrationPlan } | { ok: false; status: number; error: string }> {
  const parsed = prioritizeInputSchema.safeParse(body);
  if (!parsed.success) return { ok: false, status: 400, error: "Send 1 to 150 findings with an id, rule, file, line and level." };
  const input = parsed.data;
  const env = deps.env ?? process.env;
  const apiKey = getGeminiApiKey(env);
  if (!apiKey) return { ok: true, plan: fallbackPlan(input, "No Gemini key is configured, so this is the built-in rules-only plan.") };
  const system = PRIORITIZE_SYSTEM;
  const user = buildUserPrompt(input);
  const model = getModelId(env);
  const sleep = deps.sleep ?? defaultSleep;
  for (let attempt = 0; attempt < PRIORITIZE_ATTEMPTS; attempt += 1) {
    if (attempt > 0) await sleep(1500 * attempt);
    try {
      const raw = await callGemini({ system, user, model, apiKey, fetchFn: deps.fetchFn });
      return { ok: true, plan: finalizeModelOutput(input, raw) };
    } catch {
      // The free tier sometimes answers 503 under load: retry, then fall back to the rules-only plan.
    }
  }
  return { ok: true, plan: fallbackPlan(input, "Gemini did not return a usable answer, so this is the built-in rules-only plan.") };
}

export async function handlePrioritizeHttp(req: HttpRequest, res: HttpResponse, deps: ApiDeps = {}): Promise<void> {
  if (!guard(req, res, PRIORITIZE_LIMIT, deps.now)) return;
  const body = readJsonBody(req);
  if (!body.ok) {
    res.status(400).json({ error: body.error });
    return;
  }
  const result = await executePrioritize(body.value, deps);
  if (!result.ok) {
    res.status(result.status).json({ error: result.error });
    return;
  }
  res.setHeader?.("Cache-Control", "no-store");
  res.status(200).json(result.plan);
}

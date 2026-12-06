import { z } from "zod";
import { buildRulesPlan, type MigrationPlan, type PlanStep } from "./plan.js";
import { LEVELS, RULE_IDS, RULE_INFO } from "./rules.js";
import type { Finding } from "./scan.js";

export const MAX_FINDINGS_SENT = 150;
export const MAX_STEPS = 12;

export const findingInputSchema = z.object({
  id: z.string().regex(/^F\d{1,4}$/),
  ruleId: z.enum(RULE_IDS),
  file: z.string().min(1).max(300),
  line: z.number().int().min(1).max(10_000_000),
  level: z.enum(LEVELS as [string, ...string[]]),
});

export const prioritizeInputSchema = z.object({
  findings: z.array(findingInputSchema).min(1).max(MAX_FINDINGS_SENT),
});

export type PrioritizeInput = z.infer<typeof prioritizeInputSchema>;

export const modelOutputSchema = z.object({
  summary: z.string().min(1).max(900),
  steps: z
    .array(
      z.object({
        title: z.string().min(1).max(160),
        findingIds: z.array(z.string()).min(1).max(MAX_FINDINGS_SENT),
        action: z.string().min(1).max(700),
        rationale: z.string().min(1).max(700),
      }),
    )
    .min(1)
    .max(MAX_STEPS),
});

export const PRIORITIZE_SYSTEM = `You are a cryptography migration assistant. You turn a list of scanner findings into a short, ordered post-quantum migration plan for a developer.
Ground every statement in the findings you are given:
- Refer to findings only by their ids (F1, F2, ...). Never invent files, line numbers, algorithms, libraries or counts.
- Use only these replacements: ML-KEM (FIPS 203) for key exchange and encryption, ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures, hybrid X25519 + ML-KEM during the transition, and SHA-256 or stronger (SHA-384 or SHA-512) for hashes. Use the replacement listed for each rule.
- Do not state dates, deadlines, years, vendors or CVEs.
- Order the steps by urgency: weak-today (classical) findings first, then key exchange and encryption (recorded traffic can be decrypted later), then signatures and curves, then low urgency.
- Group findings that need the same change into one step. Every finding id should appear in exactly one step.
- Keep each action to one or two concrete sentences and each rationale to one sentence.
Reply with JSON only: {"summary": string, "steps": [{"title": string, "findingIds": string[], "action": string, "rationale": string}]}.`;

/** Findings as compact lines plus the rule table, so the model has nothing else to draw on. */
export function buildUserPrompt(input: PrioritizeInput): string {
  const usedRules = [...new Set(input.findings.map((finding) => finding.ruleId))];
  const rules = usedRules.map((id) => {
    const info = RULE_INFO[id]!;
    return `- ${id}: ${info.algorithm} (${info.kind === "quantum" ? "quantum-vulnerable" : "weak today"}, ${info.category}). Replacement: ${info.replacement}.`;
  });
  const lines = input.findings.map((finding) => `${finding.id} | ${finding.level} | ${finding.ruleId} | ${finding.file}:${finding.line}`);
  return `Rules that matched:
${rules.join("\n")}

Findings (id | risk level | rule | location):
${lines.join("\n")}`;
}

/** Pulls the first JSON object out of a model reply, tolerating code fences. */
export function extractJson(text: string): unknown {
  const fenced = text.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = (fenced ? fenced[1] : text).trim();
  const start = candidate.indexOf("{");
  const end = candidate.lastIndexOf("}");
  if (start === -1 || end <= start) throw new Error("The model reply did not contain JSON.");
  return JSON.parse(candidate.slice(start, end + 1));
}

export function toFindings(input: PrioritizeInput): Finding[] {
  return input.findings.map((finding) => {
    const info = RULE_INFO[finding.ruleId]!;
    return {
      id: finding.id,
      ruleId: finding.ruleId,
      file: finding.file,
      line: finding.line,
      algorithm: info.algorithm,
      kind: info.kind,
      category: info.category,
      level: finding.level as Finding["level"],
      replacement: info.replacement,
      why: info.why,
      snippet: "",
    };
  });
}

const FILE_MENTION = /[\w./-]+\.(?:tsx?|jsx?|mjs|cjs|py|go|java|kt|rs|c|h|cpp|cs|rb|php|sh|tf|ya?ml|json|conf|cnf|pem|xml|toml|ini)\b/gi;
const YEAR = /\b(?:in|by|after|before|until|since|from|through|during)\s+(?:early |late |mid-?)?20[2-4]\d\b(?!\s*-?\s*bits?)/i;

/** True when the step text names a file the scanner did not report, or states a year. */
export function isUngrounded(text: string, files: Set<string>): boolean {
  if (YEAR.test(text)) return true;
  const known = new Set<string>();
  for (const file of files) {
    known.add(file.toLowerCase());
    known.add((file.split("/").pop() ?? file).toLowerCase());
  }
  for (const mention of text.match(FILE_MENTION) ?? []) {
    if (!known.has(mention.toLowerCase())) return true;
  }
  return false;
}

/**
 * Validates a model reply against the findings that were sent. Unknown ids are dropped, steps that end up empty
 * or that mention files or years the findings do not contain are dropped, and each finding is used at most once.
 */
export function finalizeModelOutput(input: PrioritizeInput, raw: string): MigrationPlan {
  const parsed = modelOutputSchema.safeParse(extractJson(raw));
  if (!parsed.success) throw new Error("The model reply did not match the expected shape.");
  const known = new Set(input.findings.map((finding) => finding.id));
  const files = new Set(input.findings.map((finding) => finding.file));
  const used = new Set<string>();
  const steps: PlanStep[] = [];
  for (const step of parsed.data.steps) {
    const ids = [...new Set(step.findingIds)].filter((id) => known.has(id) && !used.has(id));
    if (!ids.length) continue;
    if (isUngrounded(`${step.title} ${step.action} ${step.rationale}`, files)) continue;
    ids.forEach((id) => used.add(id));
    steps.push({ priority: steps.length + 1, title: step.title.trim(), findingIds: ids, action: step.action.trim(), rationale: step.rationale.trim() });
  }
  if (!steps.length) throw new Error("The model reply had no step grounded in the findings.");
  const uncovered = input.findings.map((finding) => finding.id).filter((id) => !used.has(id));
  return {
    source: "gemini",
    summary: isUngrounded(parsed.data.summary, files) ? buildRulesPlan(toFindings(input)).summary : parsed.data.summary.trim(),
    steps,
    uncovered,
    notice: uncovered.length ? `${uncovered.length} finding(s) are not covered by the AI plan. The rules-only plan below covers all of them.` : undefined,
  };
}

export function fallbackPlan(input: PrioritizeInput, notice: string): MigrationPlan {
  return buildRulesPlan(toFindings(input), notice);
}

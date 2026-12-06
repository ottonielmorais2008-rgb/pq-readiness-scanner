import { MAX_FINDINGS_SENT } from "./prioritize.js";
import type { MigrationPlan } from "./plan.js";
import type { Finding } from "./scan.js";

export const SOURCES_CHECKED = "December 2026";

/** Sends only rule ids, files, lines and levels. Source code never leaves the browser. */
export async function requestAiPlan(findings: Finding[], fetchFn: typeof fetch = fetch): Promise<MigrationPlan> {
  const sent = findings.slice(0, MAX_FINDINGS_SENT).map((finding) => ({
    id: finding.id,
    ruleId: finding.ruleId,
    file: finding.file,
    line: finding.line,
    level: finding.level,
  }));
  const response = await fetchFn("/api/prioritize", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ findings: sent }),
  });
  const payload = (await response.json().catch(() => null)) as (MigrationPlan & { error?: string }) | null;
  if (!response.ok || !payload || !Array.isArray(payload.steps)) {
    throw new Error(payload?.error ?? `The AI service answered with HTTP ${response.status}.`);
  }
  return payload;
}

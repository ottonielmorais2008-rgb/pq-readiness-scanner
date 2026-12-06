import { PHASE_ORDER, phaseOf, RULE_INFO, type Level, type Phase } from "./rules.js";
import type { Finding } from "./scan.js";

export interface PlanStep {
  priority: number;
  title: string;
  findingIds: string[];
  action: string;
  rationale: string;
}

export interface MigrationPlan {
  source: "gemini" | "rules";
  summary: string;
  steps: PlanStep[];
  /** Finding ids that no step covers. */
  uncovered: string[];
  notice?: string;
}

const PHASE_INTRO: Record<Phase, string> = {
  "fix-now": "Weak even without a quantum computer",
  "migrate-first": "Key exchange and encryption: recorded traffic can be decrypted later",
  "migrate-next": "Signatures and curves that need a plan",
  monitor: "Lower urgency",
};

function plural(count: number, word: string): string {
  return `${count} ${word}${count === 1 ? "" : "s"}`;
}

function placesIn(group: Finding[]): string {
  const files = new Set(group.map((finding) => finding.file));
  return `${plural(group.length, "place")} in ${plural(files.size, "file")}`;
}

/** Deterministic plan: one step per rule, ordered by phase, then level, then how many places use it. Works without any AI. */
export function buildRulesPlan(findings: Finding[], notice?: string): MigrationPlan {
  const groups = new Map<string, Finding[]>();
  for (const finding of findings) {
    const list = groups.get(finding.ruleId) ?? [];
    list.push(finding);
    groups.set(finding.ruleId, list);
  }
  const rank = (group: Finding[]): [number, number, number] => {
    const first = group[0]!;
    const info = RULE_INFO[first.ruleId]!;
    const bestLevel = (["high", "medium", "low"] as Level[]).find((level) => group.some((finding) => finding.level === level)) ?? info.level;
    return [PHASE_ORDER.indexOf(phaseOf(info, bestLevel)), ["high", "medium", "low"].indexOf(bestLevel), -group.length];
  };
  const ordered = [...groups.values()].sort((a, b) => {
    const ra = rank(a);
    const rb = rank(b);
    return ra[0] - rb[0] || ra[1] - rb[1] || ra[2] - rb[2] || a[0]!.ruleId.localeCompare(b[0]!.ruleId);
  });
  const steps: PlanStep[] = ordered.map((group, index) => {
    const info = RULE_INFO[group[0]!.ruleId]!;
    const bestLevel = (["high", "medium", "low"] as Level[]).find((level) => group.some((finding) => finding.level === level)) ?? info.level;
    const phase = phaseOf(info, bestLevel);
    return {
      priority: index + 1,
      title: `${info.algorithm}: ${placesIn(group)}`,
      findingIds: group.map((finding) => finding.id),
      action: `Replace with ${info.replacement}.`,
      rationale: `${PHASE_INTRO[phase]}. ${info.why}`,
    };
  });
  const quantum = findings.filter((finding) => finding.kind === "quantum").length;
  const summary = findings.length
    ? `${plural(findings.length, "finding")}: ${quantum} quantum-vulnerable and ${findings.length - quantum} weak today. Start with the first step and work down; each step groups every place that uses the same algorithm.`
    : "No findings, so there is nothing to migrate.";
  return { source: "rules", summary, steps, uncovered: [], notice };
}

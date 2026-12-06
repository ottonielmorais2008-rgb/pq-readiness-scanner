import type { MigrationPlan } from "./lib/plan";
import { locationLabel, type Finding } from "./lib/scan";

export type AiState = { kind: "idle" } | { kind: "loading" } | { kind: "error"; message: string } | { kind: "ready"; plan: MigrationPlan };

function Steps({ plan, findings }: { plan: MigrationPlan; findings: Finding[] }) {
  const byId = new Map(findings.map((finding) => [finding.id, finding]));
  return (
    <ol className="steps">
      {plan.steps.map((step) => (
        <li key={step.priority}>
          <b>{step.title}</b>
          <p>{step.action}</p>
          <p className="muted small">{step.rationale}</p>
          <p className="muted small refs">
            {step.findingIds
              .slice(0, 6)
              .map((id) => {
                const finding = byId.get(id);
                return finding ? locationLabel(finding) : id;
              })
              .join(", ")}
            {step.findingIds.length > 6 ? `, and ${step.findingIds.length - 6} more` : ""}
          </p>
        </li>
      ))}
    </ol>
  );
}

export function PlanPanel(props: {
  rulesPlan: MigrationPlan;
  ai: AiState;
  findings: Finding[];
  onPrioritize: () => void;
  onCopyReport: () => void;
}) {
  const { rulesPlan, ai, findings } = props;
  return (
    <div className="plans">
      <div className="panel">
        <div className="panel-head">
          <h2>Migration plan</h2>
          <div className="row">
            <button type="button" className="primary" onClick={props.onPrioritize} disabled={ai.kind === "loading"}>
              {ai.kind === "loading" ? "Asking Gemini..." : ai.kind === "ready" ? "Prioritize again with AI" : "Prioritize with AI"}
            </button>
            <button type="button" onClick={props.onCopyReport}>
              Copy report (Markdown)
            </button>
          </div>
        </div>
        <p className="muted small">
          The rules-only plan below needs no AI. The AI button sends only rule names, file paths, line numbers and risk levels (never your
          code) to a serverless function that asks free Gemini to order them.
        </p>

        {ai.kind === "error" && (
          <div className="notice error" role="alert">
            <p>{ai.message} The rules-only plan below still works.</p>
          </div>
        )}

        {ai.kind === "ready" && (
          <div className="ai-plan">
            <p className="source">{ai.plan.source === "gemini" ? "AI-prioritized plan (Gemini, grounded in the findings above)" : "Built-in rules-only plan (AI not used)"}</p>
            <p>{ai.plan.summary}</p>
            {ai.plan.notice && <p className="muted small">{ai.plan.notice}</p>}
            <Steps plan={ai.plan} findings={findings} />
          </div>
        )}

        <div className="rules-plan">
          <h3>Rules-only plan</h3>
          <p>{rulesPlan.summary}</p>
          <Steps plan={rulesPlan} findings={findings} />
        </div>
      </div>
    </div>
  );
}

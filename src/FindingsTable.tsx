import { useState } from "react";
import { blobUrl, type RepoRef } from "./lib/github";
import { LEVELS, type Level } from "./lib/rules";
import type { Finding } from "./lib/scan";

const PAGE = 100;

const LEVEL_LABEL: Record<Level, string> = { high: "High", medium: "Medium", low: "Low" };

export function FindingsTable({ findings, repo }: { findings: Finding[]; repo?: RepoRef }) {
  const [filter, setFilter] = useState<Level | "all">("all");
  const [limit, setLimit] = useState(PAGE);
  if (!findings.length) return null;
  const shown = findings.filter((finding) => filter === "all" || finding.level === filter);
  const counts = (level: Level) => findings.filter((finding) => finding.level === level).length;
  return (
    <div className="panel">
      <div className="panel-head">
        <h2>Findings</h2>
        <div className="chips" role="group" aria-label="Filter by risk">
          <button type="button" className={filter === "all" ? "chip on" : "chip"} onClick={() => setFilter("all")}>
            All {findings.length}
          </button>
          {LEVELS.map((level) => (
            <button key={level} type="button" className={filter === level ? "chip on" : "chip"} onClick={() => setFilter(level)} disabled={counts(level) === 0}>
              {LEVEL_LABEL[level]} {counts(level)}
            </button>
          ))}
        </div>
      </div>
      <ul className="findings">
        {shown.slice(0, limit).map((finding) => (
          <li key={finding.id} className={`finding ${finding.level}`}>
            <div className="finding-top">
              <span className={`badge ${finding.level}`}>{LEVEL_LABEL[finding.level]}</span>
              <b>{finding.algorithm}</b>
              <span className="kind">{finding.kind === "quantum" ? "Quantum-vulnerable" : "Weak today"}</span>
              <span className="where">
                {repo ? (
                  <a href={blobUrl(repo, finding.file, finding.line)} target="_blank" rel="noreferrer">
                    {finding.file}:{finding.line}
                  </a>
                ) : (
                  <>
                    line {finding.line}
                  </>
                )}
              </span>
            </div>
            <pre className="snippet">{finding.snippet}</pre>
            <p className="replace">
              <b>Replace with:</b> {finding.replacement}
            </p>
            <details>
              <summary>Why this rating</summary>
              <p className="muted small">{finding.why}</p>
            </details>
          </li>
        ))}
      </ul>
      {shown.length > limit && (
        <button type="button" onClick={() => setLimit(limit + PAGE)}>
          Show {Math.min(PAGE, shown.length - limit)} more of {shown.length - limit}
        </button>
      )}
    </div>
  );
}

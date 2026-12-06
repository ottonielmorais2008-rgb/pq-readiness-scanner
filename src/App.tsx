import { useMemo, useRef, useState } from "react";
import { FindingsTable } from "./FindingsTable";
import { PlanPanel, type AiState } from "./PlanPanel";
import { WhyNow } from "./WhyNow";
import { requestAiPlan } from "./lib/client";
import { fetchRepoFiles, parseRepoInput, RepoFetchError, type RepoFetchStats, type RepoRef } from "./lib/github";
import { buildRulesPlan, type MigrationPlan } from "./lib/plan";
import { buildMarkdownReport } from "./lib/report";
import { SAMPLES } from "./lib/samples";
import { LANGUAGE_LABELS, scanFiles, scanPaste, type LanguageChoice, type ScanResult } from "./lib/scan";

const MAX_PASTE_CHARS = 200_000;

type Mode = "paste" | "repo";

type ScanState =
  | { kind: "idle" }
  | { kind: "loading"; message: string }
  | { kind: "error"; message: string }
  | { kind: "ready"; result: ScanResult; title: string; repo?: RepoRef; stats?: RepoFetchStats };

export function App() {
  const [mode, setMode] = useState<Mode>("paste");
  const [code, setCode] = useState("");
  const [language, setLanguage] = useState<LanguageChoice>("auto");
  const [repoInput, setRepoInput] = useState("");
  const [scan, setScan] = useState<ScanState>({ kind: "idle" });
  const [ai, setAi] = useState<AiState>({ kind: "idle" });
  const abortRef = useRef<AbortController | null>(null);

  const rulesPlan = useMemo(() => (scan.kind === "ready" ? buildRulesPlan(scan.result.findings) : null), [scan]);

  function scanCode(text = code) {
    setAi({ kind: "idle" });
    if (!text.trim()) {
      setScan({ kind: "error", message: "Paste some code first, or load a sample." });
      return;
    }
    if (text.length > MAX_PASTE_CHARS) {
      setScan({ kind: "error", message: `That is more than ${MAX_PASTE_CHARS.toLocaleString("en-US")} characters. Paste a smaller piece or scan a repository.` });
      return;
    }
    setScan({ kind: "ready", result: scanPaste(text, language), title: "pasted code" });
  }

  async function scanRepo() {
    setAi({ kind: "idle" });
    const ref = parseRepoInput(repoInput);
    if (!ref) {
      setScan({ kind: "error", message: "Enter a public GitHub repository, such as https://github.com/owner/repo or owner/repo." });
      return;
    }
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setScan({ kind: "loading", message: `Reading the file list of ${ref.owner}/${ref.repo}...` });
    try {
      const { files, stats } = await fetchRepoFiles(ref, {
        signal: controller.signal,
        onProgress: (done, total) => setScan({ kind: "loading", message: `Downloading files: ${done} of ${total}...` }),
      });
      setScan({ kind: "ready", result: scanFiles(files), title: `${ref.owner}/${ref.repo}`, repo: ref, stats });
    } catch (error) {
      if (controller.signal.aborted) return;
      setScan({ kind: "error", message: error instanceof RepoFetchError ? error.message : "Something went wrong while reading the repository." });
    }
  }

  async function prioritize() {
    if (scan.kind !== "ready" || !scan.result.findings.length) return;
    setAi({ kind: "loading" });
    try {
      setAi({ kind: "ready", plan: await requestAiPlan(scan.result.findings) });
    } catch (error) {
      setAi({ kind: "error", message: error instanceof Error ? error.message : "The AI plan is not available right now." });
    }
  }

  function loadSample(index: number) {
    const sample = SAMPLES[index]!;
    setMode("paste");
    setLanguage("auto");
    setCode(sample.code);
    setAi({ kind: "idle" });
    setScan({ kind: "ready", result: scanPaste(sample.code, "auto"), title: "pasted code" });
  }

  const loading = scan.kind === "loading";

  return (
    <main className="page">
      <header className="hero">
        <p className="eyebrow">Post-quantum · crypto inventory</p>
        <h1>PQ Readiness Scanner</h1>
        <p className="lede">
          Find the cryptography in your code that quantum computers will break (RSA, ECDSA, ECDH, P-256, secp256k1, Ed25519, X25519,
          Diffie-Hellman) and the weak hashes that are already broken (MD5, SHA-1). Each finding comes with a post-quantum replacement.
          Rules do the detecting in your browser; free Gemini only orders the migration.
        </p>
      </header>

      <WhyNow />

      <section className="panel input" aria-label="Input">
        <div className="tabs" role="tablist">
          <button type="button" role="tab" aria-selected={mode === "paste"} className={mode === "paste" ? "tab on" : "tab"} onClick={() => setMode("paste")}>
            Paste code
          </button>
          <button type="button" role="tab" aria-selected={mode === "repo"} className={mode === "repo" ? "tab on" : "tab"} onClick={() => setMode("repo")}>
            GitHub repository
          </button>
        </div>

        {mode === "paste" ? (
          <div className="stack">
            <label className="field">
              <span>Code or config</span>
              <textarea
                value={code}
                onChange={(event) => setCode(event.target.value)}
                rows={12}
                spellCheck={false}
                placeholder="Paste JavaScript, Python, Go, Java, Rust, shell, nginx or OpenSSL config, or a PEM header..."
              />
            </label>
            <div className="row">
              <label className="field inline">
                <span>Language</span>
                <select value={language} onChange={(event) => setLanguage(event.target.value as LanguageChoice)}>
                  {Object.entries(LANGUAGE_LABELS).map(([value, label]) => (
                    <option key={value} value={value}>
                      {label}
                    </option>
                  ))}
                </select>
              </label>
              <button type="button" className="primary" onClick={() => scanCode()}>
                Scan code
              </button>
              {SAMPLES.map((sample, index) => (
                <button key={sample.label} type="button" onClick={() => loadSample(index)}>
                  Load sample: {sample.label.replace(/ sample$/, "")}
                </button>
              ))}
            </div>
            <p className="muted small">Your code is scanned in this page and is never uploaded. Up to {MAX_PASTE_CHARS.toLocaleString("en-US")} characters.</p>
          </div>
        ) : (
          <form
            className="stack"
            onSubmit={(event) => {
              event.preventDefault();
              void scanRepo();
            }}
          >
            <label className="field">
              <span>Public repository</span>
              <input value={repoInput} onChange={(event) => setRepoInput(event.target.value)} placeholder="https://github.com/owner/repo" spellCheck={false} />
            </label>
            <div className="row">
              <button type="submit" className="primary" disabled={loading}>
                {loading ? "Scanning..." : "Scan repository"}
              </button>
            </div>
            <p className="muted small">
              Your browser lists the files with the public GitHub API (no sign-in, 60 requests per hour per IP address) and reads them
              from raw.githubusercontent.com. Limits: 150 source or config files, 200 KB each, 3 MB in total; vendored folders and lockfiles
              are skipped. Add <code>/tree/branch/folder</code> to scan one folder.
            </p>
          </form>
        )}
      </section>

      {scan.kind === "loading" && <p className="muted" role="status">{scan.message}</p>}
      {scan.kind === "error" && (
        <div className="notice error" role="alert">
          <p>{scan.message}</p>
        </div>
      )}

      {scan.kind === "ready" && rulesPlan && (
        <Results
          scan={scan}
          rulesPlan={rulesPlan}
          ai={ai}
          onPrioritize={prioritize}
          onCopyReport={() => {
            const plan = ai.kind === "ready" ? ai.plan : rulesPlan;
            void navigator.clipboard?.writeText(buildMarkdownReport(scan.title, scan.result.findings, scan.result.summary, plan));
          }}
        />
      )}

      <footer className="foot muted small">
        Built with React, TypeScript, Vite and Gemini. Pattern-based: it can miss things and flag mentions inside strings, so review each finding.{" "}
        <a href="https://github.com/ottonielmorais2008-rgb/pq-readiness-scanner">Source on GitHub</a>
      </footer>
    </main>
  );
}

function Results(props: {
  scan: Extract<ScanState, { kind: "ready" }>;
  rulesPlan: MigrationPlan;
  ai: AiState;
  onPrioritize: () => void;
  onCopyReport: () => void;
}) {
  const { scan, rulesPlan, ai } = props;
  const { summary, findings } = scan.result;
  const stats = scan.stats;
  return (
    <section className="results" aria-label="Results">
      <div className="summary">
        <div className="stat high">
          <b>{summary.byLevel.high}</b>
          <span>high</span>
        </div>
        <div className="stat medium">
          <b>{summary.byLevel.medium}</b>
          <span>medium</span>
        </div>
        <div className="stat low">
          <b>{summary.byLevel.low}</b>
          <span>low</span>
        </div>
        <p className="muted">
          {summary.total === 0
            ? `No findings in ${scan.title}.`
            : `${summary.quantum} quantum-vulnerable and ${summary.classical} weak today, in ${summary.filesWithFindings} of ${summary.files} scanned file${summary.files === 1 ? "" : "s"}.`}
        </p>
      </div>
      {stats && (
        <p className="muted small" data-testid="scan-stats">
          {stats.repo}: scanned {stats.scanned} of {stats.supportedFiles} supported files.
          {stats.skippedTooLarge > 0 && ` ${stats.skippedTooLarge} skipped for size.`}
          {stats.skippedOverLimit > 0 && ` ${stats.skippedOverLimit} skipped because of the file limit (crypto-looking paths are read first).`}
          {stats.failed > 0 && ` ${stats.failed} could not be downloaded.`}
          {stats.treeTruncated && " GitHub truncated the file list of this very large repository."}
        </p>
      )}

      <FindingsTable findings={findings} repo={scan.repo} />

      {summary.total > 0 && <PlanPanel rulesPlan={rulesPlan} ai={ai} findings={findings} onPrioritize={props.onPrioritize} onCopyReport={props.onCopyReport} />}
    </section>
  );
}

import { LEVEL_RANK, matchLine, RULE_INFO, type Category, type Kind, type Level } from "./rules.js";

export type CommentStyle = "c" | "rust" | "hash" | "python" | "ini" | "xml" | "none" | "generic";

export interface SourceFile {
  path: string;
  content: string;
}

export interface Finding {
  id: string;
  ruleId: string;
  file: string;
  line: number;
  algorithm: string;
  kind: Kind;
  category: Category;
  level: Level;
  replacement: string;
  why: string;
  snippet: string;
}

const C_EXT = new Set([
  "js", "mjs", "cjs", "jsx", "ts", "tsx", "mts", "cts", "java", "kt", "kts", "scala", "go", "rs", "c", "h", "cc", "cpp", "hpp", "cs",
  "swift", "php", "dart", "groovy", "gradle",
]);
const HASH_EXT = new Set(["sh", "bash", "zsh", "rb", "pl", "yaml", "yml", "toml", "tf", "tfvars", "conf", "cnf", "properties", "env", "mk"]);
const INI_EXT = new Set(["ini", "cfg"]);
const PEM_EXT = new Set(["pem", "crt", "cer", "key", "pub", "csr"]);
const HASH_NAMES = new Set([
  "dockerfile", "makefile", "sshd_config", "ssh_config", "authorized_keys", "known_hosts", "openssl.cnf", "nginx.conf", "id_rsa", "id_ecdsa",
  "id_ed25519", "id_dsa",
]);

export const SCAN_EXTENSIONS = new Set([...C_EXT, ...HASH_EXT, ...INI_EXT, ...PEM_EXT, "py", "pyi", "xml", "json"]);

const SKIP_NAMES = new Set([
  "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "composer.lock", "cargo.lock", "poetry.lock", "go.sum", "npm-shrinkwrap.json",
]);
const SKIP_DIRS = /(?:^|\/)(?:node_modules|vendor|dist|build|out|target|\.git|\.next|coverage|__pycache__|third_party|\.venv|venv)\//;

export function baseName(path: string): string {
  return (path.split("/").pop() ?? path).toLowerCase();
}

export function extensionOf(path: string): string {
  const name = baseName(path);
  const dot = name.lastIndexOf(".");
  return dot === -1 ? "" : name.slice(dot + 1);
}

/** True when the path looks like source or config the scanner understands and is not vendored, minified or a lockfile. */
export function isScannable(path: string): boolean {
  const name = baseName(path);
  if (SKIP_DIRS.test(path) || SKIP_NAMES.has(name)) return false;
  if (name.endsWith(".min.js") || name.endsWith(".map") || name.endsWith(".d.ts")) return false;
  if (HASH_NAMES.has(name)) return true;
  return SCAN_EXTENSIONS.has(extensionOf(path));
}

export function commentStyleForPath(path: string): CommentStyle {
  const name = baseName(path);
  if (HASH_NAMES.has(name)) return "hash";
  const ext = extensionOf(path);
  if (ext === "rs") return "rust";
  if (C_EXT.has(ext)) return "c";
  if (ext === "py" || ext === "pyi") return "python";
  if (HASH_EXT.has(ext)) return "hash";
  if (INI_EXT.has(ext)) return "ini";
  if (ext === "xml") return "xml";
  if (PEM_EXT.has(ext) || ext === "json") return "none";
  return "generic";
}

export type LanguageChoice = "auto" | "javascript" | "python" | "go" | "java" | "rust" | "c" | "shell" | "config" | "text";

export const LANGUAGE_LABELS: Record<LanguageChoice, string> = {
  auto: "Auto-detect",
  javascript: "JavaScript / TypeScript",
  python: "Python",
  go: "Go",
  java: "Java / Kotlin",
  rust: "Rust",
  c: "C / C++ / C#",
  shell: "Shell / OpenSSL",
  config: "Config / YAML / Terraform",
  text: "PEM / plain text",
};

const STYLE_FOR_LANGUAGE: Record<Exclude<LanguageChoice, "auto">, CommentStyle> = {
  javascript: "c",
  python: "python",
  go: "c",
  java: "c",
  rust: "rust",
  c: "c",
  shell: "hash",
  config: "hash",
  text: "none",
};

/** Cheap heuristics for pasted code. Returns the language the comment rules should follow. */
export function detectLanguage(code: string): Exclude<LanguageChoice, "auto"> | "generic" {
  if (/^-----BEGIN [A-Z ]+-----/m.test(code)) return "text";
  if (/^#!.*\b(?:ba|z)?sh\b/m.test(code) || /^\s*(?:openssl|ssh-keygen|certbot)\s/m.test(code)) return "shell";
  if (/^\s*package\s+\w+\s*$/m.test(code) && /\bfunc\s/.test(code)) return "go";
  if (/\bfn\s+\w+\s*[(<]/.test(code) || /\buse\s+\w+::/.test(code) || /\blet\s+mut\b/.test(code)) return "rust";
  if (/\bpublic\s+(?:class|static|interface)\b|\bimport\s+java[x]?\./.test(code)) return "java";
  if (/^\s*(?:def|class)\s+\w+.*:\s*$/m.test(code) || /^\s*from\s+[\w.]+\s+import\s/m.test(code) || /^\s*import\s+\w+\s*$/m.test(code)) return "python";
  if (/\brequire\(|=>|\bconst\s+\w+\s*=|\bimport\s+.+\s+from\s+["']|\bfunction\s*\w*\(/.test(code)) return "javascript";
  if (/^\s*[\w.-]+\s*[:=]\s*\S/m.test(code) && /^\s*#/m.test(code)) return "config";
  return "generic";
}

export function styleForLanguage(choice: LanguageChoice, code: string): CommentStyle {
  if (choice !== "auto") return STYLE_FOR_LANGUAGE[choice];
  const detected = detectLanguage(code);
  return detected === "generic" ? "generic" : STYLE_FOR_LANGUAGE[detected];
}

interface MaskState {
  block: "none" | "c" | "xml" | "triple-comment" | "triple-string" | "template";
  marker: string;
}

function isWordBoundaryBefore(line: string, index: number): boolean {
  return index === 0 || /\s/.test(line[index - 1]!);
}

function blank(line: string, from: number, to: number): string {
  return line.slice(0, from) + " ".repeat(Math.max(0, to - from)) + line.slice(to);
}

/**
 * Returns the source lines with comments replaced by spaces, so columns and line numbers are kept.
 * Strings are kept on purpose: algorithm names usually appear inside strings ("RSA-OAEP", 'sha1').
 */
export function maskComments(source: string, style: CommentStyle): string[] {
  const lines = source.replace(/\r\n?/g, "\n").split("\n");
  if (style === "none") return lines;
  const state: MaskState = { block: "none", marker: "" };
  const trackSingleQuote = style !== "generic" && style !== "rust";
  const cLike = style === "c" || style === "rust" || style === "generic";
  return lines.map((original) => {
    let line = original;
    let i = 0;
    let quote: string | null = null;
    while (i < line.length) {
      if (state.block !== "none") {
        const end = line.indexOf(state.marker, i);
        const stop = end === -1 ? line.length : end + state.marker.length;
        if (state.block === "c" || state.block === "xml" || state.block === "triple-comment") line = blank(line, i, stop);
        i = stop;
        if (end !== -1) state.block = "none";
        continue;
      }
      const ch = line[i]!;
      const two = line.slice(i, i + 2);
      if (quote) {
        if (ch === "\\") i += 2;
        else {
          if (ch === quote) quote = null;
          i += 1;
        }
        continue;
      }
      if (ch === "\\") {
        i += 2;
        continue;
      }
      if (style === "python") {
        const triple = line.slice(i, i + 3);
        if (triple === '"""' || triple === "'''") {
          const docstring = line.slice(0, i).trim() === "";
          state.block = docstring ? "triple-comment" : "triple-string";
          state.marker = triple;
          if (docstring) line = blank(line, i, i + 3);
          i += 3;
          continue;
        }
      }
      if (ch === "`" && (style === "c" || style === "generic")) {
        state.block = "template";
        state.marker = "`";
        i += 1;
        continue;
      }
      if (ch === '"' || (ch === "'" && trackSingleQuote)) {
        quote = ch;
        i += 1;
        continue;
      }
      if (cLike && two === "//") {
        line = blank(line, i, line.length);
        break;
      }
      if (cLike && two === "/*") {
        state.block = "c";
        state.marker = "*/";
        line = blank(line, i, i + 2);
        i += 2;
        continue;
      }
      if (style === "xml" && line.startsWith("<!--", i)) {
        state.block = "xml";
        state.marker = "-->";
        line = blank(line, i, i + 4);
        i += 4;
        continue;
      }
      if (ch === "#" && (style === "hash" || style === "python" || style === "ini") && (style === "python" || isWordBoundaryBefore(line, i))) {
        line = blank(line, i, line.length);
        break;
      }
      if (ch === "#" && style === "generic" && line.slice(0, i).trim() === "") {
        line = blank(line, i, line.length);
        break;
      }
      if (ch === ";" && style === "ini" && isWordBoundaryBefore(line, i)) {
        line = blank(line, i, line.length);
        break;
      }
      i += 1;
    }
    return line;
  });
}

export interface ScanOptions {
  maxFindingsPerFile?: number;
}

export const MAX_FINDINGS_PER_FILE = 200;
export const PASTE_NAME = "pasted-code";

export function locationLabel(finding: Pick<Finding, "file" | "line">): string {
  return finding.file === PASTE_NAME ? `line ${finding.line}` : `${finding.file}:${finding.line}`;
}

function clip(text: string, max = 180): string {
  const trimmed = text.trim().replace(/\s+/g, " ");
  return trimmed.length > max ? `${trimmed.slice(0, max - 1)}…` : trimmed;
}

/** Scans one file. Findings come back without final ids; scanFiles assigns them after sorting. */
export function scanSource(path: string, content: string, style: CommentStyle, options: ScanOptions = {}): Finding[] {
  const max = options.maxFindingsPerFile ?? MAX_FINDINGS_PER_FILE;
  const masked = maskComments(content, style);
  const original = content.replace(/\r\n?/g, "\n").split("\n");
  const out: Finding[] = [];
  for (let index = 0; index < masked.length; index += 1) {
    const line = masked[index]!;
    if (!line.trim()) continue;
    for (const match of matchLine(line)) {
      const info = RULE_INFO[match.ruleId]!;
      out.push({
        id: "",
        ruleId: match.ruleId,
        file: path,
        line: index + 1,
        algorithm: info.algorithm,
        kind: info.kind,
        category: info.category,
        level: match.level,
        replacement: info.replacement,
        why: info.why,
        snippet: clip(original[index] ?? ""),
      });
      if (out.length >= max) return out;
    }
  }
  return out;
}

export interface ScanSummary {
  total: number;
  byLevel: Record<Level, number>;
  quantum: number;
  classical: number;
  files: number;
  filesWithFindings: number;
}

export interface ScanResult {
  findings: Finding[];
  summary: ScanSummary;
}

export function summarize(findings: Finding[], files: number): ScanSummary {
  const byLevel: Record<Level, number> = { high: 0, medium: 0, low: 0 };
  let quantum = 0;
  for (const finding of findings) {
    byLevel[finding.level] += 1;
    if (finding.kind === "quantum") quantum += 1;
  }
  return {
    total: findings.length,
    byLevel,
    quantum,
    classical: findings.length - quantum,
    files,
    filesWithFindings: new Set(findings.map((finding) => finding.file)).size,
  };
}

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort(
    (a, b) => LEVEL_RANK[a.level] - LEVEL_RANK[b.level] || a.file.localeCompare(b.file) || a.line - b.line || a.ruleId.localeCompare(b.ruleId),
  );
}

export function assignIds(findings: Finding[]): Finding[] {
  return findings.map((finding, index) => ({ ...finding, id: `F${index + 1}` }));
}

/** Scans repository files, picking the comment style from each path. */
export function scanFiles(files: SourceFile[]): ScanResult {
  const all: Finding[] = [];
  for (const file of files) all.push(...scanSource(file.path, file.content, commentStyleForPath(file.path)));
  const findings = assignIds(sortFindings(all));
  return { findings, summary: summarize(findings, files.length) };
}

/** Scans pasted code with an optional language choice. */
export function scanPaste(code: string, language: LanguageChoice = "auto", name = PASTE_NAME): ScanResult {
  const findings = assignIds(sortFindings(scanSource(name, code, styleForLanguage(language, code))));
  return { findings, summary: summarize(findings, 1) };
}

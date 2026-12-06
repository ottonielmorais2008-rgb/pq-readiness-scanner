import { baseName, isScannable, type SourceFile } from "./scan.js";

export const MAX_FILES = 150;
export const MAX_FILE_BYTES = 200_000;
export const MAX_TOTAL_BYTES = 3_000_000;
export const FETCH_CONCURRENCY = 8;

export interface RepoRef {
  owner: string;
  repo: string;
  /** Branch, tag or commit. Missing means the default branch (HEAD). */
  ref?: string;
  /** Folder or file path inside the repository. */
  subpath?: string;
}

const OWNER = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const REPO = /^[A-Za-z0-9._-]{1,100}$/;

/** Accepts https://github.com/owner/repo, .../tree/<ref>/<folder>, github.com/owner/repo and owner/repo. */
export function parseRepoInput(input: string): RepoRef | null {
  let text = input.trim();
  if (!text) return null;
  text = text.replace(/^https?:\/\//i, "").replace(/^www\./i, "");
  if (/^github\.com\//i.test(text)) text = text.slice("github.com/".length);
  else if (/^[a-z0-9.-]+\.[a-z]{2,}\//i.test(text)) return null;
  text = text.split(/[?#]/)[0]!.replace(/\/+$/, "");
  const parts = text.split("/").filter(Boolean);
  if (parts.length < 2) return null;
  const owner = parts[0]!;
  const repo = parts[1]!.replace(/\.git$/i, "");
  if (!OWNER.test(owner) || !REPO.test(repo) || repo === "." || repo === "..") return null;
  const result: RepoRef = { owner, repo };
  if ((parts[2] === "tree" || parts[2] === "blob") && parts[3]) {
    result.ref = decodeURIComponent(parts[3]);
    const rest = parts.slice(4).map((part) => decodeURIComponent(part)).join("/");
    if (rest) result.subpath = rest;
  } else if (parts.length > 2) {
    return null;
  }
  return result;
}

export function repoLabel(ref: RepoRef): string {
  return `${ref.owner}/${ref.repo}`;
}

export function blobUrl(ref: RepoRef, path: string, line?: number): string {
  const encoded = path.split("/").map(encodeURIComponent).join("/");
  return `https://github.com/${ref.owner}/${ref.repo}/blob/${encodeURIComponent(ref.ref ?? "HEAD")}/${encoded}${line ? `#L${line}` : ""}`;
}

interface TreeItem {
  path: string;
  type: string;
  size?: number;
}

export interface RepoFetchStats {
  repo: string;
  supportedFiles: number;
  scanned: number;
  skippedTooLarge: number;
  skippedOverLimit: number;
  failed: number;
  treeTruncated: boolean;
}

export interface RepoFetchResult {
  files: SourceFile[];
  stats: RepoFetchStats;
}

export class RepoFetchError extends Error {}

const PRIORITY_WORDS = /crypto|cipher|encrypt|decrypt|tls|ssl|cert|jwt|auth|token|sign|key|hash|secur|secret|password|ssh|pgp|gpg|vpn|nginx|openssl|wallet/i;

/** Files that are most likely to hold crypto go first when a repository has more files than the limit. */
export function rankPath(path: string): number {
  let score = 0;
  if (PRIORITY_WORDS.test(path)) score += 3;
  if (/(?:^|\/)(?:tests?|__tests__|spec|fixtures?|examples?|docs?)\//i.test(path) || /\.(?:test|spec)\./i.test(path)) score -= 2;
  if (path.toLowerCase().endsWith(".json")) score -= 1;
  if (baseName(path).startsWith("id_") || baseName(path).endsWith(".pem")) score += 1;
  return score;
}

export function selectFiles(tree: TreeItem[], subpath?: string): { picked: TreeItem[]; supported: number; tooLarge: number; overLimit: number } {
  const prefix = subpath ? subpath.replace(/\/+$/, "") : "";
  let supported = 0;
  let tooLarge = 0;
  const candidates: TreeItem[] = [];
  for (const item of tree) {
    if (item.type !== "blob") continue;
    if (prefix && item.path !== prefix && !item.path.startsWith(`${prefix}/`)) continue;
    if (!isScannable(item.path)) continue;
    supported += 1;
    if ((item.size ?? 0) > MAX_FILE_BYTES) {
      tooLarge += 1;
      continue;
    }
    candidates.push(item);
  }
  candidates.sort((a, b) => rankPath(b.path) - rankPath(a.path) || a.path.localeCompare(b.path));
  const picked: TreeItem[] = [];
  let bytes = 0;
  let overLimit = 0;
  for (const item of candidates) {
    const size = item.size ?? 0;
    if (picked.length >= MAX_FILES || bytes + size > MAX_TOTAL_BYTES) {
      overLimit += 1;
      continue;
    }
    bytes += size;
    picked.push(item);
  }
  return { picked, supported, tooLarge, overLimit };
}

function rateLimitMessage(response: Response): string {
  const reset = Number(response.headers.get("x-ratelimit-reset"));
  const when = reset ? ` It resets around ${new Date(reset * 1000).toLocaleTimeString()}.` : "";
  return `GitHub's anonymous API limit was reached (60 requests per hour per IP address).${when} Paste the code instead, or try again later.`;
}

export async function fetchRepoFiles(
  ref: RepoRef,
  options: { fetchFn?: typeof fetch; signal?: AbortSignal; onProgress?: (done: number, total: number) => void } = {},
): Promise<RepoFetchResult> {
  const fetchFn = options.fetchFn ?? fetch;
  const treeRef = ref.ref ?? "HEAD";
  const treeUrl = `https://api.github.com/repos/${ref.owner}/${ref.repo}/git/trees/${encodeURIComponent(treeRef)}?recursive=1`;
  let response: Response;
  try {
    response = await fetchFn(treeUrl, { headers: { Accept: "application/vnd.github+json" }, signal: options.signal });
  } catch {
    throw new RepoFetchError("Could not reach the GitHub API. Check your connection and try again.");
  }
  if (response.status === 404 || response.status === 409) {
    throw new RepoFetchError(
      ref.ref
        ? `Could not find ${repoLabel(ref)} at "${ref.ref}". The repository must be public, and branch names that contain a slash are not supported.`
        : `Could not find ${repoLabel(ref)}. The repository must be public and not empty.`,
    );
  }
  if (response.status === 403 || response.status === 429) throw new RepoFetchError(rateLimitMessage(response));
  if (!response.ok) throw new RepoFetchError(`GitHub answered with HTTP ${response.status}. Try again in a moment.`);
  const payload = (await response.json()) as { tree?: TreeItem[]; truncated?: boolean };
  const tree = Array.isArray(payload.tree) ? payload.tree : [];
  const { picked, supported, tooLarge, overLimit } = selectFiles(tree, ref.subpath);

  const files: SourceFile[] = [];
  let failed = 0;
  let done = 0;
  let next = 0;
  async function worker(): Promise<void> {
    while (next < picked.length) {
      const item = picked[next]!;
      next += 1;
      try {
        const encoded = item.path.split("/").map(encodeURIComponent).join("/");
        const raw = await fetchFn(`https://raw.githubusercontent.com/${ref.owner}/${ref.repo}/${encodeURIComponent(treeRef)}/${encoded}`, {
          signal: options.signal,
        });
        if (!raw.ok) throw new Error(String(raw.status));
        const content = await raw.text();
        if (content.includes("\u0000")) throw new Error("binary");
        files.push({ path: item.path, content });
      } catch (error) {
        if (options.signal?.aborted) throw error;
        failed += 1;
      }
      done += 1;
      options.onProgress?.(done, picked.length);
    }
  }
  await Promise.all(Array.from({ length: Math.min(FETCH_CONCURRENCY, picked.length) }, () => worker()));
  files.sort((a, b) => a.path.localeCompare(b.path));
  return {
    files,
    stats: {
      repo: repoLabel(ref),
      supportedFiles: supported,
      scanned: files.length,
      skippedTooLarge: tooLarge,
      skippedOverLimit: overLimit,
      failed,
      treeTruncated: payload.truncated === true,
    },
  };
}

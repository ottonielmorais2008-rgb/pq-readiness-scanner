import { describe, expect, it, vi } from "vitest";
import {
  blobUrl,
  fetchRepoFiles,
  MAX_FILE_BYTES,
  MAX_FILES,
  parseRepoInput,
  rankPath,
  RepoFetchError,
  selectFiles,
} from "../src/lib/github";
import { mockResponse } from "./helpers";

describe("parseRepoInput", () => {
  it("accepts URLs, hosts without a scheme and owner/repo", () => {
    expect(parseRepoInput("https://github.com/openssl/openssl")).toEqual({ owner: "openssl", repo: "openssl" });
    expect(parseRepoInput("github.com/golang/go/")).toEqual({ owner: "golang", repo: "go" });
    expect(parseRepoInput("www.github.com/a-b/c.d.git")).toEqual({ owner: "a-b", repo: "c.d" });
    expect(parseRepoInput("  psf/requests  ")).toEqual({ owner: "psf", repo: "requests" });
    expect(parseRepoInput("https://github.com/o/r?tab=readme#top")).toEqual({ owner: "o", repo: "r" });
  });

  it("reads a branch and folder from /tree/ links", () => {
    expect(parseRepoInput("https://github.com/o/r/tree/main/src/crypto")).toEqual({ owner: "o", repo: "r", ref: "main", subpath: "src/crypto" });
    expect(parseRepoInput("https://github.com/o/r/tree/v1.2.0")).toEqual({ owner: "o", repo: "r", ref: "v1.2.0" });
    expect(parseRepoInput("https://github.com/o/r/blob/dev/a%20b/k.py")).toEqual({ owner: "o", repo: "r", ref: "dev", subpath: "a b/k.py" });
  });

  it("rejects other hosts, bad names and extra path parts", () => {
    expect(parseRepoInput("")).toBeNull();
    expect(parseRepoInput("just-a-word")).toBeNull();
    expect(parseRepoInput("https://gitlab.com/o/r")).toBeNull();
    expect(parseRepoInput("https://github.com/o/r/issues/4")).toBeNull();
    expect(parseRepoInput("-bad/repo")).toBeNull();
    expect(parseRepoInput("o/..")).toBeNull();
    expect(parseRepoInput("o/re po")).toBeNull();
  });
});

describe("blobUrl", () => {
  it("links to a line on the chosen branch", () => {
    expect(blobUrl({ owner: "o", repo: "r", ref: "main" }, "src/a b.ts", 12)).toBe("https://github.com/o/r/blob/main/src/a%20b.ts#L12");
    expect(blobUrl({ owner: "o", repo: "r" }, "x.go")).toBe("https://github.com/o/r/blob/HEAD/x.go");
  });
});

describe("selectFiles", () => {
  const item = (path: string, size = 100, type = "blob") => ({ path, type, size });

  it("keeps only supported blobs under the folder and counts what it skips", () => {
    const result = selectFiles(
      [
        item("src/a.ts"),
        item("src/big.js", MAX_FILE_BYTES + 1),
        item("node_modules/x/y.js"),
        item("README.md"),
        item("src", 0, "tree"),
        item("other/b.py"),
      ],
      "src",
    );
    expect(result.picked.map((p) => p.path)).toEqual(["src/a.ts"]);
    expect(result.supported).toBe(2);
    expect(result.tooLarge).toBe(1);
  });

  it("accepts a single file as the subpath", () => {
    const result = selectFiles([item("a/b.py"), item("a/c.py")], "a/b.py");
    expect(result.picked.map((p) => p.path)).toEqual(["a/b.py"]);
  });

  it("puts crypto-looking files first and caps the file count", () => {
    const many = Array.from({ length: MAX_FILES + 20 }, (_, i) => item(`src/file${String(i).padStart(3, "0")}.ts`, 10));
    many.push(item("src/zzz/crypto.ts", 10));
    const result = selectFiles(many);
    expect(result.picked).toHaveLength(MAX_FILES);
    expect(result.picked[0]!.path).toBe("src/zzz/crypto.ts");
    expect(result.overLimit).toBe(21);
  });

  it("stops at the total byte budget", () => {
    const files = Array.from({ length: 30 }, (_, i) => item(`src/f${i}.ts`, 190_000));
    const result = selectFiles(files);
    expect(result.picked.length).toBeLessThan(30);
    expect(result.picked.length * 190_000).toBeLessThanOrEqual(3_000_000);
  });

  it("ranks tests lower than source", () => {
    expect(rankPath("src/tls.ts")).toBeGreaterThan(rankPath("src/app.ts"));
    expect(rankPath("tests/app.test.ts")).toBeLessThan(rankPath("src/app.ts"));
  });
});

describe("fetchRepoFiles", () => {
  const ref = { owner: "o", repo: "r" };

  function routes(map: Record<string, Response | (() => Response)>) {
    return vi.fn(async (url: string | URL | Request) => {
      const key = String(url);
      const hit = Object.entries(map).find(([prefix]) => key.startsWith(prefix));
      if (!hit) return mockResponse(404, { message: "Not Found" });
      return typeof hit[1] === "function" ? hit[1]() : hit[1].clone();
    }) as unknown as typeof fetch;
  }

  it("lists the tree through the API and downloads files from raw.githubusercontent.com", async () => {
    const fetchFn = routes({
      "https://api.github.com/repos/o/r/git/trees/HEAD?recursive=1": mockResponse(200, {
        truncated: false,
        tree: [
          { path: "src/a.ts", type: "blob", size: 20 },
          { path: "src/b.py", type: "blob", size: 20 },
          { path: "docs/x.md", type: "blob", size: 20 },
        ],
      }),
      "https://raw.githubusercontent.com/o/r/HEAD/src/a.ts": new Response('createHash("md5")'),
      "https://raw.githubusercontent.com/o/r/HEAD/src/b.py": new Response("import rsa"),
    });
    const progress: number[] = [];
    const result = await fetchRepoFiles(ref, { fetchFn, onProgress: (done) => progress.push(done) });
    expect(result.files.map((f) => f.path)).toEqual(["src/a.ts", "src/b.py"]);
    expect(result.files[0]!.content).toBe('createHash("md5")');
    expect(result.stats).toMatchObject({ repo: "o/r", supportedFiles: 2, scanned: 2, failed: 0, treeTruncated: false });
    expect(progress).toEqual([1, 2]);
    const calls = (fetchFn as unknown as ReturnType<typeof vi.fn>).mock.calls.map((c) => String(c[0]));
    expect(calls.filter((url) => url.startsWith("https://api.github.com"))).toHaveLength(1);
    const init = (fetchFn as unknown as ReturnType<typeof vi.fn>).mock.calls[0]![1] as RequestInit;
    expect(JSON.stringify(init.headers)).not.toMatch(/authorization/i);
  });

  it("uses the given branch and encodes file paths", async () => {
    const fetchFn = routes({
      "https://api.github.com/repos/o/r/git/trees/dev?recursive=1": mockResponse(200, { tree: [{ path: "a b/k.py", type: "blob", size: 5 }] }),
      "https://raw.githubusercontent.com/o/r/dev/a%20b/k.py": new Response("x"),
    });
    const result = await fetchRepoFiles({ ...ref, ref: "dev" }, { fetchFn });
    expect(result.files).toHaveLength(1);
  });

  it("reports truncated trees, failed downloads and binary files", async () => {
    const fetchFn = routes({
      "https://api.github.com/": mockResponse(200, {
        truncated: true,
        tree: [
          { path: "a.ts", type: "blob", size: 5 },
          { path: "b.ts", type: "blob", size: 5 },
          { path: "c.ts", type: "blob", size: 5 },
        ],
      }),
      "https://raw.githubusercontent.com/o/r/HEAD/a.ts": new Response("ok"),
      "https://raw.githubusercontent.com/o/r/HEAD/b.ts": new Response("nope", { status: 500 }),
      "https://raw.githubusercontent.com/o/r/HEAD/c.ts": new Response("bin\u0000ary"),
    });
    const result = await fetchRepoFiles(ref, { fetchFn });
    expect(result.stats).toMatchObject({ scanned: 1, failed: 2, treeTruncated: true });
  });

  it("explains a missing repository", async () => {
    const fetchFn = routes({ "https://api.github.com/": mockResponse(404, { message: "Not Found" }) });
    await expect(fetchRepoFiles(ref, { fetchFn })).rejects.toThrow(/Could not find o\/r/);
    await expect(fetchRepoFiles({ ...ref, ref: "nope" }, { fetchFn })).rejects.toThrow(/at "nope"/);
  });

  it("explains the anonymous rate limit", async () => {
    const limited = new Response("{}", { status: 403, headers: { "x-ratelimit-remaining": "0", "x-ratelimit-reset": "1893456000" } });
    const fetchFn = routes({ "https://api.github.com/": limited });
    await expect(fetchRepoFiles(ref, { fetchFn })).rejects.toThrow(/60 requests per hour/);
  });

  it("explains network failures and unexpected statuses", async () => {
    const offline = vi.fn(async () => {
      throw new TypeError("network");
    }) as unknown as typeof fetch;
    await expect(fetchRepoFiles(ref, { fetchFn: offline })).rejects.toBeInstanceOf(RepoFetchError);
    const broken = routes({ "https://api.github.com/": mockResponse(500, {}) });
    await expect(fetchRepoFiles(ref, { fetchFn: broken })).rejects.toThrow(/HTTP 500/);
  });

  it("handles an empty tree", async () => {
    const fetchFn = routes({ "https://api.github.com/": mockResponse(200, { tree: [] }) });
    const result = await fetchRepoFiles(ref, { fetchFn });
    expect(result.files).toEqual([]);
    expect(result.stats.scanned).toBe(0);
  });
});

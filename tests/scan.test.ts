import { describe, expect, it } from "vitest";
import {
  commentStyleForPath,
  detectLanguage,
  isScannable,
  locationLabel,
  maskComments,
  scanFiles,
  scanPaste,
  scanSource,
  styleForLanguage,
} from "../src/lib/scan";
import { SAMPLES } from "../src/lib/samples";

const scan = (code: string, style: Parameters<typeof scanSource>[2]) => scanSource("f", code, style).map((f) => `${f.line}:${f.ruleId}`);

describe("maskComments", () => {
  it("blanks line and block comments in C-style languages but keeps columns", () => {
    const lines = maskComments("const a = 1; // RSA here\n/* MD5\n still comment */ const b = 2;", "c");
    expect(lines[0]).toBe("const a = 1;            ");
    expect(lines[1]!.trim()).toBe("");
    expect(lines[2]!.trim()).toBe("const b = 2;");
    expect(lines[0]!.length).toBe("const a = 1; // RSA here".length);
  });

  it("keeps // inside strings such as URLs", () => {
    const [line] = maskComments(`const url = "https://example.com/rsa"; // note`, "c");
    expect(line).toContain("https://example.com/rsa");
    expect(line).not.toContain("note");
  });

  it("handles hash comments and ignores # inside strings", () => {
    const lines = maskComments(`key = "a#b" # RSA note\n# full line md5`, "hash");
    expect(lines[0]).toContain("a#b");
    expect(lines[0]).not.toContain("RSA");
    expect(lines[1]!.trim()).toBe("");
  });

  it("treats Python docstrings as comments but keeps assigned triple-quoted strings", () => {
    const code = `def f():\n    """Uses RSA and MD5."""\n    x = """-----BEGIN RSA PRIVATE KEY-----"""\n    return x`;
    const lines = maskComments(code, "python");
    expect(lines[1]!.trim()).toBe("");
    expect(lines[2]).toContain("RSA");
  });

  it("handles multi-line Python docstrings", () => {
    const code = `"""\nECDSA notes\nmore SHA-1\n"""\nimport hashlib`;
    const lines = maskComments(code, "python");
    expect(lines.slice(0, 4).join("").trim()).toBe("");
    expect(lines[4]).toBe("import hashlib");
  });

  it("does not take Rust lifetimes for string quotes", () => {
    const [line] = maskComments("fn name<'a>(s: &'a str) -> &'a str { s } // md5", "rust");
    expect(line).not.toContain("md5");
  });

  it("handles XML comments and INI semicolons", () => {
    expect(maskComments("<!-- RSA --><key>x</key>", "xml")[0]).toContain("<key>");
    expect(maskComments("; RSA\nname = value ; md5", "ini").join("")).not.toMatch(/RSA|md5/);
  });

  it("leaves everything alone for styles without comments", () => {
    expect(maskComments("# RSA", "none")).toEqual(["# RSA"]);
  });

  it("keeps template literal contents", () => {
    const lines = maskComments("const s = `line one\n// RSA inside template\nend`;", "c");
    expect(lines[1]).toContain("RSA");
  });
});

describe("scanSource on real-looking snippets", () => {
  it("finds nothing in comment-only code", () => {
    const code = `// TODO: replace RSA and ECDSA with something newer\n/*\n * md5 and sha1 are bad\n */\n# not a comment in JS\nconst ok = 1;`;
    expect(scan(code, "c")).toEqual([]);
  });

  it("finds nothing in a Python file that only mentions algorithms in comments and docstrings", () => {
    const code = `"""Helpers. We avoid MD5, SHA-1 and RSA."""\nimport secrets\n\n# secp256k1 is not used here\ndef token():\n    return secrets.token_hex(32)\n`;
    expect(scan(code, "python")).toEqual([]);
  });

  it("finds Go crypto with correct line numbers", () => {
    const code = `package main\n\nimport (\n\t"crypto/ecdsa"\n\t"crypto/elliptic"\n\t"crypto/md5"\n)\n\nfunc main() {\n\tkey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)\n\t_ = md5.Sum(nil)\n}\n`;
    const found = scan(code, "c");
    expect(found).toContain("4:ecdsa");
    expect(found).toContain("6:md5");
    expect(found).toContain("10:ecdsa");
    expect(found).toContain("11:md5");
  });

  it("finds Java key agreement and signatures", () => {
    const code = `KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");\nkpg.initialize(new ECGenParameterSpec("secp256r1"));\nKeyAgreement ka = KeyAgreement.getInstance("ECDH");\nSignature s = Signature.getInstance("SHA256withECDSA");`;
    expect(scan(code, "c")).toEqual(["1:ec-key", "2:nist-curve", "3:ecdh", "4:ecdsa"]);
  });

  it("finds nginx and OpenSSL config issues", () => {
    const code = `ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;\n# ssl_ciphers DHE-RSA-AES256-SHA;\nssl_dhparam /etc/ssl/dh.pem;`;
    const found = scan(code, "hash");
    expect(found).toContain("1:ecdh");
    expect(found).toContain("1:rsa-sign");
    expect(found).toContain("3:dh");
    expect(found.some((entry) => entry.startsWith("2:"))).toBe(false);
  });

  it("finds Rust crates", () => {
    const code = `use rsa::{RsaPrivateKey, Oaep};\nuse sha1::Sha1;\nuse ed25519_dalek::SigningKey;\nlet padding = Oaep::new::<Sha256>();`;
    expect(scan(code, "rust")).toEqual(["1:rsa", "2:sha1", "3:ed25519", "4:rsa-encrypt"]);
  });

  it("finds Terraform and Kubernetes key settings", () => {
    const code = `resource "tls_private_key" "k" {\n  algorithm = "RSA"\n  rsa_bits  = 4096\n}\nprivateKey:\n  algorithm: ECDSA\n  size: 256\n`;
    expect(scan(code, "hash")).toEqual(["2:rsa", "3:rsa", "6:ecdsa"]);
  });

  it("returns one finding per family per line", () => {
    const found = scanSource("f", `const a = ECDH + ECDSA + secp256k1;`, "c");
    expect(found).toHaveLength(1);
    expect(found[0]!.ruleId).toBe("ecdh");
  });

  it("keeps a clipped original line as the snippet", () => {
    const [finding] = scanSource("f", `    const h = createHash("md5"); // legacy`, "c");
    expect(finding!.snippet).toBe(`const h = createHash("md5"); // legacy`);
  });

  it("caps findings per file", () => {
    const code = Array.from({ length: 50 }, () => `md5(x)`).join("\n");
    expect(scanSource("f", code, "c", { maxFindingsPerFile: 10 })).toHaveLength(10);
  });
});

describe("paths and languages", () => {
  it("picks comment styles by extension and file name", () => {
    expect(commentStyleForPath("src/a.ts")).toBe("c");
    expect(commentStyleForPath("lib/a.py")).toBe("python");
    expect(commentStyleForPath("src/lib.rs")).toBe("rust");
    expect(commentStyleForPath("deploy/Dockerfile")).toBe("hash");
    expect(commentStyleForPath("certs/server.pem")).toBe("none");
    expect(commentStyleForPath("pom.xml")).toBe("xml");
    expect(commentStyleForPath("app.ini")).toBe("ini");
  });

  it("skips vendored, minified, lock and unsupported files", () => {
    expect(isScannable("src/auth/keys.ts")).toBe(true);
    expect(isScannable("config/nginx.conf")).toBe(true);
    expect(isScannable("home/.ssh/authorized_keys")).toBe(true);
    expect(isScannable("node_modules/x/index.js")).toBe(false);
    expect(isScannable("static/app.min.js")).toBe(false);
    expect(isScannable("package-lock.json")).toBe(false);
    expect(isScannable("docs/readme.md")).toBe(false);
    expect(isScannable("logo.png")).toBe(false);
    expect(isScannable("types/index.d.ts")).toBe(false);
  });

  it("detects the language of pasted code", () => {
    expect(detectLanguage("package main\n\nfunc main() {}")).toBe("go");
    expect(detectLanguage("fn main() { let mut x = 1; }")).toBe("rust");
    expect(detectLanguage("import hashlib\n\ndef f():\n    pass")).toBe("python");
    expect(detectLanguage("public class A { }")).toBe("java");
    expect(detectLanguage("const a = require('crypto');")).toBe("javascript");
    expect(detectLanguage("openssl genrsa -out k.pem 2048")).toBe("shell");
    expect(detectLanguage("-----BEGIN RSA PRIVATE KEY-----\nabc")).toBe("text");
    expect(detectLanguage("hello world")).toBe("generic");
  });

  it("uses the chosen language over detection", () => {
    expect(styleForLanguage("python", "const x = 1")).toBe("python");
    expect(styleForLanguage("auto", "import hashlib\ndef f():\n    pass")).toBe("python");
  });
});

describe("scanPaste and scanFiles", () => {
  it("scans the built-in samples and counts levels", () => {
    const result = scanPaste(SAMPLES[0]!.code);
    const rules = result.findings.map((f) => f.ruleId);
    expect(rules).toEqual(expect.arrayContaining(["rsa-small", "rsa-encrypt", "ecdh", "rsa-sign", "md5", "sha1", "ed25519", "x25519"]));
    expect(result.findings.every((f) => !f.snippet.includes("Old notes mention"))).toBe(true);
    expect(result.findings[0]!.level).toBe("high");
    expect(result.summary.total).toBe(result.findings.length);
    expect(result.summary.byLevel.high + result.summary.byLevel.medium + result.summary.byLevel.low).toBe(result.summary.total);
    expect(result.findings.map((f) => f.id)).toEqual(result.findings.map((_, i) => `F${i + 1}`));
  });

  it("scans the config sample", () => {
    const rules = scanPaste(SAMPLES[1]!.code).findings.map((f) => f.ruleId);
    expect(rules).toEqual(expect.arrayContaining(["ecdh", "dh", "rsa", "nist-curve", "ed25519", "rsa-sign"]));
  });

  it("sorts high before medium before low, then by file and line", () => {
    const result = scanFiles([
      { path: "b.js", content: `x = "ed25519"\ny = md5(1)` },
      { path: "a.js", content: `z = createECDH("x")` },
    ]);
    expect(result.findings.map((f) => `${f.level}:${f.file}:${f.line}`)).toEqual(["high:a.js:1", "high:b.js:2", "low:b.js:1"]);
    expect(result.summary.files).toBe(2);
    expect(result.summary.filesWithFindings).toBe(2);
    expect(result.summary.quantum).toBe(2);
    expect(result.summary.classical).toBe(1);
  });

  it("labels pasted code by line and repository files by path", () => {
    expect(locationLabel({ file: "pasted-code", line: 8 })).toBe("line 8");
    expect(locationLabel({ file: "src/a.ts", line: 8 })).toBe("src/a.ts:8");
  });

  it("reports an empty scan cleanly", () => {
    const result = scanPaste("const answer = 42;");
    expect(result.findings).toEqual([]);
    expect(result.summary.total).toBe(0);
  });
});

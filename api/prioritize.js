// src/lib/gemini.ts
var DEFAULT_MODEL = "gemini-3.5-flash-lite";
function getGeminiApiKey(env = process.env) {
  const key = env.GEMINI_API_KEY ?? env.GOOGLE_GENERATIVE_AI_API_KEY ?? env.GOOGLE_API_KEY;
  if (!key || !key.trim()) return void 0;
  return key.trim();
}
function getModelId(env = process.env) {
  return env.GOOGLE_MODEL?.trim() || DEFAULT_MODEL;
}
async function callGemini(options) {
  const fetchFn = options.fetchFn ?? fetch;
  const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(options.model)}:generateContent`;
  const response = await fetchFn(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", "x-goog-api-key": options.apiKey },
    body: JSON.stringify({
      systemInstruction: { parts: [{ text: options.system }] },
      contents: [{ role: "user", parts: [{ text: options.user }] }],
      generationConfig: { temperature: 0.2, maxOutputTokens: 4096, responseMimeType: "application/json" }
    })
  });
  if (!response.ok) throw new Error(`The model service is unavailable right now (HTTP ${response.status}).`);
  const payload = await response.json();
  const text = payload.candidates?.[0]?.content?.parts?.map((part) => part.text ?? "").join("").trim();
  if (!text) throw new Error("The model returned an empty response.");
  return text;
}

// src/lib/http.ts
var MAX_BODY_BYTES = 6e4;
function methodOf(req) {
  return (req.method ?? "GET").toUpperCase();
}
function header(req, name) {
  const value = req.headers?.[name] ?? req.headers?.[name.toLowerCase()];
  if (Array.isArray(value)) return value[0];
  return value;
}
function byteLength(value) {
  return new TextEncoder().encode(value).length;
}
function tooLarge(req, max = MAX_BODY_BYTES) {
  const length = header(req, "content-length");
  if (length && Number(length) > max) return true;
  if (typeof req.body === "string" && byteLength(req.body) > max) return true;
  return false;
}
function readJsonBody(req) {
  if (req.body == null || req.body === "") {
    return { ok: false, error: "Invalid JSON body." };
  }
  if (typeof req.body === "string") {
    try {
      return { ok: true, value: JSON.parse(req.body) };
    } catch {
      return { ok: false, error: "Invalid JSON body." };
    }
  }
  return { ok: true, value: req.body };
}
function cors(res) {
  res.setHeader?.("Access-Control-Allow-Origin", "*");
  res.setHeader?.("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader?.("Access-Control-Allow-Headers", "Content-Type");
}

// src/lib/prioritize.ts
import { z } from "zod";

// src/lib/rules.ts
var LEVELS = ["high", "medium", "low"];
var REPLACEMENT_KEM = "ML-KEM-768 or ML-KEM-1024 (FIPS 203); use hybrid X25519 + ML-KEM while peers catch up";
var REPLACEMENT_SIG = "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)";
var REPLACEMENT_HASH = "SHA-256 or stronger (SHA-384 or SHA-512 for CNSA 2.0); Argon2id or bcrypt for passwords";
var NOT_ALNUM = "(?<![A-Za-z0-9])";
var NOT_ALNUM_OR_SEP = "(?<![A-Za-z0-9_-])";
var RULES = [
  {
    id: "rsa-small",
    family: "rsa",
    algorithm: "Public key under 2048 bits",
    kind: "classical",
    category: "key-size",
    level: "high",
    replacement: `a stronger key right away (at least 3072-bit RSA), then migrate to ${REPLACEMENT_KEM}, or ${REPLACEMENT_SIG} for signatures`,
    why: "NIST's minimum of 112 bits of security needs RSA or finite-field keys of at least 2048 bits, so a shorter key is weak today and not only a future quantum risk.",
    patterns: [
      /\bmodulusLength\s*[:=]\s*(?:512|768|1024)\b/,
      /\brsa[:_ -]?(?:512|768|1024)\b/i,
      /\bgenrsa\b[^\n]*\s(?:512|768|1024)\b/i,
      /\bRSA\.generate\(\s*(?:512|768|1024)\b/,
      /\bkey_?size\s*[:=]\s*(?:512|768|1024)\b/i,
      /\brsa\.GenerateKey\([^,]+,\s*(?:512|768|1024)\)/,
      /\bRsaPrivateKey::new\([^,]+,\s*(?:512|768|1024)\)/
    ]
  },
  {
    id: "rsa-encrypt",
    family: "rsa",
    algorithm: "RSA encryption / key transport",
    kind: "quantum",
    category: "encryption",
    level: "high",
    replacement: REPLACEMENT_KEM,
    why: "Shor's algorithm recovers RSA private keys. Data encrypted to an RSA key today can be recorded now and decrypted later, so key transport has the most urgent exposure.",
    patterns: [
      /\b(?:publicEncrypt|privateDecrypt|privateEncrypt|publicDecrypt)\b/,
      /RSA-OAEP|RSAES-OAEP|RSA\/ECB\/|RSA\/NONE\//i,
      /Cipher\.getInstance\(\s*["']RSA/,
      /\b(?:PKCS1_OAEP|EncryptOAEP|EncryptPKCS1v15|DecryptOAEP|DecryptPKCS1v15|RSA_PKCS1_OAEP_PADDING|RSA_PKCS1_PADDING)\b/,
      /\bPkcs1v15Encrypt\b|\bOaep::new/,
      /\bTLS_RSA_WITH_/,
      /\bRSAES\b/
    ]
  },
  {
    id: "rsa-sign",
    family: "rsa",
    algorithm: "RSA signature",
    kind: "quantum",
    category: "signature",
    level: "medium",
    replacement: REPLACEMENT_SIG,
    why: "Shor's algorithm forges RSA signatures once a large quantum computer exists. Signatures cannot be decrypted retroactively, so they are less urgent than key transport, but long-lived keys, firmware and certificates need an early plan.",
    patterns: [
      /RSASSA|RSA-PSS|RSA-SHA\d+/i,
      /(?:ECDHE|DHE)[-_]RSA/,
      /(?:SHA\d*|MD5|SHA-?\d+)with(?:RSA)/i,
      /["'](?:RS|PS)(?:256|384|512)["']/,
      /\b(?:SignPKCS1v15|SignPSS|VerifyPKCS1v15|VerifyPSS)\b/,
      /\bssh-rsa\b|\brsa-sha2-(?:256|512)\b/,
      /\bPKCS1_v1_5\b|\bPKCS1_PSS\b|\bpkcs1_15\b/,
      /\bRSA_PKCS1_\w+|\bRSA_PSS_\w+/,
      /\bRsaPkcs1(?:v15)?Sign|\bSigningKey::<?Sha\d+>?/
    ]
  },
  {
    id: "rsa",
    family: "rsa",
    algorithm: "RSA",
    kind: "quantum",
    category: "public-key",
    level: "high",
    replacement: `${REPLACEMENT_KEM} for key exchange or encryption; ${REPLACEMENT_SIG} for signatures`,
    why: "Shor's algorithm breaks RSA at any key size. The line does not show whether the key is used for encryption or signing, so it is rated as key exchange until you check.",
    patterns: [
      new RegExp(`${NOT_ALNUM}(?:RSA|Rsa|rsa)(?![a-z0-9])`),
      /\bgenrsa\b|\brsautl\b|\bopenssl\s+rsa\b/,
      /\bParsePKCS1(?:Private|Public)Key\b|\bMarshalPKCS1(?:Private|Public)Key\b/
    ]
  },
  {
    id: "dsa",
    family: "dsa",
    algorithm: "DSA",
    kind: "quantum",
    category: "signature",
    level: "high",
    replacement: REPLACEMENT_SIG,
    why: "DSA is broken by Shor's algorithm and is also being phased out classically: FIPS 186-5 no longer approves it for generating signatures.",
    patterns: [new RegExp(`${NOT_ALNUM_OR_SEP}(?:DSA|dsa)(?![A-Za-z0-9])`), /\bssh-dss\b/]
  },
  {
    id: "dh",
    family: "dh",
    algorithm: "Diffie-Hellman",
    kind: "quantum",
    category: "key-exchange",
    level: "high",
    replacement: REPLACEMENT_KEM,
    why: "Finite-field Diffie-Hellman falls to Shor's algorithm. Recorded handshakes can be decrypted later, so key exchange is the urgent part of the migration.",
    patterns: [
      /Diffie[- ]?Hellman|createDiffieHellman|getDiffieHellman|diffie-hellman-group/i,
      /\bDHE?[-_](?:RSA|DSS|AES|CHACHA|WITH)|\bTLS_DHE_|\bssl_dhparam\b|\bdhparams?\b|DH PARAMETERS|\bgenerate_parameters\b/i,
      /\bDHE\b|\bmodp\d{3,5}\b/
    ]
  },
  {
    id: "ecdh",
    family: "ec",
    algorithm: "ECDH / ECDHE",
    kind: "quantum",
    category: "key-exchange",
    level: "high",
    replacement: REPLACEMENT_KEM,
    why: "Elliptic-curve Diffie-Hellman falls to Shor's algorithm. A recorded handshake can be decrypted later, so key exchange is the urgent part of the migration.",
    patterns: [
      new RegExp(`${NOT_ALNUM}(?:ECDHE?|Ecdh)(?![a-z0-9])`),
      /createECDH/,
      // Lower-case "ecdh" is a common variable name, so it only counts as a package, a config key or part of a name.
      /(?<![A-Za-z0-9])ecdh(?:[-_]|\.(?:P\d{3}|X25519)\b)/
    ]
  },
  {
    id: "ecdsa",
    family: "ec",
    algorithm: "ECDSA",
    kind: "quantum",
    category: "signature",
    level: "medium",
    replacement: REPLACEMENT_SIG,
    why: "Shor's algorithm forges ECDSA signatures once a large quantum computer exists. Signatures are less urgent than key exchange, but long-lived signing keys, certificates and firmware need an early plan.",
    patterns: [
      /(?:(?<![A-Za-z0-9])|(?<=with))(?:ECDSA|Ecdsa|ecdsa)(?![a-z0-9])/,
      /["'](?:ES256|ES384|ES512)["']/
    ]
  },
  {
    id: "secp256k1",
    family: "ec",
    algorithm: "secp256k1",
    kind: "quantum",
    category: "signature",
    level: "medium",
    replacement: `${REPLACEMENT_SIG} for off-chain signing; on-chain keys depend on the chain's own post-quantum roadmap`,
    why: "secp256k1 is an elliptic curve, so Shor's algorithm recovers its private keys. It is mostly used for signatures, which have no drop-in replacement on today's blockchains.",
    patterns: [/secp256k1|P256K1/i, new RegExp(`${NOT_ALNUM}k256::`), /["']ES256K["']/]
  },
  {
    id: "nist-curve",
    family: "ec",
    algorithm: "NIST curve (P-256 / P-384 / P-521)",
    kind: "quantum",
    category: "public-key",
    level: "medium",
    replacement: `${REPLACEMENT_KEM} for key agreement; ${REPLACEMENT_SIG} for signatures`,
    why: "NIST P-curves are elliptic curves and fall to Shor's algorithm. NIST plans to deprecate them after 2030 and disallow them after 2035 (NIST IR 8547).",
    patterns: [
      new RegExp(
        `${NOT_ALNUM}(?:P-?(?:256|384|521)(?![0-9A-Za-z])|prime256v1|secp(?:256|384|521)r1|nistp(?:256|384|521)|NIST ?P-?(?:256|384|521)|NIST(?:256|384|521)p)`,
        "i"
      ),
      /\bX9_62_prime256v1\b/
    ]
  },
  {
    id: "ec-key",
    family: "ec",
    algorithm: "Elliptic-curve key",
    kind: "quantum",
    category: "public-key",
    level: "medium",
    replacement: `${REPLACEMENT_KEM} for key agreement; ${REPLACEMENT_SIG} for signatures`,
    why: "Elliptic-curve keys fall to Shor's algorithm. The line does not show the curve or the purpose, so check how the key is used.",
    patterns: [
      /BEGIN EC (?:PRIVATE KEY|PARAMETERS)/,
      /getInstance\(\s*["']EC["']/,
      /\bECGenParameterSpec\b|\bECParameterSpec\b|\bECPublicKey\b|\bECPrivateKey\b/,
      /generateKeyPair(?:Sync)?\(\s*["']ec["']/,
      /\bnamedCurve\b/,
      /(?<![A-Za-z0-9_])ec\.(?:generate_private_key|derive_private_key|EllipticCurve)/,
      /\becparam\b|\bopenssl\s+ec\b|-algorithm\s+EC\b/,
      /["']kty["']\s*:\s*["']EC["']/
    ]
  },
  {
    id: "ed25519",
    family: "ed25519",
    algorithm: "Ed25519 / EdDSA",
    kind: "quantum",
    category: "signature",
    level: "low",
    replacement: REPLACEMENT_SIG,
    why: "Ed25519 is an elliptic-curve signature scheme, so Shor's algorithm breaks it too. It is rated lower because it is used for signatures, which cannot be decrypted retroactively, and modern code usually makes keys easy to rotate. It still needs a migration plan.",
    patterns: [
      new RegExp(`${NOT_ALNUM}(?:ed25519|ed448)(?![0-9])`, "i"),
      new RegExp(`${NOT_ALNUM}EdDSA(?![A-Za-z0-9])`)
    ]
  },
  {
    id: "x25519",
    family: "x25519",
    algorithm: "X25519 / Curve25519",
    kind: "quantum",
    category: "key-exchange",
    level: "medium",
    replacement: "Hybrid X25519 + ML-KEM-768 (X25519MLKEM768), then ML-KEM (FIPS 203) alone",
    why: "X25519 is an elliptic-curve key exchange, so Shor's algorithm breaks it and recorded traffic can be decrypted later. It is rated medium rather than high because hybrid X25519 + ML-KEM is a standard, drop-in way to migrate.",
    patterns: [new RegExp(`${NOT_ALNUM}(?:x25519|x448|curve25519)(?![0-9])`, "i")]
  },
  {
    id: "md5",
    family: "md5",
    algorithm: "MD5",
    kind: "classical",
    category: "hash",
    level: "high",
    replacement: REPLACEMENT_HASH,
    why: "MD5 collisions are cheap to produce, so it is broken for signatures, certificates and integrity checks today. This is a classical weakness, not a quantum one.",
    patterns: [new RegExp(`${NOT_ALNUM}(?:MD5|Md5|md5)(?![a-z0-9])`)]
  },
  {
    id: "sha1",
    family: "sha1",
    algorithm: "SHA-1",
    kind: "classical",
    category: "hash",
    level: "medium",
    replacement: REPLACEMENT_HASH,
    why: "SHA-1 collisions have been demonstrated, and NIST has deprecated it. It is fine for non-security checksums and for HMAC, but not for signatures or certificates. This is a classical weakness, not a quantum one.",
    patterns: [
      new RegExp(`${NOT_ALNUM}(?:SHA-?1|Sha-?1|sha-?1)(?![0-9a-z])`),
      /SHA-?1(?=with)/i
    ]
  }
];
var RULE_INFO = Object.fromEntries(
  RULES.map(({ id, algorithm, kind, category, level, replacement, why }) => [id, { id, algorithm, kind, category, level, replacement, why }])
);
var RULE_IDS = RULES.map((rule) => rule.id);
function phaseOf(info, level = info.level) {
  if (info.kind === "classical") return "fix-now";
  if (level === "high") return "migrate-first";
  if (level === "medium") return "migrate-next";
  return "monitor";
}
var PHASE_ORDER = ["fix-now", "migrate-first", "migrate-next", "monitor"];

// src/lib/plan.ts
var PHASE_INTRO = {
  "fix-now": "Weak even without a quantum computer",
  "migrate-first": "Key exchange and encryption: recorded traffic can be decrypted later",
  "migrate-next": "Signatures and curves that need a plan",
  monitor: "Lower urgency"
};
function plural(count, word) {
  return `${count} ${word}${count === 1 ? "" : "s"}`;
}
function placesIn(group) {
  const files = new Set(group.map((finding) => finding.file));
  return `${plural(group.length, "place")} in ${plural(files.size, "file")}`;
}
function buildRulesPlan(findings, notice) {
  const groups = /* @__PURE__ */ new Map();
  for (const finding of findings) {
    const list = groups.get(finding.ruleId) ?? [];
    list.push(finding);
    groups.set(finding.ruleId, list);
  }
  const rank = (group) => {
    const first = group[0];
    const info = RULE_INFO[first.ruleId];
    const bestLevel = ["high", "medium", "low"].find((level) => group.some((finding) => finding.level === level)) ?? info.level;
    return [PHASE_ORDER.indexOf(phaseOf(info, bestLevel)), ["high", "medium", "low"].indexOf(bestLevel), -group.length];
  };
  const ordered = [...groups.values()].sort((a, b) => {
    const ra = rank(a);
    const rb = rank(b);
    return ra[0] - rb[0] || ra[1] - rb[1] || ra[2] - rb[2] || a[0].ruleId.localeCompare(b[0].ruleId);
  });
  const steps = ordered.map((group, index) => {
    const info = RULE_INFO[group[0].ruleId];
    const bestLevel = ["high", "medium", "low"].find((level) => group.some((finding) => finding.level === level)) ?? info.level;
    const phase = phaseOf(info, bestLevel);
    return {
      priority: index + 1,
      title: `${info.algorithm}: ${placesIn(group)}`,
      findingIds: group.map((finding) => finding.id),
      action: `Replace with ${info.replacement}.`,
      rationale: `${PHASE_INTRO[phase]}. ${info.why}`
    };
  });
  const quantum = findings.filter((finding) => finding.kind === "quantum").length;
  const summary = findings.length ? `${plural(findings.length, "finding")}: ${quantum} quantum-vulnerable and ${findings.length - quantum} weak today. Start with the first step and work down; each step groups every place that uses the same algorithm.` : "No findings, so there is nothing to migrate.";
  return { source: "rules", summary, steps, uncovered: [], notice };
}

// src/lib/prioritize.ts
var MAX_FINDINGS_SENT = 150;
var MAX_STEPS = 12;
var findingInputSchema = z.object({
  id: z.string().regex(/^F\d{1,4}$/),
  ruleId: z.enum(RULE_IDS),
  file: z.string().min(1).max(300),
  line: z.number().int().min(1).max(1e7),
  level: z.enum(LEVELS)
});
var prioritizeInputSchema = z.object({
  findings: z.array(findingInputSchema).min(1).max(MAX_FINDINGS_SENT)
});
var modelOutputSchema = z.object({
  summary: z.string().min(1).max(900),
  steps: z.array(
    z.object({
      title: z.string().min(1).max(160),
      findingIds: z.array(z.string()).min(1).max(MAX_FINDINGS_SENT),
      action: z.string().min(1).max(700),
      rationale: z.string().min(1).max(700)
    })
  ).min(1).max(MAX_STEPS)
});
var PRIORITIZE_SYSTEM = `You are a cryptography migration assistant. You turn a list of scanner findings into a short, ordered post-quantum migration plan for a developer.
Ground every statement in the findings you are given:
- Refer to findings only by their ids (F1, F2, ...). Never invent files, line numbers, algorithms, libraries or counts.
- Use only these replacements: ML-KEM (FIPS 203) for key exchange and encryption, ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures, hybrid X25519 + ML-KEM during the transition, and SHA-256 or stronger (SHA-384 or SHA-512) for hashes. Use the replacement listed for each rule.
- Do not state dates, deadlines, years, vendors or CVEs.
- Order the steps by urgency: weak-today (classical) findings first, then key exchange and encryption (recorded traffic can be decrypted later), then signatures and curves, then low urgency.
- Group findings that need the same change into one step. Every finding id should appear in exactly one step.
- Keep each action to one or two concrete sentences and each rationale to one sentence.
Reply with JSON only: {"summary": string, "steps": [{"title": string, "findingIds": string[], "action": string, "rationale": string}]}.`;
function buildUserPrompt(input) {
  const usedRules = [...new Set(input.findings.map((finding) => finding.ruleId))];
  const rules = usedRules.map((id) => {
    const info = RULE_INFO[id];
    return `- ${id}: ${info.algorithm} (${info.kind === "quantum" ? "quantum-vulnerable" : "weak today"}, ${info.category}). Replacement: ${info.replacement}.`;
  });
  const lines = input.findings.map((finding) => `${finding.id} | ${finding.level} | ${finding.ruleId} | ${finding.file}:${finding.line}`);
  return `Rules that matched:
${rules.join("\n")}

Findings (id | risk level | rule | location):
${lines.join("\n")}`;
}
function extractJson(text) {
  const fenced = text.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = (fenced ? fenced[1] : text).trim();
  const start = candidate.indexOf("{");
  const end = candidate.lastIndexOf("}");
  if (start === -1 || end <= start) throw new Error("The model reply did not contain JSON.");
  return JSON.parse(candidate.slice(start, end + 1));
}
function toFindings(input) {
  return input.findings.map((finding) => {
    const info = RULE_INFO[finding.ruleId];
    return {
      id: finding.id,
      ruleId: finding.ruleId,
      file: finding.file,
      line: finding.line,
      algorithm: info.algorithm,
      kind: info.kind,
      category: info.category,
      level: finding.level,
      replacement: info.replacement,
      why: info.why,
      snippet: ""
    };
  });
}
var FILE_MENTION = /[\w./-]+\.(?:tsx?|jsx?|mjs|cjs|py|go|java|kt|rs|c|h|cpp|cs|rb|php|sh|tf|ya?ml|json|conf|cnf|pem|xml|toml|ini)\b/gi;
var YEAR = /\b(?:in|by|after|before|until|since|from|through|during)\s+(?:early |late |mid-?)?20[2-4]\d\b(?!\s*-?\s*bits?)/i;
function isUngrounded(text, files) {
  if (YEAR.test(text)) return true;
  const known = /* @__PURE__ */ new Set();
  for (const file of files) {
    known.add(file.toLowerCase());
    known.add((file.split("/").pop() ?? file).toLowerCase());
  }
  for (const mention of text.match(FILE_MENTION) ?? []) {
    if (!known.has(mention.toLowerCase())) return true;
  }
  return false;
}
function finalizeModelOutput(input, raw) {
  const parsed = modelOutputSchema.safeParse(extractJson(raw));
  if (!parsed.success) throw new Error("The model reply did not match the expected shape.");
  const known = new Set(input.findings.map((finding) => finding.id));
  const files = new Set(input.findings.map((finding) => finding.file));
  const used = /* @__PURE__ */ new Set();
  const steps = [];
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
    notice: uncovered.length ? `${uncovered.length} finding(s) are not covered by the AI plan. The rules-only plan below covers all of them.` : void 0
  };
}
function fallbackPlan(input, notice) {
  return buildRulesPlan(toFindings(input), notice);
}

// src/lib/rate-limit.ts
var hits = /* @__PURE__ */ new Map();
function allow(key, limit = 20, windowMs = 6e4, now = Date.now()) {
  const recent = (hits.get(key) ?? []).filter((time) => now - time < windowMs);
  if (recent.length >= limit) {
    hits.set(key, recent);
    return false;
  }
  recent.push(now);
  hits.set(key, recent);
  if (hits.size > 5e3) hits.clear();
  return true;
}
function clientIp(headers, fallback = "unknown") {
  const forwarded = headers["x-forwarded-for"];
  const value = Array.isArray(forwarded) ? forwarded[0] : forwarded;
  if (value && value.trim()) return value.split(",")[0].trim();
  const real = headers["x-real-ip"];
  const realValue = Array.isArray(real) ? real[0] : real;
  if (realValue && realValue.trim()) return realValue.trim();
  return fallback;
}

// src/lib/api.ts
var PRIORITIZE_ATTEMPTS = 3;
var PRIORITIZE_LIMIT = 8;
var defaultSleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
function guard(req, res, limit, now) {
  cors(res);
  const method = methodOf(req);
  if (method === "OPTIONS") {
    res.status(204).json(null);
    return false;
  }
  if (method !== "POST") {
    res.setHeader?.("Allow", "POST, OPTIONS");
    res.status(405).json({ error: "Use POST." });
    return false;
  }
  if (tooLarge(req)) {
    res.status(413).json({ error: "Request body is too large." });
    return false;
  }
  const ip = clientIp(req.headers ?? {}, req.socket?.remoteAddress);
  if (!allow(`prioritize:${ip}`, limit, 6e4, now)) {
    res.status(429).json({ error: "Too many requests. Wait a minute and try again." });
    return false;
  }
  return true;
}
async function executePrioritize(body, deps = {}) {
  const parsed = prioritizeInputSchema.safeParse(body);
  if (!parsed.success) return { ok: false, status: 400, error: "Send 1 to 150 findings with an id, rule, file, line and level." };
  const input = parsed.data;
  const env = deps.env ?? process.env;
  const apiKey = getGeminiApiKey(env);
  if (!apiKey) return { ok: true, plan: fallbackPlan(input, "No Gemini key is configured, so this is the built-in rules-only plan.") };
  const system = PRIORITIZE_SYSTEM;
  const user = buildUserPrompt(input);
  const model = getModelId(env);
  const sleep = deps.sleep ?? defaultSleep;
  for (let attempt = 0; attempt < PRIORITIZE_ATTEMPTS; attempt += 1) {
    if (attempt > 0) await sleep(1500 * attempt);
    try {
      const raw = await callGemini({ system, user, model, apiKey, fetchFn: deps.fetchFn });
      return { ok: true, plan: finalizeModelOutput(input, raw) };
    } catch {
    }
  }
  return { ok: true, plan: fallbackPlan(input, "Gemini did not return a usable answer, so this is the built-in rules-only plan.") };
}
async function handlePrioritizeHttp(req, res, deps = {}) {
  if (!guard(req, res, PRIORITIZE_LIMIT, deps.now)) return;
  const body = readJsonBody(req);
  if (!body.ok) {
    res.status(400).json({ error: body.error });
    return;
  }
  const result = await executePrioritize(body.value, deps);
  if (!result.ok) {
    res.status(result.status).json({ error: result.error });
    return;
  }
  res.setHeader?.("Cache-Control", "no-store");
  res.status(200).json(result.plan);
}

// server/prioritize.ts
var maxDuration = 30;
async function handler(req, res) {
  await handlePrioritizeHttp(req, res);
}
export {
  handler as default,
  maxDuration
};

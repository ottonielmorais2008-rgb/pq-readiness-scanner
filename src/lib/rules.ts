export type Level = "high" | "medium" | "low";
/** "quantum": broken by Shor's algorithm. "classical": weak even without a quantum computer. */
export type Kind = "quantum" | "classical";
export type Category = "key-exchange" | "encryption" | "signature" | "public-key" | "hash" | "key-size";

export const LEVELS: Level[] = ["high", "medium", "low"];
export const LEVEL_RANK: Record<Level, number> = { high: 0, medium: 1, low: 2 };

export const REPLACEMENT_KEM = "ML-KEM-768 or ML-KEM-1024 (FIPS 203); use hybrid X25519 + ML-KEM while peers catch up";
export const REPLACEMENT_SIG = "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)";
export const REPLACEMENT_HASH = "SHA-256 or stronger (SHA-384 or SHA-512 for CNSA 2.0); Argon2id or bcrypt for passwords";

export type Phase = "fix-now" | "migrate-first" | "migrate-next" | "monitor";

export interface RuleInfo {
  id: string;
  algorithm: string;
  kind: Kind;
  category: Category;
  level: Level;
  replacement: string;
  why: string;
}

interface Rule extends RuleInfo {
  /** One finding per family per line: the first matching rule of a family wins. */
  family: string;
  patterns: RegExp[];
}

const NOT_ALNUM = "(?<![A-Za-z0-9])";
const NOT_ALNUM_OR_SEP = "(?<![A-Za-z0-9_-])";

export const RULES: Rule[] = [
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
      /\bRsaPrivateKey::new\([^,]+,\s*(?:512|768|1024)\)/,
    ],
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
      /\bRSAES\b/,
    ],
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
      /\bRsaPkcs1(?:v15)?Sign|\bSigningKey::<?Sha\d+>?/,
    ],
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
      /\bParsePKCS1(?:Private|Public)Key\b|\bMarshalPKCS1(?:Private|Public)Key\b/,
    ],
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
    patterns: [new RegExp(`${NOT_ALNUM_OR_SEP}(?:DSA|dsa)(?![A-Za-z0-9])`), /\bssh-dss\b/],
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
      /\bDHE\b|\bmodp\d{3,5}\b/,
    ],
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
      /(?<![A-Za-z0-9])ecdh(?:[-_]|\.(?:P\d{3}|X25519)\b)/,
    ],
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
      /["'](?:ES256|ES384|ES512)["']/,
    ],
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
    patterns: [/secp256k1|P256K1/i, new RegExp(`${NOT_ALNUM}k256::`), /["']ES256K["']/],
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
        "i",
      ),
      /\bX9_62_prime256v1\b/,
    ],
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
      /["']kty["']\s*:\s*["']EC["']/,
    ],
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
      new RegExp(`${NOT_ALNUM}EdDSA(?![A-Za-z0-9])`),
    ],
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
    patterns: [new RegExp(`${NOT_ALNUM}(?:x25519|x448|curve25519)(?![0-9])`, "i")],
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
    patterns: [new RegExp(`${NOT_ALNUM}(?:MD5|Md5|md5)(?![a-z0-9])`)],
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
      /SHA-?1(?=with)/i,
    ],
  },
];

export const RULE_INFO: Record<string, RuleInfo> = Object.fromEntries(
  RULES.map(({ id, algorithm, kind, category, level, replacement, why }) => [id, { id, algorithm, kind, category, level, replacement, why }]),
);

export const RULE_IDS = RULES.map((rule) => rule.id) as [string, ...string[]];

export function phaseOf(info: Pick<RuleInfo, "kind" | "level">, level: Level = info.level): Phase {
  if (info.kind === "classical") return "fix-now";
  if (level === "high") return "migrate-first";
  if (level === "medium") return "migrate-next";
  return "monitor";
}

export const PHASE_LABEL: Record<Phase, string> = {
  "fix-now": "Fix now",
  "migrate-first": "Migrate first",
  "migrate-next": "Migrate next",
  monitor: "Plan and monitor",
};

export const PHASE_ORDER: Phase[] = ["fix-now", "migrate-first", "migrate-next", "monitor"];

export interface RuleMatch {
  ruleId: string;
  level: Level;
}

const PQ_HINT = /ml-?kem|mlkem|kyber/i;

/** Lines that are only a long base64 blob (PEM bodies, SSH key bodies) are masked before matching. */
export function maskBlobs(line: string): string {
  return line.replace(/[A-Za-z0-9+/]{40,}={0,2}/g, (blob) => (/[A-Z]/.test(blob) && /[a-z]/.test(blob) && /[0-9+/]/.test(blob) ? " ".repeat(blob.length) : blob));
}

/** Matches one comment-free line against every rule. One finding per family per line. */
export function matchLine(line: string): RuleMatch[] {
  if (/^\s*-----END /.test(line)) return [];
  const text = maskBlobs(line);
  const seen = new Set<string>();
  const out: RuleMatch[] = [];
  for (const rule of RULES) {
    if (seen.has(rule.family)) continue;
    if (rule.patterns.some((pattern) => pattern.test(text))) {
      seen.add(rule.family);
      let level = rule.level;
      if (rule.id === "x25519" && PQ_HINT.test(text)) level = "low";
      out.push({ ruleId: rule.id, level });
    }
  }
  return out;
}

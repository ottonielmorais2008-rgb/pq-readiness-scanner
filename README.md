# PQ Readiness Scanner

**Live demo:** https://pq-readiness-scanner.vercel.app
[![CI](https://github.com/ottonielmorais2008-rgb/pq-readiness-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/ottonielmorais2008-rgb/pq-readiness-scanner/actions/workflows/ci.yml)

![The scanner showing 9 findings in a Node.js sample, grouped by risk, each with the matching line and a post-quantum replacement](docs/screenshot.png)

A small web app that inventories the cryptography in your code that a future quantum computer will break, and tells you what to replace it with. Paste code or a config file, or give it a public GitHub repository, and it lists every use of RSA, ECDSA, ECDH, NIST P-curves, secp256k1, Ed25519, X25519, finite-field Diffie-Hellman and DSA, plus MD5 and SHA-1, which are already broken for security use. Each finding has the file, the line, the algorithm, a risk level and a suggested post-quantum replacement (ML-KEM, ML-DSA, SLH-DSA, hybrid X25519 + ML-KEM, or SHA-256 and up).

Detection is done by deterministic rules in your browser. An optional step asks free Gemini to put the findings in a migration order, and the app works completely without it.

## Why now

- **The replacements exist.** On 13 August 2024 NIST finalized [FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA)](https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards). NIST's advice is to "start integrating them into their systems immediately, because full integration will take time."
- **NIST has a retirement schedule.** In [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) (final, October 2026), RSA, ECDSA, EdDSA, finite-field Diffie-Hellman and elliptic-curve Diffie-Hellman are deprecated after 2030 and disallowed after 2035. Federal high-value assets and high-impact systems must adopt post-quantum key establishment by 31 December 2030 and signatures by 31 December 2031.
- **NSA CNSA 2.0 sets earlier dates for national security systems.** According to the [NSA CNSA 2.0 FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF) (version 2.2, October 2026), CNSA 2.0 algorithms are required in all new national security system acquisitions from 1 January 2027, equipment that cannot support them is phased out by 31 December 2030, and they are mandated by 31 December 2031. NSA also answers "No" to using larger RSA or ECC keys instead: RSA and ECC are the algorithms that need to be replaced.

These dates were read from the three documents above in December 2026 and are quoted from them, not computed here. MD5 and SHA-1 are not quantum risks. They are in the scan because they are already weak, and NIST IR 8547 notes SHA-1 is deprecated for all remaining uses.

## What it detects

| Finding | Kind | Risk | Suggested replacement |
| --- | --- | --- | --- |
| RSA key size under 2048 bits | weak today | high | stronger key now, then ML-KEM / ML-DSA |
| RSA encryption or key transport, DSA, finite-field Diffie-Hellman, ECDH / ECDHE | quantum | high | ML-KEM (FIPS 203), hybrid X25519 + ML-KEM while peers catch up |
| RSA with no visible purpose | quantum | high | ML-KEM for key exchange, ML-DSA / SLH-DSA for signatures |
| RSA signatures, ECDSA, secp256k1, other NIST curves (P-256, P-384, P-521), generic EC keys | quantum | medium | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) |
| X25519 / Curve25519 | quantum | medium (low when ML-KEM is on the same line) | hybrid X25519 + ML-KEM-768, then ML-KEM alone |
| Ed25519 / EdDSA | quantum | low | ML-DSA or SLH-DSA |
| MD5 | weak today | high | SHA-256 or stronger |
| SHA-1 | weak today | medium | SHA-256 or stronger |

How the levels are chosen: key exchange and encryption rank highest because traffic recorded today can be decrypted later by an attacker who gets a quantum computer. Signatures rank lower because a forged signature needs the attacker to have that computer at verification time, and keys can usually be rotated. Ed25519 and X25519 are broken by Shor's algorithm like every elliptic-curve scheme, so they are rated lower only because of that use and migration profile, not because they are safe. Each finding has a "Why this rating" note.

Languages and files: JavaScript and TypeScript, Python, Go, Java and Kotlin, Rust, C, C++ and C#, PHP, Ruby, shell, nginx, OpenSSH and OpenSSL config, YAML, Terraform, TOML, INI, XML, JSON, and PEM or SSH key headers.

## How it works

1. **Rules.** Each line is matched against patterns for library calls, algorithm names, cipher suites, JWT algorithms, curve names, key sizes and PEM headers. Comments are removed first, with a small per-language scanner that keeps strings (algorithm names usually live in strings) and Python docstrings, so a comment that says "we no longer use MD5" is not a finding. Base64 key bodies are masked. One finding is reported per algorithm family per line.
2. **Paste mode.** The code is scanned in the page and is never uploaded.
3. **Repository mode.** The browser lists the repository with the public GitHub API (`GET /repos/{owner}/{repo}/git/trees/{ref}?recursive=1`, anonymous, no token) and downloads files from `raw.githubusercontent.com`. Limits: 150 source or config files, 200 KB per file and 3 MB in total. Vendored folders, build output, minified files and lockfiles are skipped. When a repository has more files than the limit, paths that look like crypto, TLS, auth or keys are read first, and the result says how many files were skipped. The anonymous API allows 60 requests per hour per IP address and uses one request per scan; if the limit is hit, the app says so and suggests pasting code.
4. **Rules-only plan.** One step per algorithm, ordered weak-today first, then key exchange and encryption, then signatures and curves, then low urgency. It needs no AI.
5. **Prioritize with AI.** `POST /api/prioritize` is a Vercel serverless function. The browser sends only rule names, file paths, line numbers and risk levels, never code. The function builds the prompt from those findings and the rule table, asks Gemini (`gemini-3.5-flash-lite`, free tier) for JSON and validates it with Zod. Then it checks the answer against the findings it sent: unknown finding ids are dropped, a step that names a file the scanner did not report or states a year is dropped, and each finding is used in at most one step. Findings the AI plan misses are listed, and the rules-only plan still covers them. If Gemini is busy it retries; if there is no key or no usable answer, the response is the rules-only plan, clearly labelled.

## Limits

- It is pattern-based. It can miss crypto that is built dynamically, wrapped in a library the rules do not know, or hidden in binary files, and it can flag a mention inside a string or a variable name. Treat the output as an inventory to review, not as an audit.
- It reads one line at a time, so it cannot tell, for example, whether an RSA key is used for encryption or for signing unless the line says so.
- It does not check key sizes other than a few common short RSA patterns, protocol versions, or symmetric algorithms such as AES-128.
- Only public repositories on github.com work. A branch name that contains a slash is not supported in a `/tree/` link.
- The AI plan can be wrong. It is limited to the findings it receives, but read it before acting on it.

## Tech

- React 19, TypeScript, Vite
- Vercel serverless function, Google Gemini (free tier), Zod
- Vitest tests for the rules on real-looking snippets in several languages (including comment-only cases that must produce no findings), the comment scanner, the GitHub URL parser and fetcher with mocked responses, the plan builder, the prompt and the validation of model replies, retries, fallbacks, the rate limit and the Markdown report
- GitHub Actions: lint, typecheck, test and build on every push and pull request

```
src/lib/rules.ts       Rule table, risk levels, replacements, line matcher
src/lib/scan.ts        Comment masking, language detection, file and paste scanning
src/lib/github.ts      Repository URL parser, tree listing, file selection and download
src/lib/plan.ts        Deterministic rules-only migration plan
src/lib/prioritize.ts  Gemini prompt, Zod validation, grounding checks, fallback
src/lib/api.ts         /api/prioritize handler with a per-IP rate limit
src/lib/report.ts      Markdown report
server/                Vercel function entry point (bundled into api/ by esbuild)
tests/                 Vitest tests
```

## Running it yourself

Requires Node.js 20.9+.

```bash
npm install
npm test
npm run dev
```

`GEMINI_API_KEY` is optional. Copy `.env.example` to `.env` and add a free key to enable `/api/prioritize` locally; without it the endpoint returns the rules-only plan.

## License

[MIT](LICENSE)

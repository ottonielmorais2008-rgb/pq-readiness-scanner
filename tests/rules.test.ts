import { describe, expect, it } from "vitest";
import { maskBlobs, matchLine, phaseOf, RULE_INFO } from "../src/lib/rules";

const ids = (line: string) => matchLine(line).map((match) => match.ruleId);

describe("RSA", () => {
  it("flags Node key generation as generic RSA", () => {
    expect(ids(`const pair = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });`)).toEqual(["rsa"]);
  });

  it("rates RSA encryption as key transport", () => {
    expect(ids("const sealed = crypto.publicEncrypt({ key, padding: constants.RSA_PKCS1_OAEP_PADDING }, data);")).toEqual(["rsa-encrypt"]);
    expect(ids(`Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");`)).toContain("rsa-encrypt");
    expect(ids("cipher = PKCS1_OAEP.new(key)")).toEqual(["rsa-encrypt"]);
    expect(ids("rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, nil)")).toContain("rsa-encrypt");
  });

  it("rates RSA signatures separately", () => {
    expect(ids(`Signature sig = Signature.getInstance("SHA256withRSA");`)).toEqual(["rsa-sign"]);
    expect(ids(`jwt.sign(payload, key, { algorithm: "RS256" })`)).toEqual(["rsa-sign"]);
    expect(ids("sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest)")).toEqual(["rsa-sign"]);
    expect(ids("HostKeyAlgorithms ssh-rsa,rsa-sha2-512")).toEqual(["rsa-sign"]);
    expect(ids(`const signer = crypto.createSign("RSA-SHA256");`)).toEqual(["rsa-sign"]);
  });

  it("flags Python and Rust RSA usage", () => {
    expect(ids("from Crypto.PublicKey import RSA")).toEqual(["rsa"]);
    expect(ids("private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)")).toEqual(["rsa"]);
    expect(ids("let key = RsaPrivateKey::new(&mut rng, 3072)?;")).toEqual(["rsa"]);
    expect(ids("-----BEGIN RSA PRIVATE KEY-----")).toEqual(["rsa"]);
  });

  it("flags short RSA keys as weak today", () => {
    expect(ids(`crypto.generateKeyPairSync("rsa", { modulusLength: 1024 })`)).toEqual(["rsa-small"]);
    expect(ids("openssl req -newkey rsa:1024 -nodes -keyout k.pem")).toContain("rsa-small");
    expect(ids("openssl genrsa -out server.key 1024")).toContain("rsa-small");
    expect(ids("key = RSA.generate(1024)")).toContain("rsa-small");
    expect(ids("key, _ := rsa.GenerateKey(rand.Reader, 1024)")).toContain("rsa-small");
  });

  it("does not flag 2048-bit or longer keys as short", () => {
    expect(ids("openssl genrsa -out server.key 2048")).not.toContain("rsa-small");
    expect(ids("modulusLength: 4096")).toEqual([]);
  });

  it("does not match RSA inside other words", () => {
    expect(ids("const universal = ursa + Persian;")).toEqual([]);
    expect(ids("const rsally = 1; const parsable = 'versa'")).toEqual([]);
    expect(ids("const arsa = 1")).toEqual([]);
  });

  it("treats the RSA in ECDHE-RSA cipher names as authentication, not key transport", () => {
    const matches = matchLine("ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;");
    expect(matches.map((m) => m.ruleId).sort()).toEqual(["ecdh", "rsa-sign"]);
  });
});

describe("elliptic curves", () => {
  it("flags ECDH as key exchange", () => {
    expect(ids(`const ecdh = crypto.createECDH("secp384r1");`)).toEqual(["ecdh"]);
    expect(ids(`KeyAgreement ka = KeyAgreement.getInstance("ECDH");`)).toEqual(["ecdh"]);
    expect(ids("shared = private_key.exchange(ec.ECDH(), peer_public_key)")).toEqual(["ecdh"]);
    expect(ids(`await subtle.deriveBits({ name: "ECDH", public: peer }, key, 256)`)).toEqual(["ecdh"]);
  });

  it("does not flag a variable that happens to be called ecdh", () => {
    expect(ids("ecdh.generateKeys();")).toEqual([]);
    expect(ids("return ecdh.computeSecret(peerKey);")).toEqual([]);
    expect(ids("curve, err := ecdh.P256().GenerateKey(rand.Reader)")).toEqual(["ecdh"]);
    expect(ids("KexAlgorithms ecdh-sha2-nistp256")).toContain("ecdh");
    expect(ids("ssl_ecdh_curve secp384r1;")).toEqual(["ecdh"]);
  });

  it("flags ECDSA as a signature", () => {
    expect(ids("priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)")).toEqual(["ecdsa"]);
    expect(ids(`Signature.getInstance("SHA256withECDSA")`)).toEqual(["ecdsa"]);
    expect(ids(`jwt.sign(claims, key, { algorithm: "ES256" })`)).toEqual(["ecdsa"]);
    expect(ids("ecdsa-sha2-nistp256 AAAAE2VjZHNh")).toEqual(["ecdsa"]);
  });

  it("flags secp256k1 in several ecosystems", () => {
    expect(ids("const ec = new EC('secp256k1');")).toEqual(["secp256k1"]);
    expect(ids("use k256::ecdsa::SigningKey;")).toEqual(["ecdsa"]);
    expect(ids("let sk = k256::SecretKey::random(&mut OsRng);")).toEqual(["secp256k1"]);
    expect(ids("KeySpec: ECC_SECG_P256K1")).toEqual(["secp256k1"]);
  });

  it("flags NIST curves when no algorithm is named", () => {
    expect(ids(`{ "kty": "EC", "crv": "P-256", "x": "f83O" }`)).toEqual(["nist-curve"]);
    expect(ids("curve = ec.SECP384R1()")).toEqual(["nist-curve"]);
    expect(ids("let secret = p256::SecretKey::random(&mut rng);")).toEqual(["nist-curve"]);
    expect(ids("KeySpec: ECC_NIST_P384")).toEqual(["nist-curve"]);
  });

  it("flags generic EC key setup", () => {
    expect(ids(`crypto.generateKeyPairSync("ec", { namedCurve: "x" })`)).toEqual(["ec-key"]);
    expect(ids("-----BEGIN EC PRIVATE KEY-----")).toEqual(["ec-key"]);
    expect(ids("openssl ecparam -genkey -noout -out ec.key")).toEqual(["ec-key"]);
  });

  it("does not mistake hash names with 256 for curves", () => {
    expect(ids(`createHash("sha256")`)).toEqual([]);
    expect(ids("const AP256 = 1; SHA256(data)")).toEqual([]);
  });
});

describe("Ed25519 and X25519", () => {
  it("rates Ed25519 as lower urgency", () => {
    expect(ids("let key = ed25519_dalek::SigningKey::generate(&mut rng);")).toEqual(["ed25519"]);
    expect(ids("ssh-keygen -t ed25519 -C deploy")).toEqual(["ed25519"]);
    expect(matchLine("ssh-ed25519 AAAAC3Nza")[0]!.level).toBe("low");
    expect(ids(`jwt.sign(p, k, { algorithm: "EdDSA" })`)).toEqual(["ed25519"]);
  });

  it("rates plain X25519 as medium and hybrid X25519 + ML-KEM as low", () => {
    expect(matchLine("shared = X25519PrivateKey.generate().exchange(peer)")).toEqual([{ ruleId: "x25519", level: "medium" }]);
    expect(matchLine("tls.groups = X25519MLKEM768:x25519")[0]).toEqual({ ruleId: "x25519", level: "low" });
    expect(ids("KexAlgorithms curve25519-sha256")).toEqual(["x25519"]);
  });
});

describe("finite-field DH and DSA", () => {
  it("flags Diffie-Hellman", () => {
    expect(ids("DH dh = DiffieHellman.createDiffieHellman(2048);")).toEqual(["dh"]);
    expect(ids("const dh = crypto.createDiffieHellman(2048);")).toEqual(["dh"]);
    expect(ids("ssl_dhparam /etc/nginx/dhparam.pem;")).toEqual(["dh"]);
    expect(ids("KexAlgorithms diffie-hellman-group14-sha256")).toEqual(["dh"]);
    expect(ids("parameters = dh.generate_parameters(generator=2, key_size=2048)")).toEqual(["dh"]);
  });

  it("flags DSA but not ECDSA, ML-DSA or SLH-DSA", () => {
    expect(ids("from Crypto.PublicKey import DSA")).toEqual(["dsa"]);
    expect(ids("ssh-dss AAAAB3")).toEqual(["dsa"]);
    expect(ids("sig = ml_dsa.sign(sk, msg)")).toEqual([]);
    expect(ids("const alg = 'ML-DSA-65' // FIPS 204")).toEqual([]);
    expect(ids("const alg = 'SLH-DSA-SHA2-128s'")).toEqual([]);
  });
});

describe("hashes", () => {
  it("flags MD5 and SHA-1 as classical weaknesses", () => {
    expect(ids(`crypto.createHash("md5")`)).toEqual(["md5"]);
    expect(ids("digest = hashlib.md5(data).hexdigest()")).toEqual(["md5"]);
    expect(ids("h := md5.New()")).toEqual(["md5"]);
    expect(ids(`MessageDigest.getInstance("MD5")`)).toEqual(["md5"]);
    expect(ids("let mut hasher = Sha1::new();")).toEqual(["sha1"]);
    expect(ids("h := sha1.Sum(data)")).toEqual(["sha1"]);
    expect(ids("await crypto.subtle.digest('SHA-1', data)")).toEqual(["sha1"]);
    expect(ids("HostKeyAlgorithms rsa-sha2-256")).toEqual(["rsa-sign"]);
    expect(RULE_INFO.md5!.kind).toBe("classical");
    expect(RULE_INFO.sha1!.kind).toBe("classical");
  });

  it("does not flag SHA-256 or SHA-512", () => {
    expect(ids(`createHash("sha256")`)).toEqual([]);
    expect(ids("hashlib.sha512(data)")).toEqual([]);
    expect(ids("SHA-384")).toEqual([]);
    expect(ids("sha-1024-nonsense-sha1x")).toEqual([]);
  });

  it("finds SHA-1 inside SHA1withRSA together with the RSA signature", () => {
    expect(ids(`Signature.getInstance("SHA1withRSA")`).sort()).toEqual(["rsa-sign", "sha1"]);
  });
});

describe("blobs and phases", () => {
  it("masks long base64 bodies so they cannot match rules", () => {
    const blob = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj";
    expect(maskBlobs(`ssh-rsa ${blob}`).includes(blob)).toBe(false);
    expect(ids(`ssh-rsa ${blob} user@host`)).toEqual(["rsa-sign"]);
    expect(ids(blob)).toEqual([]);
  });

  it("reports a PEM key once, on the BEGIN line", () => {
    expect(ids("-----BEGIN RSA PRIVATE KEY-----")).toEqual(["rsa"]);
    expect(ids("-----END RSA PRIVATE KEY-----")).toEqual([]);
    expect(ids("-----BEGIN DH PARAMETERS-----")).toEqual(["dh"]);
  });

  it("orders phases by urgency", () => {
    expect(phaseOf(RULE_INFO.md5!)).toBe("fix-now");
    expect(phaseOf(RULE_INFO.ecdh!)).toBe("migrate-first");
    expect(phaseOf(RULE_INFO.ecdsa!)).toBe("migrate-next");
    expect(phaseOf(RULE_INFO.ed25519!)).toBe("monitor");
  });
});

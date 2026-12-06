export interface Sample {
  label: string;
  code: string;
}

export const SAMPLES: Sample[] = [
  {
    label: "Node.js crypto sample",
    code: `import crypto from "node:crypto";
import jwt from "jsonwebtoken";

// Old notes mention RSA and SHA-1, but comments are ignored.

export function createDeviceKeys() {
  // 1024-bit RSA: weak today, not only after quantum computers
  return crypto.generateKeyPairSync("rsa", { modulusLength: 1024 });
}

export function sealForServer(publicKey: string, secret: Buffer) {
  return crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING }, secret);
}

export function handshake(peerKey: Buffer) {
  const ecdh = crypto.createECDH("prime256v1");
  ecdh.generateKeys();
  return ecdh.computeSecret(peerKey);
}

export function signSession(payload: object, privateKey: string) {
  return jwt.sign(payload, privateKey, { algorithm: "RS256" });
}

export function fingerprint(data: string) {
  return crypto.createHash("md5").update(data).digest("hex");
}

export function legacyChecksum(data: string) {
  return crypto.createHash("sha1").update(data).digest("hex");
}

export const signingAlgorithm = "Ed25519";
export const keyAgreement = "x25519";
export const hybridGroup = "X25519MLKEM768";
`,
  },
  {
    label: "Server config sample",
    code: `# nginx TLS settings
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-SHA;
ssl_ecdh_curve prime256v1:secp384r1;
ssl_dhparam /etc/nginx/dhparam.pem;

# provisioning notes
openssl genrsa -out server.key 2048
openssl ecparam -name secp384r1 -genkey -noout -out ec.key
ssh-keygen -t ed25519 -f deploy_key
HostKeyAlgorithms ssh-rsa,ecdsa-sha2-nistp256
`,
  },
];

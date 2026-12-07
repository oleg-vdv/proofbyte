export const REGISTRY_VERSION = '1.0.0';
export const UNKNOWN = 'UNKNOWN' as const;

const fips = (number: number) => `https://csrc.nist.gov/pubs/fips/${number}/final`;
const transition = 'https://csrc.nist.gov/pubs/ir/8547/final';
const signature = 'https://csrc.nist.gov/pubs/fips/186-5/final';
const agreement = 'https://csrc.nist.gov/pubs/sp/800/56/a/r3/final';
const rfc = (number: number) => `https://www.rfc-editor.org/rfc/rfc${number}.html`;

function entry(
  purpose: string, source: string, classicalRisk: string, quantumRisk: string,
  recommendation: string, variants: readonly string[] = [],
) {
  return {
    purpose, source, classicalRisk, quantumRisk, recommendation, variants,
    protocolRisk: UNKNOWN, implementationRisk: UNKNOWN, policyStatus: UNKNOWN,
  };
}

const shor = 'Vulnerable to Shor’s algorithm on a sufficiently capable quantum computer';
const parameters = 'Depends on parameters and usage';
const pqSignature = 'Evaluate ML-DSA or SLH-DSA in the signing protocol';
const pqAgreement = 'Evaluate ML-KEM or a supported hybrid in the key establishment protocol';
const symmetric = 'Assess security margin and data lifetime for the selected parameters';

export const REGISTRY: Readonly<Record<string, ReturnType<typeof entry>>> = {
  RSA: entry(UNKNOWN, rfc(8017), parameters, shor, 'Identify the RSA purpose and protocol before selecting a migration path', ['RSA-PSS', 'RSA-OAEP']),
  'RSA-PSS': entry('signature', rfc(8017), parameters, shor, pqSignature),
  'RSA-OAEP': entry('public-key-encryption', rfc(8017), parameters, shor, 'Review the encryption protocol and key establishment requirements'),
  ECC: entry(UNKNOWN, signature, parameters, shor, 'Identify the elliptic-curve operation before selecting a migration path', ['ECDSA', 'ECDH']),
  ECDSA: entry('signature', signature, parameters, shor, pqSignature),
  ECDH: entry('key-agreement', agreement, parameters, shor, pqAgreement),
  Ed25519: entry('signature', rfc(8032), parameters, shor, pqSignature),
  X25519: entry('key-agreement', rfc(7748), parameters, shor, pqAgreement),
  DSA: entry('signature', signature, 'Legacy signature verification', shor, pqSignature),
  DH: entry('key-agreement', agreement, parameters, shor, pqAgreement),
  MD5: entry('hash', rfc(6151), 'Collision resistance broken', symmetric, 'Choose a modern hash or MAC according to use'),
  'SHA-1': entry('hash', fips(180), 'Collision resistance broken', symmetric, 'Choose a modern hash or MAC according to use'),
  'SHA-2': entry('hash', fips(180), parameters, symmetric, 'Select an appropriate digest length', ['SHA-256', 'SHA-384', 'SHA-512']),
  'SHA-3': entry('hash', fips(202), parameters, symmetric, 'Select an appropriate digest length'),
  AES: entry('symmetric-encryption', fips(197), parameters, symmetric, 'Review key size, mode and nonce management'),
  DES: entry('symmetric-encryption', transition, 'Obsolete key length', symmetric, 'Migrate to modern authenticated encryption'),
  '3DES': entry('symmetric-encryption', transition, 'Legacy block size and usage limits', symmetric, 'Migrate to modern authenticated encryption'),
  ChaCha20: entry('symmetric-encryption', rfc(8439), parameters, symmetric, 'Review nonce management and authentication'),
  HMAC: entry('mac', rfc(2104), parameters, symmetric, 'Verify the hash, tag and key length'),
  'ML-KEM': entry('key-encapsulation', fips(203), parameters, 'Designed for post-quantum key establishment', 'Verify the protocol profile and parameter set'),
  'ML-DSA': entry('signature', fips(204), parameters, 'Designed for post-quantum signatures', 'Verify signature profiles and interoperability'),
  'SLH-DSA': entry('signature', fips(205), parameters, 'Designed for post-quantum signatures', 'Verify profile, performance and signature sizes'),
  Hybrid: entry('key-agreement', rfc(9370), parameters, 'Depends on component algorithms and combiner', 'Use a specified profile for the deployed protocol'),
  GOST: entry(UNKNOWN, rfc(7836), parameters, UNKNOWN, 'Identify the specific algorithm and applicable profile'),
};

export function registryEntry(algorithm: string) {
  return Object.hasOwn(REGISTRY, algorithm) ? REGISTRY[algorithm] : undefined;
}

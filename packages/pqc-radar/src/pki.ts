import { X509Certificate } from 'node:crypto';
import { AsnParser } from '@peculiar/asn1-schema';
import { Certificate, KeyUsage, id_ce_keyUsage } from '@peculiar/asn1-x509';
import { Constructed, fromBER, Integer, ObjectIdentifier, Sequence, Set as AsnSet } from 'asn1js';
import { extname } from 'node:path';
import { verifyCertificatePaths, type TrustCheck } from './certificate-trust.ts';
import { inventory } from './inventory.ts';

export function certificateMetadata(cert: X509Certificate) {
  const { asymmetricKeyType, asymmetricKeyDetails: details } = cert.publicKey;
  const legacy = cert.toLegacyObject();
  let signatureOid = cert.signatureAlgorithmOid;
  let keyUsage: string[] | 'UNKNOWN' = 'UNKNOWN';
  try {
    const parsed = AsnParser.parse(cert.raw, Certificate);
    signatureOid ??= parsed.signatureAlgorithm.algorithm;
    const usage = parsed.tbsCertificate.extensions?.find((ext) => ext.extnID === id_ce_keyUsage);
    if (usage) keyUsage = AsnParser.parse(usage.extnValue.buffer, KeyUsage).toJSON();
  } catch {
    // Keep the fields OpenSSL decoded when ASN.1 extension parsing is unavailable.
  }
  return {
    subject: cert.subject, issuer: cert.issuer, fingerprint256: cert.fingerprint256,
    publicKeyAlgorithm: asymmetricKeyType ?? 'UNKNOWN',
    publicKeyBits: details?.modulusLength ?? legacy.bits ?? 'UNKNOWN',
    curve: details?.namedCurve ?? 'UNKNOWN',
    signatureAlgorithm: cert.signatureAlgorithm ?? signatureOid ?? 'UNKNOWN',
    signatureAlgorithmOid: signatureOid ?? 'UNKNOWN',
    validFrom: cert.validFromDate.toISOString(), validTo: cert.validToDate.toISOString(),
    ca: cert.ca, keyUsage, extendedKeyUsage: cert.keyUsage ?? 'UNKNOWN',
  };
}

interface CertificateRecord extends ReturnType<typeof certificateMetadata> {
  file: string;
  issuerFingerprint: string;
  trust?: TrustCheck;
}

// RFC 5652 ContentInfo / SignedData. Preserve the original certificate bytes
// so fingerprints and issuer signature checks refer to the actual certificate.
function pkcs7Certificates(data: Buffer): Buffer[] {
  const decoded = fromBER(Uint8Array.from(data), { maxDepth: 40, maxNodes: 20000, parseEmbedded: false });
  if (decoded.offset !== data.length || !(decoded.result instanceof Sequence)) return [];
  const [oid, explicit] = decoded.result.valueBlock.value;
  if (!(oid instanceof ObjectIdentifier) || oid.valueBlock.toString() !== '1.2.840.113549.1.7.2' ||
      !(explicit instanceof Constructed) || explicit.idBlock.tagClass !== 3 ||
      explicit.idBlock.tagNumber !== 0 || explicit.valueBlock.value.length !== 1) return [];
  const [signed] = explicit.valueBlock.value;
  if (!(signed instanceof Sequence)) return [];
  const fields = signed.valueBlock.value;
  const certs = fields[3];
  if (!(fields[0] instanceof Integer) || !(fields[1] instanceof AsnSet) ||
      !(fields[2] instanceof Sequence) || !(fields.at(-1) instanceof AsnSet) ||
      !(certs instanceof Constructed) || certs.idBlock.tagClass !== 3 || certs.idBlock.tagNumber !== 0) return [];
  return certs.valueBlock.value.filter(cert => cert instanceof Sequence)
    .map(cert => Buffer.from(cert.valueBeforeDecodeView));
}

export function scanPki(root: string, anchor?: string) {
  const certificates = new Map<string, X509Certificate>();
  const result = inventory<CertificateRecord>(root,
    (name) => ['.pem', '.der', '.crt', '.cer', '.p7b', '.p7c', '.p12', '.pfx'].includes(extname(name).toLowerCase()),
    (data, file, { records, diagnostics }) => {
      const pem = [...data.toString('latin1').matchAll(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g)];
      let blocks: (string | Buffer)[] = pem.length ? pem.map(([block]) => block) : [data];
      if (!pem.length) {
        const envelope = data.toString('latin1').trim();
        const begin = '-----BEGIN PKCS7-----';
        const end = '-----END PKCS7-----';
        const armored = envelope.startsWith(begin) && envelope.endsWith(end);
        if (armored || /\.p7[bc]$/i.test(file)) {
          const payload = armored ? Buffer.from(envelope.slice(begin.length, -end.length), 'base64') : data;
          blocks = pkcs7Certificates(payload);
          if (!blocks.length) diagnostics.push({ file, reason: 'No readable certificates in PKCS#7 SignedData' });
        }
      }
      for (const block of blocks.slice(0, 128)) {
        try {
          const cert = new X509Certificate(block);
          certificates.set(cert.fingerprint256, cert);
          records.push({ file, ...certificateMetadata(cert), issuerFingerprint: 'UNKNOWN' });
        } catch {
          diagnostics.push({ file, reason: 'Unsupported container or malformed X.509 certificate' });
        }
      }
      if (blocks.length > 128) diagnostics.push({ file, reason: 'Certificate count exceeds limit' });
    });
  const bySubject = new Map<string, X509Certificate[]>();
  for (const cert of certificates.values()) {
    const bucket = bySubject.get(cert.subject) ?? [];
    bucket.push(cert);
    bySubject.set(cert.subject, bucket);
  }
  for (const record of result.records) {
    const cert = certificates.get(record.fingerprint256)!;
    const candidates = bySubject.get(cert.issuer) ?? [];
    if (candidates.length > 32) {
      result.diagnostics.push({ file: record.file, reason: 'Too many candidate issuers' });
      continue;
    }
    for (const issuer of candidates) {
      try {
        if (cert.checkIssued(issuer) && cert.verify(issuer.publicKey)) {
          record.issuerFingerprint = issuer.fingerprint256;
          break;
        }
      } catch {
        // Unsupported signature or public key.
      }
    }
  }
  if (anchor) {
    const trust = verifyCertificatePaths(certificates, anchor, result.diagnostics);
    for (const record of result.records) record.trust = trust.get(record.fingerprint256);
  }
  return result;
}

export function buildCertificateCbom(result: ReturnType<typeof scanPki>) {
  const grouped = new Map<string, CertificateRecord[]>();
  for (const record of result.records) {
    const group = grouped.get(record.fingerprint256) ?? [];
    group.push(record);
    grouped.set(record.fingerprint256, group);
  }
  return {
    bomFormat: 'CycloneDX', specVersion: '1.6', version: 1,
    components: [...grouped].map(([fingerprint, occurrences]) => {
      const [record] = occurrences;
      return {
        type: 'cryptographic-asset', 'bom-ref': `cert/${fingerprint}`, name: fingerprint,
        cryptoProperties: {
          assetType: 'certificate',
          certificateProperties: {
            certificateFormat: 'X.509', subjectName: record.subject, issuerName: record.issuer,
            notValidBefore: record.validFrom, notValidAfter: record.validTo,
          },
        },
        properties: [
          { name: 'proofbyte:public-key-algorithm', value: record.publicKeyAlgorithm },
          { name: 'proofbyte:public-key-bits', value: String(record.publicKeyBits) },
          { name: 'proofbyte:signature-algorithm', value: record.signatureAlgorithm },
          { name: 'proofbyte:signature-oid', value: record.signatureAlgorithmOid },
          ...(record.trust ? [
            { name: 'proofbyte:path-status', value: record.trust.status },
            { name: 'proofbyte:trust-anchor-sha256', value: record.trust.anchor },
            { name: 'proofbyte:path-checked-at', value: record.trust.checkedAt },
          ] : []),
        ],
        evidence: { occurrences: [...new Set(occurrences.map((item) => item.file))].map((location) => ({ location })) },
      };
    }),
  };
}

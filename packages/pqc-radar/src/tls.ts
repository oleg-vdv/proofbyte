import { isIP } from 'node:net';
import { checkServerIdentity, connect } from 'node:tls';
import { certificateMetadata } from './pki.ts';

export type TlsStatus = 'classical_observed' | 'hybrid_observed' | 'pqc_observed' |
  'legacy_protocol_observed' | 'inconclusive' | 'connection_failed';

const hybridGroups = new Set(['x25519mlkem768', 'secp256r1mlkem768', 'secp384r1mlkem1024', 'x25519kyber768draft00']);
const pqcGroups = new Set(['mlkem512', 'mlkem768', 'mlkem1024']);
const classicalGroups = new Set(['x25519', 'x448', 'prime256v1', 'secp256r1', 'secp384r1', 'secp521r1',
  'ffdhe2048', 'ffdhe3072', 'ffdhe4096', 'ffdhe6144', 'ffdhe8192']);

export interface TlsAssessment {
  hybridPqcKeyExchange: boolean;
  quantumVulnerableKeyExchange: boolean;
  legacyProtocol: boolean;
  notes: string[];
}

export interface TlsEndpointResult {
  status: TlsStatus;
  validation?: { trusted: boolean; hostname: boolean; diagnostic: boolean };
  client?: { node: string; openssl: string; group: 'reported' | 'unavailable' };
  certificateEvidence?: ReturnType<typeof certificateMetadata>;
  host: string;
  port: number;
  ok: boolean;
  error?: string;
  protocol?: string;
  cipher?: string;
  keyExchange?: { type?: string; name?: string; size?: number };
  certificate?: {
    subject?: string;
    issuer?: string;
    keyType?: string;
    keyBits?: number;
    curve?: string;
    validTo?: string;
  };
  assessment?: TlsAssessment;
}

/**
 * Pure classification of a negotiated TLS session — kept side-effect-free so
 * it can be tested without any network access.
 */
export function assessTls(
  protocol: string | undefined,
  kexName: string | undefined,
  certKeyType: string | undefined,
): TlsAssessment {
  const notes: string[] = [];
  const group = (kexName ?? '').toLowerCase().replaceAll('-', '');
  const hybrid = hybridGroups.has(group);
  const classical = classicalGroups.has(group);
  const legacy = /^(?:SSLv[23](?:\.0)?|TLSv1(?:\.[01])?)$/.test(protocol ?? '');
  if (hybrid) notes.push('A recognized hybrid key exchange was observed.');
  else if (pqcGroups.has(group)) notes.push('A recognized post-quantum key exchange was observed.');
  else if (classical) notes.push('A recognized classical key exchange was observed.');
  else notes.push('The client did not report a recognized negotiated group.');
  if (legacy) notes.push(`Observed legacy protocol ${protocol}.`);
  if (certKeyType) notes.push(`Certificate public key type: ${certKeyType}.`);
  return { hybridPqcKeyExchange: hybrid, quantumVulnerableKeyExchange: classical, legacyProtocol: legacy, notes };
}

function firstString(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}

/** Parse "host", "host:port" into parts (default port 443). */
export function parseEndpoint(spec: string): { host: string; port: number } {
  const bracketed = /^\[([^\]]+)\](?::(\d+))?$/.exec(spec);
  const hostPort = /^([^:]+)(?::(\d+))?$/.exec(spec);
  const match = bracketed ?? hostPort;
  const host = match?.[1] ?? spec;
  const port = Number(match?.[2] ?? 443);
  if ((!isIP(host) && !/^(?=.{1,253}$)[a-z0-9](?:[a-z0-9.-]*[a-z0-9.])?$/i.test(host)) ||
      (bracketed && isIP(host) !== 6) || port < 1 || port > 65535) {
    throw new Error('Invalid TLS endpoint. Use a hostname, IP address or bracketed IPv6 with port.');
  }
  return { host, port };
}

/** Observe one handshake with standard trust validation unless diagnostic mode is requested. */
export function checkTlsEndpoint(
  host: string,
  port = 443,
  timeoutMs = 8000,
  diagnostic = false,
): Promise<TlsEndpointResult> {
  return new Promise((resolve) => {
    const socket = connect({
      host, port, servername: isIP(host) ? undefined : host,
      rejectUnauthorized: !diagnostic,
      checkServerIdentity: (_, cert) => checkServerIdentity(host, cert),
    });
    const done = (result: TlsEndpointResult): void => {
      clearTimeout(timer);
      socket.destroy();
      resolve(result);
    };
    const fail = (error: string) => done({ host, port, ok: false, status: 'connection_failed', error });
    const timer = setTimeout(() => fail('timeout'), timeoutMs);
    socket.on('error', (err) => fail(err.message));

    socket.on('secureConnect', () => {
      const protocol = socket.getProtocol() ?? undefined;
      const cipher = socket.getCipher()?.name;
      const eph = socket.getEphemeralKeyInfo() as
        | { type?: string; name?: string; size?: number }
        | null;
      const cert = socket.getPeerCertificate();

      let keyType: string | undefined;
      let keyBits: number | undefined;
      let curve: string | undefined;
      if (cert && Object.keys(cert).length > 0) {
        if (cert.asn1Curve || cert.nistCurve) {
          keyType = 'EC';
          curve = cert.nistCurve ?? cert.asn1Curve;
        } else if (cert.exponent) {
          keyType = 'RSA';
        }
        keyBits = cert.bits;
      }

      const assessment = assessTls(protocol, eph?.name, keyType);
      const validatedName = cert && Object.keys(cert).length > 0 && !checkServerIdentity(host, cert);
      const group = (eph?.name ?? '').toLowerCase().replaceAll('-', '');
      const status: TlsStatus = assessment.legacyProtocol ? 'legacy_protocol_observed' :
        assessment.hybridPqcKeyExchange ? 'hybrid_observed' :
        pqcGroups.has(group) ? 'pqc_observed' :
        assessment.quantumVulnerableKeyExchange ? 'classical_observed' : 'inconclusive';
      let certificateEvidence;
      try {
        const x509 = socket.getPeerX509Certificate();
        if (x509) certificateEvidence = certificateMetadata(x509);
      } catch {
        // The TLS session can succeed with a public key format Node cannot decode.
      }
      done({
        status, assessment, certificateEvidence,
        validation: { trusted: socket.authorized, hostname: Boolean(validatedName), diagnostic },
        client: { node: process.versions.node, openssl: process.versions.openssl, group: eph?.name ? 'reported' : 'unavailable' },
        host,
        port,
        ok: true,
        protocol,
        cipher,
        keyExchange: eph ?? undefined,
        certificate:
          cert && Object.keys(cert).length > 0
            ? {
                subject: firstString(cert.subject?.CN),
                issuer: firstString(cert.issuer?.CN),
                keyType,
                keyBits,
                curve,
                validTo: cert.valid_to,
              }
            : undefined,
      });
    });
  });
}

export function formatTlsResult(r: TlsEndpointResult): string {
  if (!r.ok) return `✖ ${r.host}:${r.port} — connection failed: ${r.error}`;
  const a = r.assessment;
  const lines = [
    `${r.status}  ${r.host}:${r.port}`,
    `  trust: ${r.validation?.trusted ? 'verified' : 'unverified'} · hostname: ${r.validation?.hostname ? 'verified' : 'unverified'}`,
    `  protocol: ${r.protocol ?? '?'}   cipher: ${r.cipher ?? '?'}`,
    `  key exchange: ${r.keyExchange?.name ?? r.keyExchange?.type ?? 'not reported'}`,
  ];
  if (r.certificate) {
    const c = r.certificate;
    lines.push(
      `  certificate: ${c.keyType ?? '?'}${c.keyBits ? `-${c.keyBits}` : ''}${c.curve ? ` (${c.curve})` : ''}, CN=${c.subject ?? '?'}, expires ${c.validTo ?? '?'}`,
    );
  }
  for (const note of a?.notes ?? []) lines.push(`  · ${note}`);
  return lines.join('\n');
}

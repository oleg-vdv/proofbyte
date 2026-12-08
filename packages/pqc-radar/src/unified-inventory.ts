import { createHash } from 'node:crypto';
import { object, readInventory, type Asset } from './migration-inventory.ts';

export type ReportType = 'source' | 'ssh' | 'pki' | 'tls' | 'deps';
type Observation = Omit<Asset, 'assetId'>;
type Metadata = Pick<Asset, 'algorithm' | 'purpose' | 'primitive'>;
const unknown = { algorithm: 'UNKNOWN', purpose: 'UNKNOWN', primitive: 'UNKNOWN' };
const signature = (algorithm: string): Metadata => ({ algorithm, primitive: 'signature', purpose: 'signature' });
const agreement = (algorithm: string): Metadata => ({ algorithm, primitive: 'key-agreement', purpose: 'key-agreement' });

function required(row: Record<string, unknown>, key: string): string {
  const value = row[key];
  if (typeof value !== 'string' || !value.trim() || /[\x00-\x1f\x7f]/.test(value)) throw new Error(`Invalid ${key}`);
  return value;
}

function bits(value: unknown): Asset['keySize'] {
  return Number.isSafeInteger(value) && Number(value) > 0 ? Number(value) : 'UNKNOWN';
}

function observation(row: Observation, identity: unknown[]): Asset {
  const hash = createHash('sha256').update(JSON.stringify(identity)).digest('hex');
  return { assetId: 'infra/' + hash, ...row };
}

function fields(file: string, ruleId: string, source: Asset['source']): Observation {
  return {
    ...unknown, file, line: null, ruleId, source, context: 'UNKNOWN', library: 'UNKNOWN', keySize: 'UNKNOWN',
    mode: 'UNKNOWN', confidence: 'LOW', status: 'Candidate',
  };
}

function ssh(row: Record<string, unknown>): Asset {
  const file = required(row, 'file');
  const raw = required(row, 'algorithm');
  const role = required(row, 'role');
  if (!Number.isSafeInteger(row.line) || Number(row.line) < 1 ||
      (row.source !== 'ssh_public_key' && row.source !== 'configuration')) throw new Error('Invalid SSH location or source');
  const key = row.source === 'ssh_public_key';
  const fingerprint = key ? required(row, 'fingerprint') : undefined;
  if (fingerprint && !/^SHA256:[A-Za-z0-9+/]{43}$/.test(fingerprint)) throw new Error('Invalid SSH fingerprint');
  const operation = key ? 'public-key' : required(row, 'operation');
  const known = /^(?:ssh-rsa|rsa-sha2-256|rsa-sha2-512)$/.test(raw) ? signature('RSA') :
    /^(?:sk-)?ssh-ed25519(?:@openssh\.com)?$/.test(raw) ? signature('Ed25519') :
    /^(?:sk-)?ecdsa-sha2-nistp(?:256|384|521)(?:@openssh\.com)?$/.test(raw) ? signature('ECDSA') :
    raw === 'ssh-dss' ? signature('DSA') :
    role === 'key-exchange' && /^curve25519-sha256(?:@libssh\.org)?$/.test(raw) ? agreement('X25519') :
    role === 'key-exchange' && /^mlkem768x25519-sha256$/.test(raw) ? agreement('Hybrid') : { ...unknown, algorithm: raw };
  return observation({
    ...fields(file, key ? 'ssh-public-key' : 'ssh-config-option', row.source),
    ...known, keySize: key ? bits(row.bits) : 'UNKNOWN', line: Number(row.line),
    context: [role, operation, raw].join(' / '), mode: 'SSH',
    confidence: key ? 'HIGH' : 'MEDIUM',
    status: key && role !== 'revoked-host-key' && known.purpose !== 'UNKNOWN' ? 'Statically verified' : 'Candidate',
  }, ['ssh', key ? fingerprint : file, role, operation, raw]);
}

const signatureOids = new Map([
  ['1.2.840.113549.1.1.4', 'RSA'], ['1.2.840.113549.1.1.5', 'RSA'],
  ['1.2.840.113549.1.1.10', 'RSA-PSS'], ['1.2.840.113549.1.1.11', 'RSA'],
  ['1.2.840.113549.1.1.12', 'RSA'], ['1.2.840.113549.1.1.13', 'RSA'],
  ['1.2.840.10045.4.1', 'ECDSA'], ['1.2.840.10045.4.3.2', 'ECDSA'],
  ['1.2.840.10045.4.3.3', 'ECDSA'], ['1.2.840.10045.4.3.4', 'ECDSA'], ['1.3.101.112', 'Ed25519'],
]);

function pki(row: Record<string, unknown>): Asset[] {
  const file = required(row, 'file');
  const fingerprint = required(row, 'fingerprint256').toUpperCase();
  if (!/^(?:[A-F0-9]{2}:){31}[A-F0-9]{2}$/.test(fingerprint)) throw new Error('Invalid X.509 fingerprint');
  const publicKey = required(row, 'publicKeyAlgorithm');
  const oid = required(row, 'signatureAlgorithmOid');
  const names = new Map([['rsa', 'RSA'], ['rsa-pss', 'RSA-PSS'], ['ec', 'ECC'],
    ['ed25519', 'Ed25519'], ['x25519', 'X25519'], ['dsa', 'DSA'], ['dh', 'DH']]);
  const algorithm = names.get(publicKey);
  const key = algorithm === 'Ed25519' || algorithm === 'RSA-PSS' || algorithm === 'DSA' ? signature(algorithm) :
    algorithm === 'X25519' || algorithm === 'DH' ? agreement(algorithm) : { ...unknown, algorithm: algorithm ?? 'UNKNOWN' };
  const signer = signatureOids.get(oid);
  return [
    observation({
      ...fields(file, 'x509-public-key', 'certificate'), ...key, confidence: 'HIGH',
      status: algorithm ? 'Statically verified' : 'Unknown', mode: 'X.509', keySize: bits(row.publicKeyBits),
      context: fingerprint,
    }, ['pki', fingerprint, 'key']),
    observation({
      ...fields(file, 'x509-issuer-signature', 'certificate'), ...(signer ? signature(signer) : unknown), confidence: 'HIGH',
      status: signer ? 'Statically verified' : 'Unknown', mode: 'X.509', context: oid,
    }, ['pki', fingerprint, 'signature']),
  ];
}

function tls(row: Record<string, unknown>): Asset[] {
  const host = required(row, 'host').toLowerCase();
  const port = Number(row.port);
  const outcome = required(row, 'status');
  if (typeof row.port !== 'number' || !Number.isInteger(port) || port < 1 || port > 65535 || typeof row.ok !== 'boolean') {
    throw new Error('Invalid TLS endpoint or outcome');
  }
  const file = host.includes(':') ? `[${host}]:${port}` : `${host}:${port}`;
  const validation = row.validation === undefined ? {} : object(row.validation);
  const checked = row.ok && validation.hostname === true && validation.trusted === true;
  const metadata: Observation = {
    ...fields(file, 'tls-kex', 'runtime_observation'), locationKind: 'endpoint', mode: 'TLS', context: outcome,
  };
  const exchange = row.keyExchange === undefined ? {} : object(row.keyExchange);
  const group = typeof exchange.name === 'string' ? exchange.name.toLowerCase().replaceAll('-', '') : '';
  const known = group === 'x25519' ? 'X25519' : /^(?:prime256v1|secp(?:256|384|521)r1|x448)$/.test(group) ? 'ECDH' :
    /^ffdhe(?:2048|3072|4096|6144|8192)$/.test(group) ? 'DH' :
    /^(?:x25519mlkem768|secp256r1mlkem768|secp384r1mlkem1024|x25519kyber768draft00)$/.test(group) ? 'Hybrid' :
    /^mlkem(?:512|768|1024)$/.test(group) ? 'ML-KEM' : undefined;
  const records = [observation({
    ...metadata, ...(known && row.ok ? agreement(known) : unknown), context: known && row.ok ? `${outcome} / ${group}` : outcome,
    status: checked && known ? 'Runtime observed' : 'Unknown', confidence: checked && known ? 'HIGH' : 'UNKNOWN',
    keySize: checked && known ? bits(exchange.size) : 'UNKNOWN',
  }, ['tls', file, 'kex'])];
  if (row.ok && typeof row.protocol === 'string' && /^(?:TLSv1(?:\.[0-3])?|SSLv3(?:\.0)?)$/.test(row.protocol)) {
    const protocol = row.protocol.toUpperCase().replace(/^TLSV1$/, 'TLS-1.0').replace(/^TLSV/, 'TLS-');
    records.push(observation({
      ...metadata, ...unknown, algorithm: protocol, primitive: 'protocol', purpose: 'transport',
      ruleId: 'tls-negotiated-protocol', status: checked ? 'Runtime observed' : 'Candidate', confidence: checked ? 'HIGH' : 'LOW',
    }, ['tls', file, 'protocol']));
  }
  return records;
}

function dependency(row: Record<string, unknown>): Asset {
  if (row.source !== 'dependency') throw new Error('Invalid dependency source');
  const ecosystem = required(row, 'ecosystem');
  const name = required(row, 'name');
  const version = required(row, 'version');
  const relation = required(row, 'relation');
  return observation({
    ...fields(required(row, 'file'), 'dependency-presence', 'dependency'),
    library: name, mode: ecosystem, context: `${version} / ${relation}`,
  }, ['dependency', ecosystem, name, version]);
}

export function unifyInventory(reports: { source?: unknown; ssh?: unknown; pki?: unknown; tls?: unknown; deps?: unknown }) {
  const occurrences = reports.source === undefined ? [] : [...readInventory(reports.source)];
  const inputs: { report: ReportType; records: number; diagnostics: unknown[] }[] = [];
  if (reports.source !== undefined) {
    const source = object(reports.source);
    inputs.push({ report: 'source', records: occurrences.length, diagnostics: Array.isArray(source.diagnostics) ? source.diagnostics : [] });
  }
  const importers = {
    ssh: (row: Record<string, unknown>) => [ssh(row)], pki, tls,
    deps: (row: Record<string, unknown>) => [dependency(row)],
  };
  for (const report of ['ssh', 'pki', 'tls', 'deps'] as const) {
    const data = reports[report];
    if (data === undefined) continue;
    const wrapped = report === 'tls' ? { records: data, diagnostics: [] } : object(data);
    if (!Array.isArray(wrapped.records) || !Array.isArray(wrapped.diagnostics)) throw new Error(`Invalid ${report} report envelope`);
    for (const [index, row] of wrapped.records.entries()) {
      try { occurrences.push(...importers[report](object(row))); }
      catch (error) { throw new Error(`Invalid ${report} record ${index + 1}: ${(error as Error).message}`); }
    }
    inputs.push({ report, records: wrapped.records.length, diagnostics: wrapped.diagnostics });
  }
  if (!inputs.length) throw new Error('Specify at least one inventory report');
  return { version: 1, kind: 'unified-inventory', inputs, uniqueAssets: new Set(occurrences.map((item) => item.assetId)).size, occurrences };
}

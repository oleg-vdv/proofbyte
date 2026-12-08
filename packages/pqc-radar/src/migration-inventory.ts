import { readFileSync, statSync } from 'node:fs';
import { parse } from 'yaml';
import type { Evidence } from './evidence.ts';

export type Asset = Pick<Evidence, 'assetId' | 'algorithm' | 'primitive' | 'purpose' | 'keySize' |
  'source' | 'confidence' | 'status' | 'file' | 'ruleId' | 'library' | 'mode' | 'context'> & {
  line: number | null;
  locationKind?: 'endpoint';
};

export function object(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error('Expected an object');
  return value as Record<string, unknown>;
}

export function readDocument(path: string, yaml = false): unknown {
  const stat = statSync(path);
  if (!stat.isFile() || stat.size > 16_000_000) throw new Error('Expected a regular input file of at most 16 MB');
  const text = readFileSync(path, 'utf8');
  return yaml ? parse(text, { maxAliasCount: 32, logLevel: 'silent' }) : JSON.parse(text);
}

const confidence = ['UNKNOWN', 'LOW', 'MEDIUM', 'HIGH'] as const;
export function evidenceRank(value: unknown) {
  return confidence.indexOf(value as Asset['confidence']);
}
const activeStatuses = new Set(['Candidate', 'Statically verified', 'Runtime observed', 'Manually verified',
  'False positive', 'Accepted risk', 'Migrated', 'Unknown']);
export function isConfirmed(asset: Asset) {
  return ['Statically verified', 'Runtime observed', 'Manually verified'].includes(asset.status);
}

export function readInventory(value: unknown): Asset[] {
  const document = object(value);
  if (document.version !== 1 || !Array.isArray(document.occurrences)) {
    throw new Error('Expected version 1 evidence or unified inventory JSON');
  }
  return document.occurrences.map((value, index) => {
    const item = object(value);
    for (const field of ['assetId', 'ruleId', 'algorithm', 'primitive', 'purpose', 'source', 'file', 'library', 'mode', 'context']) {
      if (typeof item[field] !== 'string' || !item[field]) throw new Error(`Invalid occurrence ${index + 1}: ${field}`);
    }
    if (evidenceRank(item.confidence) < 0 || !activeStatuses.has(String(item.status)) ||
        (item.line !== null && (!Number.isSafeInteger(item.line) || Number(item.line) < 1)) ||
        (item.locationKind !== undefined && (item.locationKind !== 'endpoint' || item.line !== null)) ||
        (item.keySize !== 'UNKNOWN' && (!Number.isSafeInteger(item.keySize) || Number(item.keySize) < 1))) {
      throw new Error(`Invalid occurrence ${index + 1}: evidence, location or key size`);
    }
    return item as unknown as Asset;
  });
}

export function groupAssets(occurrences: Asset[]) {
  const groups = new Map<string, Asset[]>();
  for (const occurrence of occurrences) {
    const group = groups.get(occurrence.assetId) ?? [];
    group.push(occurrence);
    groups.set(occurrence.assetId, group);
  }
  return groups;
}

export function representative(occurrences: Asset[]): Asset {
  return occurrences.reduce((best, candidate) =>
    Number(isConfirmed(candidate)) > Number(isConfirmed(best)) ||
    (isConfirmed(candidate) === isConfirmed(best) && evidenceRank(candidate.confidence) > evidenceRank(best.confidence))
      ? candidate : best);
}

export function canonical(algorithm: string) {
  return algorithm.trim().toUpperCase().replace(/^SHA1$/, 'SHA-1').replace(/^TLS(?:V|-)?1(?:\.0)?$/, 'TLS-1.0')
    .replace(/^TLSV?1\.([123])$/, 'TLS-1.$1');
}

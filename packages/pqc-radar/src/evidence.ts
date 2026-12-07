import { createHash } from 'node:crypto';
import { REGISTRY_VERSION, UNKNOWN, registryEntry } from './registry.ts';
import type { Finding, ScanResult } from './scanner.ts';

export type EvidenceSource = 'text_match' | 'import_reference' | 'configuration' |
  'ast_call' | 'resolved_symbol' | 'dataflow_resolved' | 'dependency' | 'certificate' |
  'ssh_public_key' | 'runtime_observation' | 'manual_verification';
export type EvidenceStatus = 'Candidate' | 'Statically verified' | 'Runtime observed' |
  'Manually verified' | 'False positive' | 'Accepted risk' | 'Migrated' | 'Unknown';

export interface Evidence {
  assetId: string;
  ruleId: string;
  algorithm: string;
  primitive: string;
  purpose: string;
  language: string;
  file: string;
  line: number;
  endLine: number;
  column: number | typeof UNKNOWN;
  source: EvidenceSource;
  keySize: number | typeof UNKNOWN;
  mode: string;
  library: string;
  libraryVersion: string;
  context: string;
  confidence: 'LOW' | 'MEDIUM' | 'HIGH' | typeof UNKNOWN;
  rationale: string;
  status: EvidenceStatus;
  recommendation: string;
  standard: string;
}

type EvidenceInput = Pick<Evidence, 'file' | 'line' | 'ruleId' | 'algorithm' | 'primitive' | 'language'> &
  Partial<Omit<Evidence, 'assetId'>>;

export function evidence(input: EvidenceInput): Evidence {
  const reference = registryEntry(input.algorithm);
  const record = {
    endLine: input.line, column: UNKNOWN, source: 'text_match', keySize: UNKNOWN,
    purpose: UNKNOWN, mode: UNKNOWN, library: UNKNOWN, libraryVersion: UNKNOWN,
    context: UNKNOWN, confidence: 'LOW', rationale: 'Matched a text pattern',
    status: 'Candidate', recommendation: reference?.recommendation ?? UNKNOWN,
    standard: reference?.source ?? UNKNOWN,
    ...input,
  } satisfies Omit<Evidence, 'assetId'>;
  // Identity describes an inventory group. Occurrences carry separate locations.
  const identity = [record.algorithm, record.purpose, record.library, record.keySize, record.mode];
  const assetId = 'crypto/' + createHash('sha256').update(JSON.stringify(identity)).digest('hex');
  return { assetId, ...record };
}

export function buildEvidence(result: ScanResult) {
  const occurrences = [...new Map(result.findings.flatMap(({ evidence }: Finding) =>
    evidence ? [[JSON.stringify([evidence.ruleId, evidence.file, evidence.line, evidence.column]), evidence] as const] : [],
  )).values()];
  return {
    version: 1, registryVersion: REGISTRY_VERSION, mode: result.mode, scannedFiles: result.scannedFiles,
    coverage: result.coverage, diagnostics: result.diagnostics, materials: result.materials,
    uniqueAssets: new Set(occurrences.map(({ assetId }) => assetId)).size,
    occurrences,
  };
}

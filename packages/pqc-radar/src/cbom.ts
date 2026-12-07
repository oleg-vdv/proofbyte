import { randomUUID } from 'node:crypto';
import type { ScanResult } from './scanner.ts';

const TOOL_VERSION = '0.2.0';
const PRIMITIVES: Record<string, string> = {
  'public-key-encryption': 'pke', signature: 'signature', 'key-agreement': 'key-agree',
  hash: 'hash', UNKNOWN: 'unknown',
};

/**
 * Build a CycloneDX 1.6 CBOM: one cryptographic-asset component per detected
 * algorithm, with evidence.occurrences pointing at every file/line it was seen.
 */
export function buildCbom(result: ScanResult): object {
  const byAlgorithm = new Map<string, typeof result.findings>();
  for (const finding of result.findings) {
    if (finding.pattern.algorithm === 'UNKNOWN') continue;
    const key = finding.pattern.algorithm;
    const bucket = byAlgorithm.get(key) ?? [];
    bucket.push(finding);
    byAlgorithm.set(key, bucket);
  }

  const components = [...byAlgorithm.entries()].map(([algorithm, findings]) => ({
    type: 'cryptographic-asset',
    'bom-ref': `crypto/${findings[0].pattern.id}`,
    name: algorithm,
    cryptoProperties: findings[0].pattern.primitive === 'protocol' ? { assetType: 'protocol' } : {
      assetType: 'algorithm',
      algorithmProperties: {
        primitive: algorithm === 'ML-KEM' ? 'kem' : PRIMITIVES[findings[0].pattern.primitive] ?? 'unknown',
      },
    },
    properties: [{ name: 'proofbyte:quantum-vulnerable-candidate', value: String(findings[0].pattern.quantumVulnerable) }],
    evidence: {
      occurrences: findings.map((f) => ({
        location: f.file,
        line: f.line,
        additionalContext: f.evidence ? `${f.evidence.status} (${f.evidence.confidence})` : 'Candidate (LOW)',
      })),
    },
  }));

  for (const material of result.materials) {
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': `material/${material.file}`,
      name: material.file,
      cryptoProperties: {
        assetType: 'related-crypto-material',
      },
      properties: [],
      evidence: { occurrences: [{ location: material.file, line: 0, additionalContext: 'File type inferred from extension' }] },
    });
  }

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: {
        components: [
          {
            type: 'application',
            manufacturer: { name: 'ProofByte' },
            name: 'pqc-radar',
            version: TOOL_VERSION,
          },
        ],
      },
    },
    components,
  };
}

import { PATTERNS } from './patterns.ts';
import { semanticRules } from './semantic.ts';
import type { ScanResult } from './scanner.ts';

export function buildSarif(result: ScanResult): object {
  const rules = [...new Map([...semanticRules, ...PATTERNS].map((p) => [p.id, p])).values()].map((p) => ({
    id: p.id,
    name: p.algorithm,
    shortDescription: { text: `Review ${p.algorithm} evidence` },
    help: { text: p.recommendation },
    properties: { tags: ['security', 'cryptography', ...(p.quantumVulnerable ? ['post-quantum'] : [])] },
  }));
  const results = result.findings.map((f) => ({
    ruleId: f.pattern.id,
    level: f.pattern.quantumVulnerable && f.evidence?.confidence === 'HIGH' ? 'warning' : 'note',
    message: { text: `${f.evidence?.status ?? 'Candidate'} · ${f.pattern.algorithm}. ${f.pattern.recommendation}.` },
    properties: f.evidence ? { confidence: f.evidence.confidence, source: f.evidence.source, assetId: f.evidence.assetId } : {},
    locations: [{
      physicalLocation: {
        artifactLocation: { uri: f.file.split('/').map(encodeURIComponent).join('/') },
        region: {
          startLine: f.line, endLine: f.evidence?.endLine ?? f.line,
          ...(typeof f.evidence?.column === 'number' ? { startColumn: f.evidence.column } : {}),
        },
      },
    }],
  }));
  const notifications = (result.diagnostics ?? []).map(({ file, reason }) => ({
    level: 'warning',
    message: { text: `${reason} (${file})` },
  }));
  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: {
        name: 'pqc-radar', organization: 'ProofByte',
        informationUri: 'https://github.com/oleg-vdv/proofbyte', version: '0.2.0', rules,
      } },
      invocations: [{
        executionSuccessful: !(result.diagnostics ?? []).some((entry) => entry.reason !== 'Symbolic link skipped'),
        toolExecutionNotifications: notifications,
      }],
      results,
    }],
  };
}

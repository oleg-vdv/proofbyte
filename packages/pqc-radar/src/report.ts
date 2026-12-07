import { buildEvidence } from './evidence.ts';
import type { Finding, ScanResult } from './scanner.ts';

function code(value: string): string {
  const safe = value.replace(/[\u0000-\u001f\u007f]/g, ' ');
  const fence = '`'.repeat(1 + Math.max(0, ...(safe.match(/`+/g) ?? []).map((run) => run.length)));
  return fence + ' ' + safe + ' ' + fence;
}

export function buildReport(result: ScanResult): string {
  const { uniqueAssets, occurrences } = buildEvidence(result);
  const lines = [
    '# Post-Quantum Readiness Report', '',
    `Scanned **${result.scannedFiles}** files in ${code(result.root)} using **${result.mode ?? 'fast'}** mode.`,
    '',
    '| Category | Count |', '|---|---:|',
    `| Inventory groups | ${uniqueAssets} |`,
    `| Finding occurrences | ${result.findings.length} |`,
    `| Statically verified occurrences | ${occurrences.filter((item) => item.status === 'Statically verified').length} |`,
    `| Quantum-vulnerable or legacy protocol occurrences | ${result.findings.filter((f) => f.pattern.quantumVulnerable).length} |`,
    `| Legacy hash occurrences | ${result.findings.filter((f) => f.pattern.legacyWeak).length} |`,
    `| Cryptographic material paths | ${result.materials.length} |`, '',
    'Text candidates require review. Statically verified calls identify source-level API usage and do not establish runtime execution or deployment risk.',
    '',
  ];
  if (result.coverage) {
    const { patternFiles, semanticFiles, configurationFiles, unsupportedFiles } = result.coverage;
    lines.push(`Coverage: ${patternFiles} pattern, ${semanticFiles} semantic, ${configurationFiles} configuration and ${unsupportedFiles} unsupported files. Pattern and configuration counts can overlap.`, '');
  }
  if (result.diagnostics?.length) {
    lines.push('## Coverage diagnostics', '');
    for (const { file, reason } of result.diagnostics) lines.push(`- ${code(file)} · ${reason}`);
    lines.push('');
  }
  const grouped = new Map<string, Finding[]>();
  for (const finding of result.findings) {
    const key = finding.pattern.algorithm;
    const bucket = grouped.get(key) ?? [];
    bucket.push(finding);
    grouped.set(key, bucket);
  }
  if (grouped.size) lines.push('## Findings by algorithm', '');
  else lines.push('No algorithm findings within the selected coverage.', '');
  for (const [algorithm, findings] of grouped) {
    lines.push(`### ${algorithm}`, '', `**Migration:** ${findings[0].pattern.recommendation}`, '');
    for (const { file, line, evidence } of findings) {
      const range = evidence && evidence.endLine > line ? `${line}–${evidence.endLine}` : line;
      const bits = typeof evidence?.keySize === 'number' ? ` · ${evidence.keySize} bits` : '';
      lines.push(`- ${code(`${file}:${range}`)} · ${evidence?.status ?? 'Candidate'} · ${evidence?.confidence ?? 'LOW'}${bits}`);
    }
    lines.push('');
  }
  if (result.materials.length) {
    lines.push('## Cryptographic material files', '');
    for (const { file } of result.materials) lines.push(`- ${code(file)}`);
    lines.push('');
  }
  lines.push('## Migration references', '',
    '- ML-KEM for key establishment ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final))',
    '- ML-DSA and SLH-DSA for signatures ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final))',
    '- [ProofByte migration guide](https://github.com/oleg-vdv/proofbyte/blob/main/docs/PQC_MIGRATION_GUIDE.md)',
  );
  return lines.join('\n');
}

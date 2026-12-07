import type { Finding, ScanResult } from './scanner.ts';

export function buildReport(result: ScanResult): string {
  const vulnerable = result.findings.filter((f) => f.pattern.quantumVulnerable);
  const legacy = result.findings.filter((f) => !f.pattern.quantumVulnerable);

  const lines: string[] = [
    '# Post-Quantum Readiness Report',
    '',
    `Scanned **${result.scannedFiles}** files in \`${result.root}\`.`,
    '',
    `| Category | Count |`,
    `|---|---|`,
    `| Potential quantum-vulnerable or protocol findings | ${vulnerable.length} |`,
    `| Legacy-weak findings (MD5/SHA-1) | ${legacy.length} |`,
    `| Cryptographic material files | ${result.materials.length} |`,
    '',
    '> Evidence level: line-based pattern matches, not verified cryptographic usage or confirmed vulnerabilities. Counts are occurrences, not unique assets.',
    '> No finding is not proof of quantum readiness. Dependencies, runtime configuration and dynamic algorithm selection require separate validation.',
    '',
  ];

  if (result.findings.length === 0 && result.materials.length === 0) {
    lines.push('No cryptographic assets detected by the v0 pattern engine.');
    lines.push('');
    lines.push(
      '> Note: absence of findings is not proof of absence — run the deep engine (planned) before signing off.',
    );
    appendMigrationGuidance(lines);
    return lines.join('\n');
  }

  const grouped = new Map<string, Finding[]>();
  for (const f of result.findings) {
    const bucket = grouped.get(f.pattern.algorithm) ?? [];
    bucket.push(f);
    grouped.set(f.pattern.algorithm, bucket);
  }

  lines.push('## Findings by algorithm', '');
  for (const [algorithm, findings] of grouped) {
    const p = findings[0].pattern;
    lines.push(`### ${algorithm}${p.quantumVulnerable ? ' ⚠️ quantum-vulnerable' : ''}`);
    lines.push('');
    lines.push(`**Migration:** ${p.recommendation}`);
    lines.push('');
    for (const f of findings) {
      lines.push(`- \`${f.file}:${f.line}\` — \`${f.snippet}\``);
    }
    lines.push('');
  }

  if (result.materials.length > 0) {
    lines.push('## Cryptographic material files', '');
    lines.push('Review key sizes and algorithms of these artifacts:');
    lines.push('');
    for (const m of result.materials) {
      lines.push(`- \`${m.file}\``);
    }
    lines.push('');
  }

  appendMigrationGuidance(lines);

  return lines.join('\n');
}

function appendMigrationGuidance(lines: string[]): void {
  lines.push(
    '', '## Risk-based migration workflow', '',
    '1. Validate candidate occurrences against actual API calls, deployed configuration and dependency inventory; assign an owner.',
    '2. Prioritize long-lived confidential data exposed to harvest-now-decrypt-later risk, internet-facing services and hard-to-upgrade systems. Record data lifetime, exposure and migration lead time.',
    '3. Separate key establishment from signatures. Use ML-KEM (FIPS 203) for key establishment; ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures where supported.',
    '4. Pilot vendor-supported protocol profiles or standardized hybrid schemes; verify interoperability, performance, certificate chains, downgrade resistance and rollback before production deployment.',
    '5. Track exceptions and residual classical cryptography; repeat discovery after deployment. A modern TLS version or a hybrid handshake alone does not establish end-to-end quantum readiness.',
    '', '## Regulatory context and evidence', '',
    '- NIST IR 8547 (final, October 2026): https://csrc.nist.gov/pubs/ir/8547/final',
    '- US EO 14412 / OMB M-26-15: priority federal key establishment by 2030, signatures by 2031, remaining migration by 2035. These are US federal targets, not universal legal obligations: https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf',
    '- Singapore CSA advisory, 4 December 2026: recent AI-assisted lattice research does not currently pose a practical threat to existing PQC standards: https://www.csa.gov.sg/alerts-and-advisories/advisories/ad-2026-020/',
    '- Public claims of a practical RSA-2048 break require independently verifiable evidence. Do not treat rumors as confirmed incidents.',
    '', 'This report is a discovery aid, not a compliance attestation or an automatic migration tool.',
  );
}

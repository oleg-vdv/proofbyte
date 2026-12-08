import { canonical, groupAssets, isConfirmed, representative, type Asset } from './migration-inventory.ts';
import { assessRisk, isQuantumVulnerable, type riskSettings } from './quantum-risk.ts';

function alternative(asset: Asset): string {
  const algorithm = canonical(asset.algorithm);
  if (['MD5', 'SHA-1'].includes(algorithm)) return 'Use a modern digest, MAC or signature hash appropriate to the verified use case';
  if (isQuantumVulnerable(algorithm)) {
    if (asset.purpose === 'signature' || ['ED25519', 'ECDSA', 'DSA', 'RSA-PSS', 'RSA (SIGNATURE)'].includes(algorithm)) {
      return 'Evaluate ML-DSA or SLH-DSA with a supported signing profile';
    }
    if (['key-agreement', 'key-establishment'].includes(asset.purpose) ||
        ['X25519', 'ECDH', 'DH', 'DIFFIE-HELLMAN'].includes(algorithm)) {
      return 'Evaluate ML-KEM or an interoperable hybrid in the key establishment protocol';
    }
    return 'Verify the operation and protocol before choosing a replacement';
  }
  return 'Review the current implementation and supported protocol profiles';
}

export function migrationPlan(assets: Asset[], settings: ReturnType<typeof riskSettings>, horizons: number[]) {
  const cards = [];
  const review = [];
  for (const [assetId, occurrences] of groupAssets(assets)) {
    const asset = representative(occurrences);
    if (!isConfirmed(asset)) {
      if (['Candidate', 'Unknown'].includes(asset.status)) {
        review.push({
          assetId, algorithm: asset.algorithm, occurrences: occurrences.length, source: asset.source,
          location: { file: asset.file, line: asset.line, kind: asset.locationKind ?? 'file' },
          library: asset.library, context: asset.context,
          reason: asset.source === 'dependency' ? 'Verify actual cryptographic use and version-specific support' : 'Verify source or runtime evidence',
        });
      }
      continue;
    }
    const business = settings.contexts.get(assetId);
    cards.push({
      assetId, algorithm: asset.algorithm, purpose: asset.purpose, keySize: asset.keySize,
      confidence: asset.confidence, status: 'proposed', owner: business?.owner ?? 'UNKNOWN', due: business?.due ?? 'UNKNOWN',
      locations: occurrences.map(({ file, line, locationKind, source }) => ({ file, line, kind: locationKind ?? 'file', source })),
      risk: horizons.map((years) => assessRisk(asset, settings, years)),
      alternative: alternative(asset), dependencies: asset.library === 'UNKNOWN' ? [] : [asset.library],
      protocol: ['SSH', 'TLS', 'X.509'].includes(asset.mode) ? asset.mode : 'UNKNOWN',
      compatibility: ['Inventory clients and peers', 'Verify formats, sizes and vendor support'],
      updates: ['Pilot a supported profile and plan library or configuration changes'],
      tests: ['Interoperability', 'Performance', 'Key lifecycle', 'Downgrade and rollback exercises'],
      rollback: 'Document the approved previous profile, activation criteria and controlled fallback',
      completionCriteria: ['Verify deployed profile and repeat evidence collection', 'Record residual risk and owner approval'],
    });
  }
  return { version: 1, horizons, cards, review };
}

type Plan = ReturnType<typeof migrationPlan>;

function code(value: string | number) {
  const safe = String(value).replace(/[\x00-\x1f\x7f]/g, ' ');
  const delimiter = '`'.repeat(1 + Math.max(0, ...(safe.match(/`+/g) ?? []).map((run) => run.length)));
  return delimiter + ' ' + safe + ' ' + delimiter;
}

export function planMarkdown(plan: Plan) {
  const lines = ['# Cryptographic migration plan', '', `Horizon scenarios: ${plan.horizons.join(', ')} years.`,
    '', `Confirmed inventory groups: **${plan.cards.length}**. Pending evidence review: **${plan.review.length}**.`];
  for (const card of plan.cards) {
    lines.push('', '## ' + code(card.algorithm), '', `- Asset: ${code(card.assetId)}`,
      `- Purpose: ${code(card.purpose)}. Owner: ${code(card.owner)}. Due: ${code(card.due)}.`,
      `- Alternative: ${card.alternative}`,
      `- Scenarios: ${card.risk.map((risk) => `${risk.horizonYears}y ${risk.priority} (${risk.score}, ${risk.classification})`).join(', ')}`,
      `- Compatibility: ${card.compatibility.join('. ')}`, `- Tests: ${card.tests.join(', ')}`,
      `- Rollback: ${card.rollback}`, `- Completion: ${card.completionCriteria.join('. ')}`);
  }
  if (plan.review.length) {
    lines.push('', '## Pending evidence review', '');
    for (const item of plan.review) {
      const label = item.library === 'UNKNOWN' ? item.algorithm : item.library;
      const location = item.location.file + (item.location.line === null ? '' : ':' + item.location.line);
      lines.push(`- ${code(label)} at ${code(location)} (${code(item.source)}). ${item.reason}.`);
    }
  }
  return lines.join('\n') + '\n';
}

function csvCell(value: string) {
  const safe = /^\s*[=+\-@]|^[\t\r\n]/.test(value) ? "'" + value : value;
  return '"' + safe.replaceAll('"', '""') + '"';
}

export function planCsv(plan: Plan) {
  const rows = [['asset_id', 'algorithm', 'purpose', 'owner', 'due', 'horizon_years', 'score', 'priority', 'status', 'alternative']];
  for (const card of plan.cards) {
    for (const risk of card.risk) rows.push([card.assetId, card.algorithm, card.purpose, card.owner, card.due,
      String(risk.horizonYears), String(risk.score), risk.priority, card.status, card.alternative]);
  }
  return rows.map((row) => row.map(csvCell).join(',')).join('\r\n') + '\r\n';
}

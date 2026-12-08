import { createHash } from 'node:crypto';
import { canonical, evidenceRank, groupAssets, isConfirmed, object, representative, type Asset } from './migration-inventory.ts';
import { registryEntry, REGISTRY } from './registry.ts';
import { migrationPlan } from './migration-plan.ts';
import { riskSettings } from './quantum-risk.ts';

const checks = {
  'verify-purpose': 'Confirm the cryptographic purpose and the observed API or deployed configuration.',
  'interoperability': 'Test peer and client interoperability, including formats and key or message sizes.',
  'performance': 'Measure representative latency, throughput and resource usage.',
  'key-lifecycle': 'Exercise provisioning, rotation, storage and recovery in the target profile.',
  'downgrade': 'Test downgrade resistance, failure behavior and the approved rollback procedure.',
  'digest-compatibility': 'Check persisted digests, external formats and every producer and consumer before changing the digest.',
  'reinventory': 'Re-run discovery and verify the deployed profile after the approved change.',
} as const;

type Check = keyof typeof checks;

export interface AssistantProvider {
  name: string;
  prioritize(input: { algorithm: string; purpose: string; checks: Check[] }): Promise<unknown>;
}

function trustedLabel(value: string, allowed: readonly string[]) {
  return allowed.includes(value) ? value : 'UNKNOWN';
}

function digestPolicy(asset: Asset) {
  return ['MD5', 'SHA-1'].includes(canonical(asset.algorithm)) && asset.purpose === 'hash' &&
    asset.library === 'node:crypto' && asset.context === 'createHash';
}

export async function draftMigration(assets: Asset[], id: string, provider?: AssistantProvider) {
  const occurrences = groupAssets(assets).get(id);
  if (!occurrences) throw new Error('Asset ID is absent from the inventory');
  const asset = representative(occurrences);
  if (!isConfirmed(asset) || evidenceRank(asset.confidence) < 2 || asset.algorithm === 'UNKNOWN') {
    throw new Error('Assistant requires a confirmed asset with a resolved algorithm');
  }
  const plan = migrationPlan([asset], riskSettings(), [5, 10, 15, 20]).cards[0];
  const patchApplicable = digestPolicy(asset);
  const available: Check[] = ['verify-purpose', 'interoperability', 'performance', 'key-lifecycle', 'downgrade', 'reinventory'];
  if (patchApplicable) available.splice(1, 0, 'digest-compatibility');
  const preferred = provider ? parseOrder(await provider.prioritize({
    algorithm: trustedLabel(asset.algorithm, Object.keys(REGISTRY)),
    purpose: trustedLabel(asset.purpose, ['hash', 'signature', 'key-agreement', 'key-establishment', 'public-key-encryption']),
    checks: available,
  }), available) : available;
  const order = [...new Set([...preferred, ...available])];
  const registry = registryEntry(asset.algorithm) ?? registryEntry(canonical(asset.algorithm));
  const sources = new Set([
    'https://doi.org/10.6028/NIST.IR.8547',
    ...(registry ? [registry.source] : []),
    ...(asset.purpose === 'signature' ? [REGISTRY['ML-DSA'].source, REGISTRY['SLH-DSA'].source] : []),
    ...(['key-agreement', 'key-establishment'].includes(asset.purpose) ? [REGISTRY['ML-KEM'].source] : []),
    ...(patchApplicable ? [REGISTRY['SHA-2'].source] : []),
  ]);
  return {
    version: 1, kind: 'migration-assistant-draft', state: 'awaiting-review',
    provider: provider?.name ?? 'offline-rules',
    asset: { id, algorithm: asset.algorithm, purpose: asset.purpose, confidence: asset.confidence },
    evidence: occurrences.filter(isConfirmed).map(({ file, line, ruleId, source, locationKind }) => ({ file, line, ruleId, source, locationKind })),
    rationale: registry?.quantumRisk ?? 'Review the verified cryptographic purpose against applicable standards.',
    recommendation: plan.alternative,
    sources: [...sources],
    compatibility: plan.compatibility,
    proposal: patchApplicable ? {
      kind: 'code-example',
      description: 'Candidate for a verified plain digest only where the format and every consumer support SHA-256.',
      before: canonical(asset.algorithm) === 'MD5' ? "createHash('md5')" : "createHash('sha1')",
      after: "createHash('sha256')",
    } : {
      kind: 'design-review',
      description: 'Review the operation, protocol profile and supported libraries before authoring a code change.',
    },
    checks: order.map((check) => ({ id: check, description: checks[check], status: 'pending' })),
    rollback: plan.rollback,
  };
}

function parseOrder(result: unknown, allowed: Check[]): Check[] {
  if (!Array.isArray(result) || result.length > allowed.length ||
      result.some((check) => typeof check !== 'string' || !allowed.includes(check as Check))) {
    throw new Error('Model response contains unsupported checklist IDs');
  }
  return result as Check[];
}

export function ollamaProvider(model: string, transport: typeof fetch = fetch): AssistantProvider {
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,100}$/.test(model)) throw new Error('Invalid local model name');
  return {
    name: 'ollama-local',
    async prioritize(input) {
      const response = await transport('http://127.0.0.1:11434/api/chat', {
        method: 'POST', redirect: 'error', signal: AbortSignal.timeout(30_000),
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          model, stream: false, format: 'json', options: { num_predict: 160, temperature: 0 },
          messages: [
            { role: 'system', content: 'Prioritize the supplied checklist for the given algorithm and purpose. Return a JSON object with an order array of supplied IDs only. Do not invent steps.' },
            { role: 'user', content: JSON.stringify(input) },
          ],
        }),
      });
      if (!response.ok || !response.body) throw new Error('Local model returned an unsuccessful response');
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let raw = '';
      let bytes = 0;
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          bytes += value.byteLength;
          if (bytes > 64_000) throw new Error('Local model response exceeds 64 KB');
          raw += decoder.decode(value, { stream: true });
        }
      } finally {
        await reader.cancel();
      }
      const envelope = object(JSON.parse(raw + decoder.decode()));
      const message = object(envelope.message);
      if (typeof message.content !== 'string') throw new Error('Invalid local model response');
      return object(JSON.parse(message.content)).order;
    },
  };
}

export function recordReview(draftValue: unknown, reviewer: string, decision: string, note: string) {
  const draft = object(draftValue);
  if (draft.version !== 1 || draft.kind !== 'migration-assistant-draft' || draft.state !== 'awaiting-review' ||
      typeof object(draft.asset).id !== 'string' || !Array.isArray(draft.checks)) {
    throw new Error('Expected a migration-assistant draft');
  }
  if (!['approve', 'reject'].includes(decision) || !reviewer.trim() || reviewer.length > 128 || !note.trim() || note.length > 4_000) {
    throw new Error('Review requires a reviewer, approve or reject decision, and a note');
  }
  return {
    version: 1, kind: 'migration-assistant-review',
    assetId: object(draft.asset).id,
    draftSha256: createHash('sha256').update(JSON.stringify(draft)).digest('hex'),
    reviewer, decision, note, reviewedAt: new Date().toISOString(),
    verification: 'not-executed',
  };
}

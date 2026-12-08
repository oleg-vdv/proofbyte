import { groupAssets, representative, type Asset } from './migration-inventory.ts';
import { checkPolicy, decisionKey, type readPolicy } from './policy.ts';

function summarize(occurrences: Asset[]) {
  const asset = representative(occurrences);
  return {
    assetId: asset.assetId, algorithm: asset.algorithm, purpose: asset.purpose, library: asset.library,
    mode: asset.mode, keySize: asset.keySize, confidence: asset.confidence, status: asset.status,
    infrastructureContext: asset.assetId.startsWith('infra/') ? asset.context : undefined,
    occurrences: occurrences.length, files: [...new Set(occurrences.map((item) => item.file))].sort(),
  };
}

type Summary = ReturnType<typeof summarize>;

function anchor(asset: Summary) {
  return JSON.stringify([asset.algorithm, asset.purpose, asset.library, asset.mode, asset.files]);
}

export function cryptoDiff(previous: Asset[], current: Asset[], policy?: ReturnType<typeof readPolicy>, today = new Date().toISOString().slice(0, 10)) {
  const before = new Map([...groupAssets(previous)].map(([id, group]) => [id, summarize(group)]));
  const after = new Map([...groupAssets(current)].map(([id, group]) => [id, summarize(group)]));
  const changed: { before: Summary; after: Summary }[] = [];
  const removed = new Map<string, Summary>();
  const added = new Map<string, Summary>();
  for (const [id, asset] of before) {
    const match = after.get(id);
    if (!match) removed.set(id, asset);
    else if (JSON.stringify(asset) !== JSON.stringify(match)) changed.push({ before: asset, after: match });
  }
  for (const [id, asset] of after) if (!before.has(id)) added.set(id, asset);

  // Evidence IDs include key size. Pair unmatched parameter variants only when
  // the algorithm, context and files identify a unique candidate on each side.
  function index(assets: Iterable<Summary>) {
    const grouped = new Map<string, Summary[]>();
    for (const asset of assets) {
      const key = anchor(asset);
      const bucket = grouped.get(key) ?? [];
      bucket.push(asset);
      grouped.set(key, bucket);
    }
    return grouped;
  }
  const newAnchors = index(added.values());
  for (const [key, old] of index(removed.values())) {
    const next = newAnchors.get(key);
    if (old.length !== 1 || next?.length !== 1) continue;
    changed.push({ before: old[0], after: next[0] });
    removed.delete(old[0].assetId);
    added.delete(next[0].assetId);
  }

  const from = policy ? checkPolicy(previous, policy, today).filter((item) => item.status === 'violation') : [];
  const to = policy ? checkPolicy(current, policy, today).filter((item) => item.status === 'violation') : [];
  const fromKeys = new Set(from.map(decisionKey));
  const toKeys = new Set(to.map(decisionKey));
  return {
    version: 1, added: [...added.values()], removed: [...removed.values()], changed,
    progress: {
      previousGroups: before.size, currentGroups: after.size,
      previouslyMarkedMigrated: [...before.values()].filter((item) => item.status === 'Migrated').length,
      currentlyMarkedMigrated: [...after.values()].filter((item) => item.status === 'Migrated').length,
    },
    policy: policy ? {
      name: policy.name, newViolations: to.filter((item) => !fromKeys.has(decisionKey(item))),
      resolvedViolations: from.filter((item) => !toKeys.has(decisionKey(item))),
    } : undefined,
  };
}

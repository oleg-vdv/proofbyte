import { canonical, evidenceRank, groupAssets, isConfirmed, object, representative, type Asset } from './migration-inventory.ts';
import { isQuantumVulnerable } from './quantum-risk.ts';

type Exception = {
  asset_id: string; rule: string; reason: string; owner: string; expires: string;
  compensating_measures: string; approval_history: string[];
};

function date(value: unknown): value is string {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const time = Date.parse(value);
  return Number.isFinite(time) && new Date(time).toISOString().startsWith(value);
}

export function readPolicy(value: unknown) {
  const input = object(object(value).policy ?? value);
  const prohibited = input.prohibited ?? [];
  const exceptions = input.exceptions ?? [];
  const minimum = input.minimum_evidence ?? 'HIGH';
  const unknown = input.unknown_result ?? 'review';
  if (typeof input.name !== 'string' || !input.name ||
      !Array.isArray(prohibited) || !prohibited.every((item) => typeof item === 'string' && item.trim()) ||
      evidenceRank(minimum) < 1 || !['review', 'ignore'].includes(String(unknown)) || !Array.isArray(exceptions)) {
    throw new Error('Invalid policy name, algorithm list, evidence threshold, unknown behavior or exceptions');
  }
  const sshKex = input.prohibited_ssh_kex === undefined ? [] : input.prohibited_ssh_kex;
  if (!Array.isArray(sshKex) || !sshKex.every(name => typeof name === 'string' && /^[a-z0-9][a-z0-9@._+-]{0,127}$/.test(name))) {
    throw new Error('prohibited_ssh_kex requires exact OpenSSH algorithm names');
  }
  const minBits = input.minimum_rsa_bits;
  if (minBits !== undefined && (!Number.isSafeInteger(minBits) || Number(minBits) <= 0)) {
    throw new Error('minimum_rsa_bits must be a positive integer');
  }
  for (const flag of ['require_review_for_quantum_vulnerable', 'fail_on_confirmed_policy_violation', 'require_pqc_tls_kex']) {
    if (input[flag] !== undefined && typeof input[flag] !== 'boolean') throw new Error(`${flag} must be boolean`);
  }
  const entries = exceptions.map((exception) => {
    const item = object(exception);
    for (const field of ['asset_id', 'rule', 'reason', 'owner', 'compensating_measures']) {
      if (typeof item[field] !== 'string' || !item[field].trim()) throw new Error(`Invalid exception ${field}`);
    }
    if (!date(item.expires) || !Array.isArray(item.approval_history) || !item.approval_history.length ||
        !item.approval_history.every((entry) => typeof entry === 'string' && entry.trim())) {
      throw new Error('Exceptions require an expiry date and approval history');
    }
    return item as unknown as Exception;
  });
  return {
    name: input.name,
    prohibited: new Set((prohibited as string[]).map(canonical)),
    minBits: minBits as number | undefined,
    minimumRank: evidenceRank(minimum),
    reviewUnknown: unknown === 'review',
    requirePqcTlsKex: input.require_pqc_tls_kex === true,
    prohibitedSshKex: new Set<string>(sshKex),
    quantumReview: input.require_review_for_quantum_vulnerable === true,
    gate: input.fail_on_confirmed_policy_violation === true,
    exceptions: entries,
  };
}

export interface Decision {
  assetId: string;
  algorithm: string;
  rule: string;
  reason: string;
  status: 'violation' | 'review' | 'excepted';
  evidence: Asset;
  exception?: Exception;
}

export function checkPolicy(assets: Asset[], policy: ReturnType<typeof readPolicy>, today: string) {
  if (!date(today)) throw new Error('Invalid policy date');
  const decisions: Decision[] = [];
  for (const [, occurrences] of groupAssets(assets.filter((asset) => !['False positive', 'Migrated'].includes(asset.status)))) {
    const asset = representative(occurrences);
    const algorithm = canonical(asset.algorithm);
    const add = (rule: string, reason: string, violation: boolean, evidence = asset) => {
      const confirmed = isConfirmed(evidence) && evidenceRank(evidence.confidence) >= policy.minimumRank;
      const decision: Decision = {
        assetId: evidence.assetId, algorithm: evidence.algorithm, rule, reason, evidence,
        status: confirmed && violation ? 'violation' : 'review',
      };
      const exception = policy.exceptions.find((item) =>
        item.asset_id === asset.assetId && item.rule === rule && today <= item.expires);
      if (exception) { decision.status = 'excepted'; decision.exception = exception; }
      decisions.push(decision);
    };

    if (policy.requirePqcTlsKex) {
      const observations = occurrences.filter(item => item.mode === 'TLS' && item.ruleId === 'tls-kex' &&
        item.source === 'runtime_observation' && item.locationKind === 'endpoint');
      // One endpoint can have several handshakes. A compliant observation cannot
      // dismiss a classical exchange observed on the same endpoint.
      const classical = observations.find(item => item.status === 'Runtime observed' &&
        evidenceRank(item.confidence) >= policy.minimumRank && ['X25519', 'ECDH', 'DH'].includes(item.algorithm));
      const unresolved = observations.find(item => item.status !== 'Runtime observed' ||
        evidenceRank(item.confidence) < policy.minimumRank || !['Hybrid', 'ML-KEM', 'X25519', 'ECDH', 'DH'].includes(item.algorithm));
      if (classical) add('tls-pqc-kex', 'Validated TLS handshake negotiated classical key exchange', true, classical);
      else if (unresolved && policy.reviewUnknown) add('tls-pqc-kex', 'TLS key exchange needs validated runtime evidence', false, unresolved);
    }
    if (policy.prohibitedSshKex.size) {
      const configured = occurrences.find(item => {
        if (item.mode !== 'SSH' || item.ruleId !== 'ssh-config-option' || item.source !== 'configuration') return false;
        const [role, operation, name] = item.context.split(' / ');
        return role === 'key-exchange' && ['replace', 'append', 'prepend'].includes(operation) && policy.prohibitedSshKex.has(name);
      });
      if (configured) add('ssh-prohibited-kex', 'SSH configuration lists a prohibited key exchange; verify session negotiation', false, configured);
    }
    if (policy.prohibited.has(algorithm)) add('prohibited-algorithm', 'Algorithm matches the prohibited list', true);
    if (policy.minBits && /^RSA(?:$|[- (])/.test(algorithm)) {
      if (typeof asset.keySize === 'number' && asset.keySize < policy.minBits) {
        add('minimum-rsa-bits', `Observed ${asset.keySize} bits below policy minimum ${policy.minBits}`, true);
      } else if (asset.keySize === 'UNKNOWN' && policy.reviewUnknown) {
        add('minimum-rsa-bits', 'RSA key size needs verification', false);
      }
    }
    if (policy.quantumReview && isQuantumVulnerable(algorithm)) {
      add('quantum-review', 'Review classical public-key cryptography for migration', false);
    }
    if (algorithm === 'LEGACY TLS PROTOCOL') {
      const versions = [...new Set(occurrences.filter((item) => item.source === 'configuration' && item.context !== 'UNKNOWN')
        .flatMap((item) => item.context.split(',').map(canonical)))];
      const prohibited = versions.filter((version) => policy.prohibited.has(version));
      if (prohibited.length) add('prohibited-tls-configuration', `Configuration lists ${prohibited.join(', ')}; verify runtime policy`, false);
      else if (!versions.length && policy.reviewUnknown && [...policy.prohibited].some((value) => value.startsWith('TLS-'))) {
        add('unknown-observation', 'Validate unresolved protocol version', false);
      }
    }
    if (policy.reviewUnknown && algorithm === 'UNKNOWN') {
      add('unknown-observation', 'Validate unresolved algorithm', false);
    }
  }
  return decisions;
}

export const decisionKey = ({ assetId, rule }: Pick<Decision, 'assetId' | 'rule'>) => JSON.stringify([assetId, rule]);

export function policyReport(assets: Asset[], policy: ReturnType<typeof readPolicy>, today: string, baseline?: Asset[]) {
  const known = new Set(baseline ? checkPolicy(baseline, policy, today).filter((item) => item.status === 'violation').map(decisionKey) : []);
  const decisions = checkPolicy(assets, policy, today);
  const expired = new Set(policy.exceptions.filter((item) => today > item.expires)
    .map((item) => decisionKey({ assetId: item.asset_id, rule: item.rule })));
  const newViolations = decisions.filter((item) => item.status === 'violation' &&
    (!known.has(decisionKey(item)) || expired.has(decisionKey(item))));
  return { version: 1, policy: policy.name, date: today, decisions, newViolations, gateFailed: policy.gate && newViolations.length > 0 };
}

export function policySarif(decisions: Decision[]) {
  const applicable = decisions.filter((item) => item.status !== 'excepted');
  return {
    version: '2.1.0',
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    runs: [{
      tool: { driver: { name: 'pqc-radar policy', rules: [...new Set(applicable.map((item) => item.rule))].map((id) => ({ id })) } },
      results: applicable.map((item) => ({
        ruleId: item.rule, level: item.status === 'violation' ? 'error' : 'note',
        message: { text: item.reason },
        locations: [item.evidence.locationKind === 'endpoint'
          ? { logicalLocations: [{ fullyQualifiedName: item.evidence.file, kind: 'endpoint' }] }
          : { physicalLocation: {
            artifactLocation: { uri: item.evidence.file.split('/').map(encodeURIComponent).join('/') },
            ...(item.evidence.line === null ? {} : { region: { startLine: item.evidence.line } }),
          } }],
        properties: { assetId: item.assetId, policyStatus: item.status },
      })),
    }],
  };
}

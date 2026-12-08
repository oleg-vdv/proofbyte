import { canonical, evidenceRank, isConfirmed, object, type Asset } from './migration-inventory.ts';

const quantum = new Set(['RSA', 'RSA-PSS', 'RSA-OAEP', 'RSA (SIGNATURE)', 'ECC', 'ECC (ECDSA/ECDH)',
  'ECDSA', 'ECDH', 'ED25519', 'X25519', 'DSA', 'DH', 'DIFFIE-HELLMAN']);
export const isQuantumVulnerable = (algorithm: string) => quantum.has(canonical(algorithm));

const defaults = {
  primitive: 20, timePressure: 25, criticality: 15, internet: 10,
  longLivedSignature: 10, upgradeDifficulty: 8, vendorConstraint: 6, noAlternative: 6,
};

export interface BusinessContext {
  confidentialityYears?: number;
  migrationYears?: number;
  criticality?: number;
  internetFacing?: boolean;
  longLivedSignature?: boolean;
  difficultUpgrade?: boolean;
  vendorConstraint?: boolean;
  alternativeAvailable?: boolean;
  owner?: string;
  due?: string;
}

const booleans = ['internetFacing', 'longLivedSignature', 'difficultUpgrade', 'vendorConstraint', 'alternativeAvailable'] as const;
const numbers = ['confidentialityYears', 'migrationYears', 'criticality'] as const;

export function riskSettings(value: unknown = {}) {
  const input = object(value);
  const supplied = input.weights === undefined ? {} : object(input.weights);
  const weights = { ...defaults };
  for (const key of Object.keys(supplied)) {
    const weight = supplied[key];
    if (!Object.hasOwn(defaults, key) || typeof weight !== 'number' || !Number.isFinite(weight) || weight < 0 || weight > 100) {
      throw new Error(`Invalid risk weight: ${key}`);
    }
    weights[key as keyof typeof defaults] = weight;
  }
  if (!Object.values(weights).some(Boolean)) throw new Error('At least one risk weight must be positive');
  const contexts = new Map<string, BusinessContext>();
  for (const [id, value] of Object.entries(input.assets === undefined ? {} : object(input.assets))) {
    const context = object(value);
    for (const field of booleans) {
      if (context[field] !== undefined && typeof context[field] !== 'boolean') throw new Error(`Invalid ${field} for ${id}`);
    }
    for (const field of numbers) {
      const limit = field === 'criticality' ? 5 : 100;
      const num = context[field];
      if (num !== undefined && (typeof num !== 'number' || !Number.isFinite(num) || num < 0 || num > limit)) {
        throw new Error(`Invalid ${field} for ${id}`);
      }
    }
    for (const field of ['owner', 'due'] as const) {
      if (context[field] !== undefined && (typeof context[field] !== 'string' || !context[field])) {
        throw new Error(`Invalid ${field} for ${id}`);
      }
    }
    contexts.set(id, context);
  }
  return { weights, contexts };
}

export function assessRisk(asset: Asset, settings: ReturnType<typeof riskSettings>, horizonYears: number) {
  if (!Number.isFinite(horizonYears) || horizonYears <= 0 || horizonYears > 100) throw new Error('Horizon must be greater than 0 and at most 100 years');
  const context = settings.contexts.get(asset.assetId) ?? {};
  const vulnerable = isQuantumVulnerable(asset.algorithm);
  if (!vulnerable || !(isConfirmed(asset) && evidenceRank(asset.confidence) >= 2)) {
    return {
      horizonYears, classification: 'UNKNOWN', score: 'UNKNOWN', priority: 'UNKNOWN',
      rationale: !vulnerable ? 'No applicable classical public-key threat model for this observation' :
        'Evidence requires confirmation before scoring',
    };
  }
  const confidentiality = context.confidentialityYears;
  const migration = context.migrationYears;
  const signing = asset.purpose === 'signature';
  const establishment = asset.purpose === 'key-agreement' || asset.purpose === 'key-establishment' ||
    asset.purpose === 'public-key-encryption';
  const hndl = !establishment || confidentiality === undefined || migration === undefined
    ? 'UNKNOWN' : confidentiality + migration > horizonYears;
  const factors = {
    primitive: 1, timePressure: signing ? 0 : hndl === 'UNKNOWN' ? undefined : Number(hndl),
    criticality: context.criticality === undefined ? undefined : context.criticality / 5,
    internet: factor(context.internetFacing),
    longLivedSignature: signing ? factor(context.longLivedSignature) : establishment ? 0 : undefined,
    upgradeDifficulty: factor(context.difficultUpgrade), vendorConstraint: factor(context.vendorConstraint),
    noAlternative: context.alternativeAvailable === undefined ? undefined : Number(!context.alternativeAvailable),
  };
  const contributions = Object.entries(settings.weights).map(([name, weight]) => {
    const factor = factors[name as keyof typeof factors];
    return { name, weight, value: factor ?? 'UNKNOWN', points: (factor ?? 0) * weight };
  });
  const max = contributions.reduce((sum, item) => sum + item.weight, 0);
  const score = Math.round(100 * contributions.reduce((sum, item) => sum + item.points, 0) / max);
  const missing = contributions.filter((item) => item.weight > 0 && item.value === 'UNKNOWN').map((item) => item.name);
  return {
    horizonYears, classification: missing.length ? 'preliminary' : 'assessed', score,
    priority: 'P' + (4 - Math.min(4, Math.floor(score / 20))),
    hndl, confidentialityYears: confidentiality ?? 'UNKNOWN', migrationYears: migration ?? 'UNKNOWN',
    missing, contributions,
  };
}

function factor(value: boolean | undefined) {
  return value === undefined ? undefined : Number(value);
}

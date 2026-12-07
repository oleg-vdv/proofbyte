import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { cryptoDiff } from '../dist/crypto-diff.js';
import { evidence } from '../dist/evidence.js';
import { policyReport, readPolicy } from '../dist/policy.js';
import { assessRisk, riskSettings } from '../dist/quantum-risk.js';

const rsa = evidence({
  algorithm: 'RSA', primitive: 'key-agreement', purpose: 'key-agreement', ruleId: 'test-rsa',
  file: 'src/app.ts', line: 3, language: 'TypeScript', library: 'node:crypto',
  keySize: 1024, confidence: 'HIGH', status: 'Statically verified',
});
const strong = evidence({ ...rsa, keySize: 3072 });

test('quantum scenarios use the confidentiality plus migration horizon and disclose missing data', () => {
  const settings = riskSettings({ assets: { [rsa.assetId]: {
    confidentialityYears: 7, migrationYears: 3, criticality: 5, internetFacing: true,
    difficultUpgrade: true, vendorConstraint: true, alternativeAvailable: false,
  } } });
  const near = assessRisk(rsa, settings, 5);
  const boundary = assessRisk(rsa, settings, 10);
  assert.equal(near.hndl, true);
  assert.equal(boundary.hndl, false);
  assert.equal(near.classification, 'assessed');
  assert.equal(near.priority, 'P0');
  assert.equal(Number(near.score) - Number(boundary.score), 25);
  assert.equal(assessRisk(rsa, riskSettings(), 5).classification, 'preliminary');
  assert.equal(assessRisk({ ...rsa, status: 'Candidate' }, settings, 5).score, 'UNKNOWN');
});

test('policy gate blocks confirmed new violations and expired exceptions', () => {
  const exception = {
    asset_id: rsa.assetId, rule: 'minimum-rsa-bits', reason: 'Synthetic test', owner: 'team',
    expires: '2026-12-07', compensating_measures: 'Rotate the key', approval_history: ['Reviewed by team'],
  };
  const configuration = { name: 'test', minimum_rsa_bits: 2048, fail_on_confirmed_policy_violation: true };
  const plain = readPolicy(configuration);
  const withException = readPolicy({ ...configuration, exceptions: [exception] });
  assert.equal(policyReport([rsa], plain, '2026-12-07').gateFailed, true);
  assert.equal(policyReport([rsa], plain, '2026-12-07', [rsa]).gateFailed, false);
  assert.equal(policyReport([rsa], withException, '2026-12-07').decisions[0].status, 'excepted');
  assert.equal(policyReport([rsa], withException, '2026-12-08', [rsa]).gateFailed, true);
  const candidate = policyReport([{ ...rsa, status: 'Candidate', confidence: 'LOW' }], plain, '2026-12-07');
  assert.equal(candidate.decisions[0].status, 'review');
  assert.equal(candidate.gateFailed, false);
});

test('explicitly configured TLS versions produce review decisions without gating on runtime assumptions', () => {
  const policy = readPolicy({ name: 'test', prohibited: ['TLS-1.0'], fail_on_confirmed_policy_violation: true });
  const configuration = evidence({ ...rsa, algorithm: 'Legacy TLS protocol', source: 'configuration',
    confidence: 'MEDIUM', status: 'Candidate', context: 'tlsv1,tlsv1.1' });
  const result = policyReport([configuration], policy, '2026-12-07');
  assert.equal(result.decisions[0].status, 'review');
  assert.match(result.decisions[0].reason, /TLS-1\.0/);
  assert.equal(result.gateFailed, false);
});

test('diff ignores line movement and pairs unambiguous parameter changes', () => {
  assert.deepEqual(cryptoDiff([rsa], [{ ...rsa, line: 99 }]).changed, []);
  const changed = cryptoDiff([rsa], [strong], readPolicy({ name: 'test', minimum_rsa_bits: 2048 }));
  assert.equal(changed.added.length, 0);
  assert.equal(changed.removed.length, 0);
  assert.equal(changed.changed[0].before.keySize, 1024);
  assert.equal(changed.changed[0].after.keySize, 3072);
  assert.equal(changed.policy?.resolvedViolations.length, 1);
});

test('CLI consumes real scan evidence and exports plan, diff and gated policy', (t) => {
  const root = mkdtempSync(join(tmpdir(), 'proofbyte-management-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const cli = fileURLToPath(new URL('../dist/index.js', import.meta.url));
  const run = (...args: string[]) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' });
  const file = (name: string) => join(root, name);
  const source = "import {generateKeyPairSync as pair} from 'node:crypto'; pair('rsa', {modulusLength: 1024});";
  writeFileSync(file('app.ts'), source);
  assert.equal(run('scan', file('app.ts'), '--mode', 'deep', '--evidence', file('evidence.json')).status, 0);
  assert.equal(run('plan', file('evidence.json'), '--output', file('plan.json'), '--report', file('report.md'),
    '--csv', file('plan.csv'), '--horizon', '5,12').status, 0);
  const plan = JSON.parse(readFileSync(file('plan.json'), 'utf8'));
  assert.equal(plan.cards.length, 1);
  assert.deepEqual(plan.horizons, [5, 12]);
  assert.match(plan.cards[0].alternative, /Verify the operation/);
  assert.match(readFileSync(file('report.md'), 'utf8'), /Rollback/);
  assert.match(readFileSync(file('plan.csv'), 'utf8'), /horizon_years/);
  writeFileSync(file('policy.yaml'), 'policy:\n  name: test\n  minimum_rsa_bits: 2048\n  fail_on_confirmed_policy_violation: true\n');
  assert.equal(run('policy', file('evidence.json'), '--policy', file('policy.yaml'), '--sarif', file('policy.sarif')).status, 1);
  assert.equal(JSON.parse(readFileSync(file('policy.sarif'), 'utf8')).runs[0].results[0].level, 'error');
  const diff = run('diff', file('evidence.json'), file('evidence.json'));
  assert.equal(diff.status, 0);
  assert.deepEqual(JSON.parse(diff.stdout).changed, []);
  assert.equal(run('plan', file('evidence.json'), '--horizon', '0').status, 2);
});

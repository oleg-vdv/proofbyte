import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { cryptoDiff } from '../dist/crypto-diff.js';
import { readInventory } from '../dist/migration-inventory.js';
import { migrationPlan } from '../dist/migration-plan.js';
import { policyReport, policySarif, readPolicy } from '../dist/policy.js';
import { riskSettings } from '../dist/quantum-risk.js';
import { unifyInventory } from '../dist/unified-inventory.js';

const report = (records: object[]) => ({ records, diagnostics: [], inspectedFiles: 1 });
const certificate = {
  file: 'leaf.pem', fingerprint256: Array(32).fill('AB').join(':'),
  publicKeyAlgorithm: 'ec', publicKeyBits: 256, signatureAlgorithmOid: '1.2.840.113549.1.1.11',
};
const endpoint = {
  host: 'demo.example.invalid', port: 443, ok: true, status: 'legacy_protocol_observed',
  protocol: 'TLSv1.1', keyExchange: { name: 'X25519' },
  validation: { trusted: true, hostname: true, diagnostic: false },
};

test('normalizes source provenance, endpoint location and distinct certificate key/signature evidence', () => {
  const inventory = unifyInventory({ pki: report([certificate]), tls: [endpoint] });
  const assets = readInventory(inventory);
  assert.deepEqual(assets.map((item) => [item.algorithm, item.keySize, item.line, item.status]), [
    ['ECC', 256, null, 'Statically verified'], ['RSA', 'UNKNOWN', null, 'Statically verified'],
    ['X25519', 'UNKNOWN', null, 'Runtime observed'], ['TLS-1.1', 'UNKNOWN', null, 'Runtime observed'],
  ]);
  const policy = readPolicy({ name: 'example', prohibited: ['TLS-1.1'], fail_on_confirmed_policy_violation: true });
  const result = policyReport(assets, policy, '2026-12-08');
  assert.equal(result.gateFailed, true);
  const sarif = policySarif(result.decisions);
  assert.deepEqual(sarif.runs[0].results[0].locations, [{
    logicalLocations: [{ fullyQualifiedName: 'demo.example.invalid:443', kind: 'endpoint' }],
  }]);
  assert.equal(cryptoDiff(assets, readInventory(unifyInventory({ pki: report([certificate]), tls: [{ ...endpoint, protocol: 'TLSv1.2' }] }))).changed.length, 1);
});

test('keeps diagnostic TLS, SSH config removals and dependencies out of confirmed evidence', () => {
  const inventory = unifyInventory({
    tls: [{ ...endpoint, validation: { trusted: false, hostname: true, diagnostic: true } }],
    ssh: report([{ file: 'ssh_config', line: 5, role: 'key-exchange', source: 'configuration',
      algorithm: 'curve25519-sha256', operation: 'remove' }]),
    deps: report([{ file: 'requirements.txt', ecosystem: 'pypi', name: 'cryptography',
      version: '45.0.0', relation: 'direct', source: 'dependency' }]),
  });
  const assets = readInventory(inventory);
  const plan = migrationPlan(assets, riskSettings(), [10]);
  assert.deepEqual(plan.cards, []);
  assert.equal(plan.review.length, 4);
  assert.equal(plan.review.find((row) => row.source === 'dependency')?.library, 'cryptography');
  assert.equal(policyReport(assets, readPolicy({ name: 'test', prohibited: ['TLS-1.1'], fail_on_confirmed_policy_violation: true }), '2026-12-08').gateFailed, false);
  assert.throws(() => unifyInventory({ pki: report([{ ...certificate, fingerprint256: 'invalid' }]) }), /pki record 1/);
});

test('CLI uses actual scan-deps and scan-ssh JSON outputs in a unified plan', (t) => {
  const root = mkdtempSync(join(tmpdir(), 'proofbyte-unified-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const cli = fileURLToPath(new URL('../dist/index.js', import.meta.url));
  const file = (name: string) => join(root, name);
  const run = (...args: string[]) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' });
  writeFileSync(file('requirements.txt'), 'cryptography==45.0.0\n');
  writeFileSync(file('ssh_config'), 'KexAlgorithms +mlkem768x25519-sha256\n');
  assert.equal(run('scan-deps', file('requirements.txt'), '--json', file('deps.json')).status, 0);
  assert.equal(run('scan-ssh', file('ssh_config'), '--json', file('ssh.json')).status, 0);
  assert.equal(run('inventory', '--deps', file('deps.json'), '--ssh', file('ssh.json'), '--output', file('unified.json')).status, 0);
  const unified = JSON.parse(readFileSync(file('unified.json'), 'utf8'));
  assert.equal(unified.uniqueAssets, 2);
  const result = run('plan', file('unified.json'));
  assert.equal(result.status, 0);
  assert.equal(JSON.parse(result.stdout).review.length, 2);
  assert.equal(run('plan', file('unified.json'), '--report', file('plan.md')).status, 0);
  assert.match(readFileSync(file('plan.md'), 'utf8'), /cryptography/);
  assert.equal(run('inventory', '--ssh', file('ssh.json'), '--output', file('unified.json')).status, 2);
});

test('protocol policy distinguishes repeated TLS handshakes, unresolved observations and SSH settings', () => {
  const policy = readPolicy({ name: 'transport', require_pqc_tls_kex: true,
    prohibited_ssh_kex: ['curve25519-sha256'], fail_on_confirmed_policy_violation: true });
  const checked = { ...endpoint, status: 'classical_observed', protocol: 'TLSv1.3' };
  const hybrid = { ...checked, status: 'hybrid_observed', keyExchange: { name: 'X25519MLKEM768' } };
  const failed = { ...checked, ok: false, status: 'connection_failed' };
  const config = { file: 'ssh.conf', line: 1, role: 'key-exchange', source: 'configuration', algorithm: 'curve25519-sha256' };
  const observations = (tls: object[], operation = 'remove') => readInventory(unifyInventory({
    tls, ssh: report([{ ...config, operation }]),
  }));
  const run = (tls: object[], operation?: string) => policyReport(observations(tls, operation), policy, '2026-12-08');
  assert.equal(run([hybrid]).decisions.length, 0);
  for (const sequence of [[hybrid, checked], [checked, hybrid]]) {
    const result = run(sequence, 'append');
    assert.deepEqual(result.decisions.map(row => [row.rule, row.status]).sort(),
      [['ssh-prohibited-kex', 'review'], ['tls-pqc-kex', 'violation']]);
    assert.equal(result.newViolations[0].evidence.algorithm, 'X25519');
    assert.equal(result.gateFailed, true);
  }
  assert.equal(run([failed, hybrid]).decisions.find(row => row.rule === 'tls-pqc-kex')?.status, 'review');
  assert.equal(run([{ ...checked, validation: { trusted: false, hostname: false } }]).gateFailed, false);
  assert.equal(policyReport(observations([checked]), policy, '2026-12-08', observations([checked])).gateFailed, false);
  assert.throws(() => readPolicy({ name: 'bad', prohibited_ssh_kex: ['*'] }), /exact OpenSSH/);
  assert.throws(() => readPolicy({ name: 'bad', require_pqc_tls_kex: 'true' }), /boolean/);
});

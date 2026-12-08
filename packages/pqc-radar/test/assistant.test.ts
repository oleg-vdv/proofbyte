import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { draftMigration, ollamaProvider, recordReview } from '../dist/assistant.js';
import { evidence } from '../dist/evidence.js';

const digest = evidence({
  algorithm: 'MD5', primitive: 'hash', purpose: 'hash', ruleId: 'md5', file: 'synthetic-project/app.ts', line: 7,
  language: 'TypeScript', library: 'node:crypto', context: 'createHash', source: 'resolved_symbol',
  status: 'Statically verified', confidence: 'HIGH',
});

test('confirmed evidence creates a scoped digest example with pending verification', async () => {
  const draft = await draftMigration([digest], digest.assetId);
  assert.equal(draft.state, 'awaiting-review');
  assert.equal(draft.proposal.kind, 'code-example');
  assert.match(draft.proposal.after!, /sha256/);
  assert.ok(draft.sources.some((url) => url.includes('/180/')));
  assert.ok(draft.checks.every((check) => check.status === 'pending'));
  const review = recordReview(draft, 'reviewer', 'approve', 'Approved the proposed compatibility investigation');
  assert.equal(review.verification, 'not-executed');
  assert.match(review.draftSha256, /^[a-f0-9]{64}$/);
  assert.notEqual(review.draftSha256, recordReview({ ...draft, recommendation: 'Changed' }, 'reviewer', 'approve', 'Reviewed').draftSha256);
  await assert.rejects(draftMigration([{ ...digest, status: 'Candidate' }], digest.assetId), /confirmed asset/);

  const rsa = evidence({ ...digest, algorithm: 'RSA', purpose: 'UNKNOWN' });
  const rsaDraft = await draftMigration([rsa], rsa.assetId);
  assert.equal(rsaDraft.proposal.kind, 'design-review');
  assert.match(rsaDraft.recommendation, /Verify the operation/);
});

test('local provider receives only allowlisted labels and cannot remove checks or add instructions', async () => {
  const transport: typeof fetch = async (url, options) => {
    assert.equal(url, 'http://127.0.0.1:11434/api/chat');
    assert.equal(options?.redirect, 'error');
    const payload = JSON.parse(String(options?.body));
    const metadata = JSON.parse(payload.messages[1].content);
    assert.deepEqual(Object.keys(metadata), ['algorithm', 'purpose', 'checks']);
    assert.equal(metadata.algorithm, 'MD5');
    assert.ok(!String(options?.body).includes('synthetic-project'));
    return Response.json({ message: { content: JSON.stringify({ order: ['digest-compatibility'] }) } });
  };
  const result = await draftMigration([digest], digest.assetId, ollamaProvider('local-model', transport));
  assert.equal(result.checks[0].id, 'digest-compatibility');
  assert.equal(result.checks.length, 7);
  await assert.rejects(draftMigration([digest], digest.assetId, {
    name: 'test-provider', prioritize: async () => ['arbitrary-action'],
  }), /unsupported checklist/);
});

test('CLI scans, drafts and records review without rewriting source or previous artifacts', (t) => {
  const root = mkdtempSync(join(tmpdir(), 'proofbyte-assistant-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const file = (name: string) => join(root, name);
  const cli = fileURLToPath(new URL('../dist/index.js', import.meta.url));
  const run = (...args: string[]) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' });
  const input = "import { createHash } from 'node:crypto'; createHash('md5');";
  writeFileSync(file('app.ts'), input);
  assert.equal(run('scan', file('app.ts'), '--mode', 'deep', '--evidence', file('inventory.json')).status, 0);
  const id = JSON.parse(readFileSync(file('inventory.json'), 'utf8')).occurrences[0].assetId;
  assert.equal(run('assist', file('inventory.json'), '--asset', id, '--output', file('draft.json')).status, 0);
  assert.equal(run('assist', file('inventory.json'), '--asset', id, '--output', file('draft.json')).status, 2);
  assert.equal(run('assist-review', file('draft.json'), '--reviewer', 'reviewer', '--decision', 'reject',
    '--note', 'Consumer needs the historical digest', '--output', file('review.json')).status, 0);
  assert.equal(JSON.parse(readFileSync(file('review.json'), 'utf8')).decision, 'reject');
  assert.equal(readFileSync(file('app.ts'), 'utf8'), input);
});

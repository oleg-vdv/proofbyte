import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const model = process.argv[2];
if (!model || process.argv.length !== 3) throw new Error('Usage: node scripts/check-ollama-assistant.mjs <installed-model>');

const exec = promisify(execFile);
const cli = fileURLToPath(new URL('../packages/pqc-radar/dist/index.js', import.meta.url));
const workspace = mkdtempSync(join(tmpdir(), 'proofbyte-ollama-smoke-'));
const path = (name) => join(workspace, name);
const read = (name) => JSON.parse(readFileSync(path(name), 'utf8'));
const run = (...args) => exec(process.execPath, [cli, ...args], { timeout: 45_000 });
async function local(pathname) {
  const result = await fetch('http://127.0.0.1:11434' + pathname, {
    signal: AbortSignal.timeout(5_000), redirect: 'error',
  });
  if (!result.ok) throw new Error(`Ollama ${pathname} returned HTTP ${result.status}`);
  return result.json();
}

try {
  const [server, tags] = await Promise.all([local('/api/version'), local('/api/tags')]);
  const installed = tags.models.find(({ name }) => name === model || name === model + ':latest');
  assert.ok(installed, 'Requested model is not installed on this local server');
  const source = "import { createHash } from 'node:crypto'; createHash('md5');\n";
  writeFileSync(path('sample.ts'), source);
  await run('scan', path('sample.ts'), '--mode', 'deep', '--evidence', path('inventory.json'));
  const [{ assetId }] = read('inventory.json').occurrences;
  await run('assist', path('inventory.json'), '--asset', assetId, '--output', path('offline.json'));
  const start = performance.now();
  await run('assist', path('inventory.json'), '--asset', assetId, '--ollama-model', model, '--output', path('local.json'));
  const elapsedMs = Math.round(performance.now() - start);
  const offline = read('offline.json');
  const draft = read('local.json');
  assert.equal(draft.provider, 'ollama-local');
  assert.equal(draft.state, 'awaiting-review');
  for (const field of ['proposal', 'recommendation', 'rationale', 'compatibility', 'rollback']) {
    assert.deepEqual(draft[field], offline[field]);
  }
  assert.deepEqual(draft.sources, offline.sources);
  assert.deepEqual(draft.evidence, offline.evidence);
  assert.deepEqual(draft.checks.map(({ id }) => id).sort(), offline.checks.map(({ id }) => id).sort());
  assert.ok(draft.checks.every(({ status }) => status === 'pending'));
  await run('assist-review', path('local.json'), '--reviewer', 'acceptance-fixture', '--decision', 'reject',
    '--note', 'Synthetic acceptance test; no migration was performed.', '--output', path('review.json'));
  assert.equal(read('review.json').verification, 'not-executed');
  assert.equal(readFileSync(path('sample.ts'), 'utf8'), source);
  console.log(JSON.stringify({
    ollama: server.version, model: installed.name, digest: installed.digest, elapsedMs,
    offlineOrder: offline.checks.map(({ id }) => id), modelOrder: draft.checks.map(({ id }) => id),
    pendingChecks: draft.checks.length, sourceUnchanged: true,
  }, null, 2));
} finally {
  rmSync(workspace, { recursive: true, force: true });
}

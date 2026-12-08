import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { hashToken } from '../credentials.mjs';
import { dashboard } from '../server.mjs';

test('dashboard authentication, roles, tenant isolation and persistent audit', async (t) => {
  const folder = mkdtempSync(join(tmpdir(), 'proofbyte-dashboard-'));
  const credentials = join(folder, 'users.json');
  const database = join(folder, 'data.sqlite');
  const accounts = [
    { id: 'owner-a', tenant: 'alpha', role: 'admin' }, { id: 'analyst-a', tenant: 'alpha', role: 'analyst' },
    { id: 'viewer-a', tenant: 'alpha', role: 'viewer' }, { id: 'owner-b', tenant: 'beta', role: 'admin' },
  ];
  const tokens = accounts.map(() => randomBytes(32).toString('base64url'));
  writeFileSync(credentials, JSON.stringify(accounts.map((user, i) => ({ ...user, digest: hashToken(tokens[i]) }))));
  let server;
  async function start() {
    server = dashboard({ database, credentials });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
  }
  t.after(async () => {
    if (server?.listening) await new Promise((done) => server.close(done));
    rmSync(folder, { recursive: true, force: true });
  });
  function request(route, actor, document, type = 'application/json') {
    const headers = {};
    if (actor !== undefined) headers.authorization = 'Bearer ' + tokens[actor];
    if (document !== undefined) headers['content-type'] = type;
    return fetch(`http://127.0.0.1:${server.address().port}${route}`, {
      headers, method: document === undefined ? 'GET' : 'POST',
      body: document === undefined ? undefined : JSON.stringify(document),
    });
  }

  await start();
  const publicPage = await request('/');
  assert.equal(publicPage.status, 200);
  assert.match(publicPage.headers.get('content-security-policy'), /frame-ancestors 'none'/);
  assert.equal((await request('/api/projects')).status, 401);
  assert.equal((await request('/api/projects', 1, { name: 'bad' })).status, 403);
  const create = await request('/api/projects', 0, { name: 'Alpha test', demo: true });
  assert.equal(create.status, 201);
  const project = await create.json();
  assert.equal(project.demo, 1);
  assert.deepEqual(await (await request('/api/projects', 3)).json(), []);
  const base = '/api/projects/' + project.id;
  assert.equal((await request(base + '/inventory', 3)).status, 404);
  assert.equal((await request(base + '/inventory', 3, {})).status, 404);
  assert.equal((await request(base + '/inventory/history', 3)).status, 404);
  assert.equal((await request(base + '/overview', 3)).status, 404);
  assert.equal((await request(base + '/inventory', 2, {})).status, 403);
  assert.equal((await request('/api/audit', 1)).status, 403);
  assert.deepEqual(await (await request('/api/audit', 3)).json(), []);
  assert.equal((await request(base + '/inventory', 1, {}, 'text/plain')).status, 415);
  assert.equal((await request(base + '/inventory', 1, { records: [] })).status, 400);
  const original = await (await request(base + '/inventory', 2)).json();
  assert.equal(original.document.occurrences.length, 3);
  const updated = await request(base + '/inventory', 1, {
    version: 1, occurrences: [{ assetId: 'synthetic', algorithm: 'RSA', status: 'Candidate' }],
  });
  assert.equal(updated.status, 201);
  const history = await (await request(base + '/inventory/history', 2)).json();
  assert.equal(history.length, 2);
  assert.equal((await (await request(base + '/inventory?snapshot=' + original.id, 2)).json()).document.occurrences.length, 3);
  assert.equal((await request(base + '/inventory?snapshot=invalid', 2)).status, 400);
  const summary = await (await request(base + '/overview', 2)).json();
  assert.equal(summary.uniqueAssets, 1);
  assert.equal(summary.candidates, 1);
  const threats = await (await request('/api/threats', 2)).json();
  assert.ok(threats.entries.length >= 5);
  await new Promise((done) => server.close(done));
  await start();
  const after = await (await request(base + '/inventory', 2)).json();
  assert.equal(after.document.occurrences[0].assetId, 'synthetic');
  const log = await (await request('/api/audit', 0)).json();
  assert.deepEqual(log.map(({ action, actor }) => [action, actor]),
    [['snapshot.imported', 'analyst-a'], ['project.created', 'owner-a']]);
});

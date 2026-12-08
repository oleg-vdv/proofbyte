import { createServer } from 'node:http';
import { readFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { authenticate, loadCredentials } from './credentials.mjs';
import { openStore, sections } from './store.mjs';

const publicFiles = new Map([
  ['/', ['index.html', 'text/html; charset=utf-8']],
  ['/app.js', ['app.js', 'text/javascript; charset=utf-8']],
  ['/style.css', ['style.css', 'text/css; charset=utf-8']],
]);
const protections = {
  'Cache-Control': 'no-store',
  'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
};
const runtime = new Set(['Statically verified', 'Runtime observed', 'Manually verified']);
const sourceFile = new URL('./threats.json', import.meta.url);
const MAX_BODY = 4 * 1024 * 1024;
const sample = {
  version: 1, occurrences: [
    { assetId: 'sample-rsa', algorithm: 'RSA', purpose: 'signature', file: 'example/sign.ts', line: 14, status: 'Statically verified', confidence: 'HIGH' },
    { assetId: 'sample-x25519', algorithm: 'X25519', purpose: 'key-agreement', file: 'example/tls.conf', line: 8, status: 'Candidate', confidence: 'LOW' },
    { assetId: 'sample-sha2', algorithm: 'SHA-2', purpose: 'hash', file: 'example/digest.ts', line: 6, status: 'Statically verified', confidence: 'HIGH' },
  ],
};

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function json(response, status, document) {
  response.writeHead(status, { ...protections, 'Content-Type': 'application/json; charset=utf-8' });
  response.end(JSON.stringify(document));
}

async function body(request) {
  if (!/^application\/json(?:\s*;|$)/i.test(request.headers['content-type'] ?? '')) {
    throw new HttpError(415, 'Send application/json.');
  }
  if (Number(request.headers['content-length']) > MAX_BODY) throw new HttpError(413, 'JSON exceeds 4 MiB.');
  let total = 0;
  const chunks = [];
  for await (const chunk of request.iterator({ destroyOnReturn: false })) {
    total += chunk.length;
    if (total > MAX_BODY) throw new HttpError(413, 'JSON exceeds 4 MiB.');
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw new HttpError(400, 'Invalid JSON.');
  }
}

const isRecord = (value) => value && typeof value === 'object' && !Array.isArray(value);
const isList = (value) => Array.isArray(value) && value.every(isRecord);
function validSnapshot(section, value) {
  switch (section) {
    case 'inventory': return isRecord(value) && value.version === 1 && isList(value.occurrences) &&
      value.occurrences.every((row) => ['assetId', 'algorithm', 'status'].every((key) => typeof row[key] === 'string'));
    case 'plan': return isRecord(value) && value.version === 1 && isList(value.cards);
    case 'policy': return isRecord(value) && value.version === 1 && isList(value.decisions);
    case 'tls': return isList(value);
    case 'drafts': return isRecord(value) && value.version === 1 && value.kind === 'migration-assistant-draft' &&
      value.state === 'awaiting-review' && typeof value.asset?.id === 'string' && value.asset.id.length > 0 &&
      isList(value.checks) && value.checks.length > 0 && isList(value.evidence) && value.evidence.length > 0;
    case 'reports': return isRecord(value);
    default: return isRecord(value) && isList(value.records);
  }
}

function overview(store, tenant, id) {
  const latest = (section) => store.snapshot(tenant, id, section)?.document;
  const occurrences = latest('inventory')?.occurrences ?? [];
  const cards = latest('plan')?.cards ?? [];
  const decisions = latest('policy')?.decisions ?? [];
  const priorities = { P0: 0, P1: 0, P2: 0, P3: 0, P4: 0, UNKNOWN: 0 };
  let longLivedExposure = 0;
  for (const card of cards) {
    const risks = Array.isArray(card.risk) ? card.risk : [];
    const known = risks.map((entry) => entry?.priority).filter((priority) => /^P[0-4]$/.test(priority)).sort();
    priorities[known[0] ?? 'UNKNOWN']++;
    if (risks.some((entry) => entry?.hndl === true)) longLivedExposure++;
  }
  return {
    projects: store.projects(tenant).length, uniqueAssets: new Set(occurrences.map((row) => row.assetId)).size,
    candidates: occurrences.filter((row) => row.status === 'Candidate').length,
    confirmed: occurrences.filter((row) => runtime.has(row.status)).length,
    violations: decisions.filter((row) => row.status === 'violation').length,
    migrated: new Set(occurrences.filter((row) => row.status === 'Migrated').map((row) => row.assetId)).size,
    longLivedExposure, priorities,
  };
}

function loadThreats(path) {
  const catalog = JSON.parse(readFileSync(path, 'utf8'));
  if (typeof catalog.version !== 'string' || typeof catalog.verifiedOn !== 'string' || !isList(catalog.entries) ||
      !catalog.entries.every((item) => typeof item.title === 'string' && typeof item.source === 'string' &&
        /^https:\/\//.test(item.source) && typeof item.classification === 'string')) {
    throw new Error('Invalid threat catalog snapshot');
  }
  return catalog;
}

export function dashboard({ database, credentials, threats = sourceFile }) {
  const catalog = loadThreats(threats);
  const users = loadCredentials(credentials);
  const store = openStore(database);
  const staticFiles = new Map([...publicFiles].map(([url, [file, type]]) =>
    [url, { type, bytes: readFileSync(new URL('./public/' + file, import.meta.url)) }]));

  const server = createServer({ requestTimeout: 20_000, headersTimeout: 10_000, maxHeaderSize: 8192 },
    async (request, response) => {
      try {
        const url = new URL(request.url, 'http://localhost');
        const route = url.pathname;
        const get = request.method === 'GET';
        if (get && route === '/health') return json(response, 200, { status: 'ok' });
        const file = get && staticFiles.get(route);
        if (file) {
          response.writeHead(200, { ...protections, 'Content-Type': file.type });
          return response.end(file.bytes);
        }
        if (!route.startsWith('/api/')) throw new HttpError(404, 'Not found.');
        const user = authenticate(request.headers.authorization, users);
        if (!user) throw new HttpError(401, 'Invalid access token.');
        if (get && route === '/api/session') return json(response, 200, user);
        if (get && route === '/api/projects') return json(response, 200, store.projects(user.tenant));
        if (get && route === '/api/threats') return json(response, 200, catalog);
        if (get && route === '/api/audit') {
          if (user.role !== 'admin') throw new HttpError(403, 'Administrator access required.');
          return json(response, 200, store.audit(user.tenant));
        }
        if (request.method === 'POST' && route === '/api/projects') {
          if (user.role !== 'admin') throw new HttpError(403, 'Administrator access required.');
          const input = await body(request);
          const name = typeof input?.name === 'string' && input.name.trim();
          if (!name || name.length > 120 || /[\x00-\x1f\x7f]/.test(name)) throw new HttpError(400, 'Enter a project name of 1–120 characters.');
          const demo = input.demo === true;
          return json(response, 201, store.create(user, name, demo, demo ? sample : undefined));
        }

        const match = /^\/api\/projects\/([a-f0-9-]{36})\/(overview|[a-z]+)(\/history)?$/.exec(route);
        if (!match) throw new HttpError(404, 'Not found.');
        const [, id, section, history] = match;
        if (!store.project(user.tenant, id)) throw new HttpError(404, 'Project not found.');
        if (section === 'reviews' && !history) {
          if (get) {
            const snapshot = Number(url.searchParams.get('snapshot'));
            if (!Number.isSafeInteger(snapshot) || snapshot < 1) throw new HttpError(400, 'Invalid snapshot ID.');
            const review = store.review(user.tenant, id, snapshot);
            if (!review) throw new HttpError(404, 'Review not found.');
            return json(response, 200, review);
          }
          if (request.method !== 'POST') throw new HttpError(405, 'Method not allowed.');
          if (user.role !== 'admin') throw new HttpError(403, 'Administrator access required.');
          const input = await body(request);
          if (!Number.isSafeInteger(input?.snapshotId) || input.snapshotId < 1 ||
              typeof input.draftSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(input.draftSha256) ||
              !['approve', 'reject'].includes(input.decision) || typeof input.note !== 'string' ||
              !input.note.trim() || input.note.length > 4000 || Object.hasOwn(input, 'reviewer')) {
            throw new HttpError(400, 'Supply a snapshot ID, digest, decision and note.');
          }
          const result = store.decide(user, id, input.snapshotId, input.draftSha256, input.decision, input.note);
          return json(response, result.status, result.body);
        }
        if (section === 'overview' && get && !history) return json(response, 200, overview(store, user.tenant, id));
        if (!sections.has(section)) throw new HttpError(404, 'Not found.');
        if (get && history) return json(response, 200, store.history(user.tenant, id, section));
        if (get) {
          const parameter = url.searchParams.get('snapshot');
          const snapshot = parameter === null ? undefined : Number(parameter);
          if (parameter !== null && (!Number.isSafeInteger(snapshot) || snapshot < 1)) throw new HttpError(400, 'Invalid snapshot ID.');
          return json(response, 200, store.snapshot(user.tenant, id, section, snapshot));
        }
        if (request.method === 'POST' && !history) {
          if (user.role === 'viewer') throw new HttpError(403, 'Analyst or administrator access required.');
          const document = await body(request);
          if (!validSnapshot(section, document)) throw new HttpError(400, 'This JSON does not match the selected section.');
          return json(response, 201, store.import(user, id, section, document));
        }
        throw new HttpError(405, 'Method not allowed.');
      } catch (error) {
        if (response.headersSent || response.destroyed) return;
        if (!(error instanceof HttpError)) console.error('Dashboard request failed', error.name);
        if (error.status === 413) response.setHeader('Connection', 'close');
        json(response, error.status ?? 500, { error: error instanceof HttpError ? error.message : 'Internal server error.' });
      }
    });
  server.on('close', () => store.close());
  return server;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.umask(0o077);
  const database = resolve(process.env.PROOFBYTE_DATABASE ?? 'dashboard/data/proofbyte.sqlite');
  const credentials = resolve(process.env.PROOFBYTE_USERS_FILE ?? 'dashboard/data/credentials.json');
  mkdirSync(dirname(database), { recursive: true, mode: 0o700 });
  const server = dashboard({ database, credentials, threats: process.env.PROOFBYTE_THREATS });
  const port = Number(process.env.PORT ?? 3000);
  server.listen(port, process.env.PROOFBYTE_BIND ?? '127.0.0.1', () => console.log(`ProofByte dashboard listening on port ${port}`));
}

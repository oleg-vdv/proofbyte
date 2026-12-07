import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';

const identifier = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const roles = new Set(['viewer', 'analyst', 'admin']);
export const hashToken = (token) => createHash('sha256').update(token).digest('hex');

function checkIdentity(user) {
  if (!user || typeof user.id !== 'string' || typeof user.tenant !== 'string' ||
      !identifier.test(user.id) || !identifier.test(user.tenant) || !roles.has(user.role)) {
    throw new Error('Invalid credential identity, tenant or role');
  }
}

export function loadCredentials(path) {
  const users = JSON.parse(readFileSync(path, 'utf8'));
  if (!Array.isArray(users) || users.length < 1 || users.length > 256) throw new Error('Expected 1–256 users');
  const hashes = new Set();
  const identities = new Set();
  for (const user of users) {
    checkIdentity(user);
    const id = JSON.stringify([user.tenant, user.id]);
    if (typeof user.digest !== 'string' || !/^[a-f0-9]{64}$/.test(user.digest) ||
        hashes.has(user.digest) || identities.has(id)) throw new Error('Invalid or duplicate credential mapping');
    hashes.add(user.digest);
    identities.add(id);
  }
  return users.map((user) => ({ id: user.id, tenant: user.tenant, role: user.role, digest: Buffer.from(user.digest, 'hex') }));
}

export function authenticate(header, users) {
  const parsed = typeof header === 'string' ? /^Bearer ([A-Za-z0-9_-]{43})$/.exec(header) : null;
  if (!parsed) return undefined;
  const digest = Buffer.from(hashToken(parsed[1]), 'hex');
  let authenticated;
  for (const user of users) if (timingSafeEqual(digest, user.digest)) authenticated = user;
  return authenticated && { id: authenticated.id, tenant: authenticated.tenant, role: authenticated.role };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [tenant, id, role, ...extra] = process.argv.slice(2);
  if (extra.length) throw new Error('Usage: node dashboard/credentials.mjs <tenant> <user> <viewer|analyst|admin>');
  const user = { tenant, id, role };
  checkIdentity(user);
  const accessToken = randomBytes(32).toString('base64url');
  console.log(JSON.stringify({ accessToken, configuration: [{ ...user, digest: hashToken(accessToken) }] }, null, 2));
}

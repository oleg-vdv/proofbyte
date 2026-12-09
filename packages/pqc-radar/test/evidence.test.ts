import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { buildEvidence } from '../dist/evidence.js';
import { scan } from '../dist/scanner.js';

const cli = fileURLToPath(new URL('../dist/index.js', import.meta.url));
function project(t: import('node:test').TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'proofbyte-evidence-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  return { root, write: (name: string, text: string) => writeFileSync(join(root, name), text) };
}

test('resolves named aliases, multiline arguments, constant options and same-line occurrences', (t) => {
  const { root, write } = project(t);
  const first = "import { generateKeyPairSync as pair } from 'node:crypto';\n";
  const body = "const f = pair; const bits = 2048; const algorithm = 'rsa';\nf(\nalgorithm, { modulusLength: bits, publicExponent: 65537 });\nf(algorithm, { modulusLength: bits }); f(algorithm, { modulusLength: bits });";
  write('main.ts', first + body);
  const result = buildEvidence(scan(root, 'hybrid'));
  assert.equal(result.uniqueAssets, 1);
  assert.equal(result.occurrences.length, 3);
  assert.deepEqual(result.occurrences.map((item) => [item.algorithm, item.keySize, item.library, item.confidence, item.status]),
    Array(3).fill(['RSA', 2048, 'node:crypto', 'HIGH', 'Statically verified']));
  assert.deepEqual([result.occurrences[0].line, result.occurrences[0].endLine], [3, 4]);
  write('main.ts', first + '\n' + body);
  assert.equal(buildEvidence(scan(root, 'deep')).occurrences[0].assetId, result.occurrences[0].assetId);
});

test('ignores text, unused imports and shadowed names while retaining unresolved real API calls', (t) => {
  const { root, write } = project(t);
  write('main.js', [
    "import * as c from 'crypto';",
    "import { generateKeyPairSync } from 'node:crypto';",
    "// generateKeyPairSync('rsa')",
    "const description = 'RSA is supported';",
    "function demo(c, generateKeyPairSync) { c.createHash('md5'); generateKeyPairSync('rsa'); }",
    "c.generateKeyPairSync(process.argv[2], { modulusLength: 2048 });",
    "c.generateKeyPairSync('x25519', {});",
    "c.generateKeyPairSync('ed25519', {});",
    "c.createHash('sha256');",
  ].join('\n'));
  const result = buildEvidence(scan(root, 'hybrid'));
  assert.deepEqual(result.occurrences.map((item) => [item.algorithm, item.purpose, item.status]), [
    ['UNKNOWN', 'UNKNOWN', 'Unknown'], ['X25519', 'key-agreement', 'Statically verified'],
    ['Ed25519', 'signature', 'Statically verified'], ['SHA-2', 'hash', 'Statically verified'],
  ]);
});

test('evaluates explicit TLS versions and ignores exclusions, comments, and invalid directives', (t) => {
  const { root, write } = project(t);
  write('tls.conf', [
    '# SSLProtocol +SSLv3', 'SSLProtocol all -TLSv1 -TLSv1.1', 'SSLProtocol +TLSv1 -TLSv1.0',
    'ssl_protocols TLSv1.2 TLSv1.3;', 'ssl_protocols TLSv1.1 garbage;', 'SSLProtocol +TLSv1.10',
    'SSLProtocol -all +SSLv3 # old', 'ssl_protocols TLSv1.2', ' TLSv1.1;',
    'SSLProtocol TLSv1 +TLSv1.2', 'ssl_protocols TLSv1.0;',
  ].join('\n'));
  const result = buildEvidence(scan(root, 'deep'));
  assert.deepEqual(result.occurrences.map((item) => [item.line, item.endLine, item.source]),
    [[7, 7, 'configuration'], [8, 9, 'configuration'], [10, 10, 'configuration'], [11, 11, 'configuration']]);
});

test('reports incomplete scans and keeps source secrets out of findings', (t) => {
  const { root, write } = project(t);
  write('invalid.ts', 'const =');
  write('large.ts', 'x'.repeat(1_000_001));
  const sentinel = 'SYNTHETIC_SENTINEL_ONLY';
  write('source.js', "import {createHash} from 'node:crypto'; createHash('md5'); const token = '" + sentinel + "';");
  assert.equal(scan(root, 'deep').diagnostics?.length, 2);
  assert.ok(!JSON.stringify(scan(root)).includes(sentinel));
  assert.equal(spawnSync(process.execPath, [cli, 'scan', root, '--mode', 'deep', '--fail-on-findings']).status, 2);
  assert.equal(spawnSync(process.execPath, [cli, 'scan', join(root, 'absent')]).status, 2);
  assert.equal(spawnSync(process.execPath, [cli, 'scan', root, '--evidence']).status, 2);
});

test('resolves CommonJS crypto bindings with a literal module and an unshadowed loader', (t) => {
  const { root, write } = project(t);
  const source = [
    "const { createHash: digest } = require('node:crypto');",
    "const crypto = require('crypto');",
    "crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });",
    "digest('md5');",
    "require('node:crypto').createHash('sha1');",
    "function local(require) { require('crypto').createHash('sha1'); }",
    "function other(digest) { digest('md5'); }",
    "require('other').createHash('sha1');",
    "require(process.argv[2]).createHash('sha1');",
  ].join('\n');
  for (const extension of ['cjs', 'cts']) write('module.' + extension, source);
  write('reassigned.cjs', "require = id => ({}); require('crypto').createHash('sha1');");
  write('shadowed.cjs', "function require(id) { return {}; } require('crypto').createHash('md5');");
  const result = buildEvidence(scan(root, 'deep'));
  for (const extension of ['cjs', 'cts']) {
    assert.deepEqual(result.occurrences.filter(item => item.file.endsWith('module.' + extension))
      .map(item => [item.line, item.algorithm, item.confidence]), [
      [3, 'RSA', 'HIGH'], [4, 'MD5', 'HIGH'], [5, 'SHA-1', 'HIGH'],
    ]);
  }
  assert.equal(result.occurrences.length, 6);
});

test('Java digest wrappers report literal-selection locations and conservative evidence', (t) => {
  const { root, write } = project(t);
  write('Digest.java', [
    'import java.security.MessageDigest;',
    'class Digest {',
    '  private Digest(int n, String alg) { MessageDigest.getInstance(alg); }',
    '  private void use(String alg) { MessageDigest.getInstance(alg); }',
    '  private void changed(String a) { a = "SHA-256"; MessageDigest.getInstance(a); }',
    '  private void ambiguous(String alg) { MessageDigest.getInstance(alg); }',
    '  private void ambiguous(Object other) {}',
    '  private void keyed(String alg) { javax.crypto.Mac.getInstance(alg); }',
    '  void run() {',
    '    new Digest(1, "MD5");',
    '    use(',
    '      "SHA-1");',
    '    MessageDigest.getInstance("MD5");',
    '    changed("MD5"); ambiguous("MD5"); keyed("SHA-1"); other.use("MD5");',
    '    // use("MD5");',
    '  }',
    '}',
  ].join('\n'));
  write('Shadow.java', 'class MessageDigest { static void getInstance(String a) {} } class Shadow { void f(){ MessageDigest.getInstance("MD5"); } }');
  const deep = buildEvidence(scan(root, 'deep'));
  assert.equal(deep.occurrences.length, 3);
  assert.deepEqual(deep.occurrences.map(r => r.line).sort((a,b) => a-b), [10, 12, 13]);
  assert.ok(deep.occurrences.every(r => r.confidence === 'MEDIUM' && r.status === 'Candidate'));
  assert.equal(buildEvidence(scan(root, 'hybrid')).occurrences.filter(r => r.file === 'Digest.java' && r.line === 13).length, 1);
});

test('resolves explicit relative imports from a value-only crypto re-export facade', t => {
  const { root, write } = project(t);
  write('z.mjs', "export { createHash as digest } from 'node:crypto';");
  write('other.mjs', "export function digest(name) { return name; }");
  write('a.mjs', [
    "import { digest as hash } from './z.mjs';",
    "import { digest as other } from './other.mjs';",
    "hash('sha256'); other('md5');",
    "function shadow(hash) { hash('md5'); }",
  ].join('\n'));
  for (const mode of ['hybrid', 'deep'] as const) {
    const found = buildEvidence(scan(root, mode)).occurrences;
    assert.deepEqual(found.map(r => [r.file, r.line, r.algorithm]), [['a.mjs', 3, 'SHA-2']]);
  }
});

test('traces aliases across re-export chains and terminates on cyclic bindings', t => {
  const { root, write } = project(t);
  write('first.mjs', "export { a as digest, loop } from './second.mjs';");
  write('second.mjs', "export { createHash as a } from 'node:crypto'; export { loop } from './first.mjs';");
  write('app.mjs', "import { digest, loop } from './first.mjs'; digest('sha256'); loop('md5');");
  for (const mode of ['deep', 'hybrid'] as const) {
    const result = buildEvidence(scan(root, mode));
    assert.deepEqual(result.occurrences.map(row => [row.file, row.algorithm]), [['app.mjs', 'SHA-2']]);
  }
});

test('mixed modules preserve only unambiguous crypto re-exports', t => {
  const { root, write } = project(t);
  write('mixed.mjs', [
    "export { createHash as hash, createHash as collision } from 'node:crypto';",
    "export function local(value) { return value; }",
    "export const collision = local;",
    "export class Helper {}",
  ].join('\n'));
  write('valid.mjs', "export function local(x) {return x;} export {createHash as digest} from 'crypto';");
  write('consumer.mjs', [
    "import { digest, local } from './valid.mjs';",
    "import { collision } from './mixed.mjs';",
    "digest('sha256'); local('md5'); collision('md5');",
  ].join('\n'));
  for (const mode of ['deep', 'hybrid'] as const) {
    assert.deepEqual(buildEvidence(scan(root, mode)).occurrences.map(row => [row.file, row.algorithm]),
      [['consumer.mjs', 'SHA-2']]);
  }
});

test('star exports preserve local overrides, named aliases and ambiguous sources', t => {
  const { root, write } = project(t);
  write('base.mjs', "export * from 'node:crypto'; export function createHash(x) {return x;}");
  write('chain.mjs', "export * from './base.mjs'; export {createHash as digest} from 'crypto';");
  write('ambiguous.mjs', "export * from './base.mjs'; export * from 'crypto';");
  write('consumer.mjs', [
    "import { digest, createHash, generateKeyPairSync as pair } from './chain.mjs';",
    "import { createHash as unknown } from './ambiguous.mjs';",
    "digest('sha256'); createHash('md5'); unknown('sha1'); pair('rsa');",
  ].join('\n'));
  for (const mode of ['deep', 'hybrid'] as const) {
    assert.deepEqual(buildEvidence(scan(root, mode)).occurrences.map(row => row.algorithm), ['SHA-2', 'RSA']);
  }
});

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test, type TestContext } from 'node:test';
import { X509Certificate } from 'node:crypto';
import { scanDependencies } from '../dist/dependencies.js';
import { buildCertificateCbom, scanPki } from '../dist/pki.js';
import { scanEffectiveSsh, scanSsh } from '../dist/ssh.js';

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'proofbyte-infra-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  return {
    root,
    put(name: string, contents: string | Buffer) {
      const target = join(root, name);
      mkdirSync(dirname(target), { recursive: true });
      writeFileSync(target, contents);
    },
  };
}

function sshField(data: string | Buffer) {
  const buffer = Buffer.from(data);
  const head = Buffer.alloc(4);
  head.writeUInt32BE(buffer.length);
  return Buffer.concat([head, buffer]);
}

test('SSH records public metadata, configured roles and scoped includes', (t) => {
  const { root, put } = fixture(t);
  const blob = Buffer.concat([sshField('ssh-ed25519'), sshField(Buffer.alloc(32, 5))]).toString('base64');
  put('authorized_keys', `command="echo synthetic marker" ssh-ed25519 ${blob} marker@example.invalid\n`);
  put('known_hosts', `@cert-authority example.invalid ssh-ed25519 ${blob}\n`);
  put('sshd_config', 'Include sshd_config.d/*.conf\nInclude ../outside.conf\nKexAlgorithms +mlkem768x25519-sha256\n');
  put('sshd_config.d/local.conf', 'KexAlgorithms -mlkem768x25519-sha256\nHostKeyAlgorithms rsa-sha2-512\n');
  const result = scanSsh(root);
  assert.deepEqual(result.records.map(({ role }) => role),
    ['user-key', 'host-ca-key', 'key-exchange', 'key-exchange', 'host-key-signature']);
  assert.equal(result.records[0].bits, 256);
  assert.equal(result.records[0].fingerprint, result.records[1].fingerprint);
  assert.equal(result.records[2].hybrid, true);
  assert.equal(result.records[3].hybrid, false);
  assert.equal(result.diagnostics.length, 1);
  assert.ok(!JSON.stringify(result).includes('example.invalid'));
  assert.ok(!JSON.stringify(result).includes(blob));
});

test('effective SSH snapshots preserve ordered algorithm choices and discard host and user data', t => {
  const { root, put } = fixture(t);
  const algorithms = ['kexalgorithms mlkem768x25519-sha256,curve25519-sha256',
    'hostkeyalgorithms ssh-ed25519', 'ciphers aes128-ctr', 'macs hmac-sha2-256'];
  for (const mode of ['client', 'server'] as const) {
    const context = mode === 'client' ? ['host private.invalid', 'user hidden'] : ['listenaddress 0.0.0.0:22'];
    const lines = [...context, 'port 22', ...algorithms];
    put(mode, lines.join('\n'));
    const snapshot = scanEffectiveSsh(join(root, mode), mode);
    assert.deepEqual(snapshot.diagnostics, []);
    assert.equal(snapshot.records.length, 5);
    assert.deepEqual(snapshot.records.slice(0, 2).map(r => [r.algorithm, r.hybrid, r.effectiveConfig]), [
      ['mlkem768x25519-sha256', true, mode], ['curve25519-sha256', false, mode],
    ]);
    assert.doesNotMatch(JSON.stringify(snapshot), /hidden|private\.invalid|0\.0\.0\.0/);
    for (const extra of ['Match all', 'Include a.conf', 'macs +hmac-sha2-256']) {
      put(mode, [...lines, extra].join('\n'));
      const invalid = scanEffectiveSsh(join(root, mode), mode);
      assert.equal(invalid.records.length, 0);
      assert.equal(invalid.diagnostics.length, 1);
    }
  }
});

test('dependency formats preserve version, provenance and unknown capability', (t) => {
  const { root, put } = fixture(t);
  put('package-lock.json', JSON.stringify({ lockfileVersion: 3, packages: {
    '': { dependencies: { 'libsodium-wrappers': '1.0.0' } },
    'node_modules/libsodium-wrappers': { version: '1.0.0' },
    'node_modules/undici': { version: '2.0.0' },
  } }));
  put('Cargo.lock', 'version = 4\n[[package]]\nname = "ring"\nversion = "0.17.0"\n');
  put('go.mod', 'require (\n github.com/cloudflare/circl v1.0.0\n golang.org/x/crypto v0.1.0 // indirect\n)\n');
  put('requirements.txt', 'cryptography==45.0.0; python_version >= "3.10"\n');
  put('packages.lock.json', '{"dependencies":{"net8.0":{"Example":{"type":"Direct","resolved":"1.0.0"}}}}');
  put('poetry.lock', '[[package]]\nname = "cryptography"\nversion = "45.0.0"\n');
  put('pnpm-lock.yaml', "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      ring:\n        version: 1.0.0\npackages:\n  ring@1.0.0: {}\n");
  put('yarn.lock', '# yarn lockfile v1\n\nring@^1:\n  version "1.0.0"\n');
  put('gradle.lockfile', 'org.bouncycastle:bcprov-jdk18on:1.0.0=compileClasspath\n');
  put('project.cdx.json', JSON.stringify({ bomFormat: 'CycloneDX', metadata: { component: { 'bom-ref': 'app' } },
    components: [{ name: 'bcprov-jdk18on', group: 'org.bouncycastle', purl: 'pkg:maven/org.bouncycastle/bcprov-jdk18on', 'bom-ref': 'lib', version: '1.0.0' }],
    dependencies: [{ ref: 'app', dependsOn: ['lib'] }] }));
  const result = scanDependencies(root);
  assert.deepEqual(result.diagnostics, []);
  assert.equal(result.records.length, 12);
  assert.equal(result.records.find((item) => item.name === 'libsodium-wrappers')?.relation, 'direct');
  assert.equal(result.records.find((item) => item.name === 'undici')?.relation, 'transitive');
  assert.equal(result.records.find((item) => item.ecosystem === 'maven')?.relation, 'direct');
  assert.ok(result.records.every((item) => item.pqcSupport === 'UNKNOWN'));
});

test('PKI reads PEM and DER, separates signature from key and exports one CBOM component', (t) => {
  const { root, put } = fixture(t);
  const key = join(root, 'scratch.key');
  const pem = join(root, 'cert.pem');
  const generated = spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', key, '-out', pem, '-subj', '/CN=fixture.invalid', '-days', '1',
    '-addext', 'keyUsage=digitalSignature,keyEncipherment,keyCertSign', '-addext', 'extendedKeyUsage=serverAuth']);
  if (generated.error || generated.status !== 0) {
    t.skip('OpenSSL fixture generation unavailable');
    return;
  }
  put('cert.crt', new X509Certificate(readFileSync(pem)).raw);
  for (const [form, name] of [['PEM', 'bundle.pem'], ['DER', 'bundle.p7b']]) {
    const bundle = spawnSync('openssl', ['crl2pkcs7', '-nocrl', '-certfile', pem, '-outform', form]);
    assert.equal(bundle.status, 0);
    put(name, bundle.stdout);
  }
  put('broken.p7c', Buffer.from([0x30, 0x01]));
  put('invalid.cer', 'not a certificate');
  const result = scanPki(root);
  assert.equal(result.records.length, 4);
  assert.equal(result.diagnostics.length, 2);
  assert.equal(new Set(result.records.map(item => item.fingerprint256)).size, 1);
  const [record] = result.records;
  assert.equal(record.publicKeyBits, 2048);
  assert.equal(record.publicKeyAlgorithm, 'rsa');
  assert.equal(record.signatureAlgorithmOid, '1.2.840.113549.1.1.11');
  assert.deepEqual(new Set(record.keyUsage), new Set(['digitalSignature', 'keyEncipherment', 'keyCertSign']));
  assert.deepEqual(record.extendedKeyUsage, ['1.3.6.1.5.5.7.3.1']);
  assert.equal(record.issuerFingerprint, record.fingerprint256);
  assert.equal(buildCertificateCbom(result).components.length, 1);
});

test('inventory CLI writes JSON and skips symlink inputs where supported', (t) => {
  const { root, put } = fixture(t);
  put('input/requirements.txt', 'cryptography==45.0.0\n');
  if (process.platform !== 'win32') symlinkSync(join(root, 'input/requirements.txt'), join(root, 'input/requirements-link.txt'));
  const cli = fileURLToPath(new URL('../dist/index.js', import.meta.url));
  const json = join(root, 'output.json');
  const processResult = spawnSync(process.execPath, [cli, 'scan-deps', join(root, 'input'), '--json', json]);
  assert.equal(processResult.status, 0);
  const result = JSON.parse(readFileSync(json, 'utf8'));
  assert.equal(result.records.length, 1);
  if (process.platform !== 'win32') assert.equal(result.diagnostics[0].reason, 'Symbolic link skipped');
});

test('CycloneDX capability evidence requires the reviewed coordinate and matching metadata', (t) => {
  const { root, put } = fixture(t);
  const name = 'github.com/cloudflare/circl';
  const version = 'v1.6.1';
  const purl = 'pkg:golang/github.com/cloudflare/circl@v1.6.1';
  put('catalog.cdx.json', JSON.stringify({ bomFormat: 'CycloneDX', components: [
    { name, version, purl },
    { name, version: 'v1.6.2', purl },
    { name: 'mirror', version, purl },
    { name, version, purl: 'pkg:npm/circl@1.6.1' },
    { group: 'openssl', name: 'openssl', version: 'openssl-3.5.0', purl: 'pkg:github/openssl/openssl@openssl-3.5.0' },
  ] }));
  const result = scanDependencies(root);
  assert.deepEqual(result.diagnostics, []);
  const known = result.records.filter(item => item.pqcSupport === 'documented_upstream');
  assert.deepEqual(known.map(item => item.pqcEvidence?.algorithms), [
    ['ML-KEM', 'ML-DSA'], ['ML-KEM', 'ML-DSA', 'SLH-DSA'],
  ]);
  assert.equal(result.records.filter(item => item.pqcSupport === 'UNKNOWN').length, 3);
});

test('offline path verification uses only the explicitly selected CA', t => {
  const { root, put } = fixture(t);
  if (spawnSync('openssl', ['version']).status !== 0) return t.skip('OpenSSL unavailable');
  function openssl(args: string[]) {
    const run = spawnSync('openssl', args, {cwd: root, encoding: 'utf8'});
    assert.equal(run.status, 0, run.stderr);
  }
  for (const ca of ['root', 'other']) {
    openssl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
      '-subj', '/CN=' + ca, '-keyout', ca + '.key', '-out', ca + '.crt',
      '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign']);
  }
  for (const [name, ca] of [['intermediate', 'root'], ['leaf', 'intermediate']]) {
    const isCA = name === 'intermediate';
    put(name + '.ext', [
      'basicConstraints=critical,CA:' + (isCA ? 'TRUE,pathlen:0' : 'FALSE'),
      'keyUsage=critical,' + (isCA ? 'keyCertSign,cRLSign' : 'digitalSignature'),
      'authorityKeyIdentifier=keyid', 'subjectKeyIdentifier=hash',
    ].join('\n'));
    openssl(['req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=' + name,
      '-keyout', name + '.key', '-out', name + '.csr']);
    openssl(['x509', '-req', '-days', '1', '-in', name + '.csr', '-CA', ca + '.crt',
      '-CAkey', ca + '.key', '-CAcreateserial', '-extfile', name + '.ext', '-out', name + '.crt']);
  }
  const anchor = new X509Certificate(readFileSync(join(root, 'root.crt'))).fingerprint256;
  const cli = fileURLToPath(new URL('../dist/index.js', import.meta.url));
  const verify = () => spawnSync(process.execPath, [cli, 'scan-pki', root, '--trust-anchor-sha256',
    anchor.toLowerCase().replaceAll(':', '')], {encoding: 'utf8'});
  const run = verify();
  assert.equal(run.status, 0, run.stdout + run.stderr);
  const data = JSON.parse(run.stdout);
  const status = (file: string) => data.records.find((r: {file: string}) => r.file === file).trust.status;
  assert.equal(status('leaf.crt'), 'valid');
  assert.equal(status('other.crt'), 'invalid');
  rmSync(join(root, 'intermediate.crt'));
  assert.equal(JSON.parse(verify().stdout).records.find((r: {file: string}) => r.file === 'leaf.crt').trust.status, 'invalid');
  rmSync(join(root, 'root.crt'));
  assert.equal(verify().status, 2);
  assert.ok(scanPki(root).records.every(r => r.trust === undefined));
});

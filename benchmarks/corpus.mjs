// Cases are generated from reviewed labels. Each variation changes location and bindings.
const pair = "import { generateKeyPairSync as pair } from 'node:crypto';";
const hash = "import * as crypto from 'node:crypto';";
const row = (family, source, expected, why, extension = 'ts') => ({ family, source, expected, why, extension });
const hit = (algorithm, line, status = 'Statically verified', keySize = 'UNKNOWN') => ({ algorithm, line, status, keySize });

// Labels describe the operation visible at the call site.
const purposes = { sha2: 'hash', md5: 'hash', ed25519: 'signature', x25519: 'key-agreement', 'ml-kem': 'key-encapsulation' };
const policyLabels = {
  md5: ['prohibited-algorithm', 'violation'],
  'rsa-namespace': ['minimum-rsa-bits', 'review'],
  'pattern-java': ['minimum-rsa-bits', 'review'],
  dynamic: ['unknown-observation', 'review'],
  'unsupported-wrapper': ['unknown-observation', 'review'],
  'nginx-legacy': ['prohibited-tls-configuration', 'review'],
};

export function corpus() {
  return Array.from({ length: 20 }, (_, i) => {
    const key = `keyType${i}`;
    const bits = 2048 + i * 256;
    const cases = [
      row('rsa-constant', `${pair}\nconst ${key} = 'rsa';\npair(\n${key}, { modulusLength: ${bits} });`, hit('RSA', 3, 'Statically verified', bits), 'Imported API and file-local const'),
      row('rsa-namespace', `${hash}\ncrypto.generateKeyPairSync('rsa');`, hit('RSA', 2), 'Namespace API'),
      row('sha2', `${hash}\ncrypto.createHash('sha256');`, hit('SHA-2', 2), 'Modern hash inventory'),
      row('md5', `${hash}\ncrypto.createHash('md5');`, hit('MD5', 2), 'Legacy hash inventory'),
      row('unused-import', pair, null, 'Import alone provides no usage'),
      row('comment', `${pair}\n// pair('rsa'); generateKeyPairSync('rsa');`, null, 'Comment text'),
      row('string', `${pair}\nconst ${key} = "generateKeyPairSync('rsa')";`, null, 'String content'),
      row('shadow', `${pair}\nfunction local(pair) { pair('rsa'); }`, null, 'Local parameter shadows the import'),
      row('dynamic', `${pair}\npair(process.argv[2]);`, hit('UNKNOWN', 2, 'Unknown'), 'Known API with runtime selection'),
      row('ed25519', `${pair}\npair('ed25519');`, hit('Ed25519', 2), 'Signature key generation'),
      row('x25519', `${pair}\npair('x25519');`, hit('X25519', 2), 'Key agreement key generation'),
      row('ml-kem', `${pair}\npair('ml-kem-768');`, hit('ML-KEM', 2), 'Post-quantum key generation'),
      row('nginx-legacy', 'ssl_protocols TLSv1.2\n TLSv1.1;', hit('Legacy TLS protocol', 1, 'Candidate'), 'Legacy token explicitly enabled', 'conf'),
      row('apache-exclusions', 'SSLProtocol all -TLSv1 -TLSv1.1', null, 'Exclusions do not enable a protocol', 'conf'),
      row('tls-modern', 'ssl_protocols TLSv1.2 TLSv1.3;', null, 'Only modern TLS versions', 'conf'),
      row('tls-invalid', 'ssl_protocols TLSv1.1 WRONG;', null, 'Unsupported directive token', 'conf'),
      row('unsupported-wrapper', `${pair}\nfunction wrapper(algorithm) { return pair(algorithm); }\nwrapper('rsa');`, hit('UNKNOWN', 2, 'Unknown'), 'No interprocedural argument resolution'),
      row('public-material-extension', 'synthetic material path', null, 'Extension gives no certificate algorithm', 'pem'),
      row('ssh-unsupported', 'Host inventory-fixture\n  HostName example.invalid', null, 'SSH inventory belongs to Milestone 2', 'ssh'),
      row('pattern-java', 'var generator = KeyPairGenerator.getInstance("RSA");', hit('RSA', 1, 'Candidate'), 'Java fast-pattern candidate', 'java'),
    ];
    return cases.map((item) => ({
      ...item,
      file: `${item.family}-${i}.${item.extension}`,
      source: '\n'.repeat(i) + item.source,
      policyDecision: item.family === 'rsa-constant' && bits < 3072 ? ['minimum-rsa-bits', 'violation'] :
        policyLabels[item.family] ?? null,
      expected: item.expected && { ...item.expected, purpose: purposes[item.family] ?? 'UNKNOWN', line: item.expected.line + i },
    }));
  }).flat();
}

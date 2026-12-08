import { spawnSync } from 'node:child_process';
import type { X509Certificate } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Diagnostic } from './inventory.ts';

export interface TrustCheck {
  anchor: string;
  status: 'valid' | 'invalid' | 'inconclusive';
  checkedAt: string;
}

export function verifyCertificatePaths(certificates: Map<string, X509Certificate>, anchor: string,
    diagnostics: Diagnostic[]) {
  const checkedAt = new Date();
  const results = new Map<string, TrustCheck>();
  for (const fingerprint of certificates.keys()) {
    results.set(fingerprint, { anchor, checkedAt: checkedAt.toISOString(), status: 'inconclusive' });
  }
  const root = certificates.get(anchor);
  if (!root?.ca || certificates.size > 256) {
    diagnostics.push({ file: '.', reason: !root?.ca ? 'Selected trust anchor is missing or is not a CA' :
      'Offline path verification exceeds 256 unique certificates' });
    return results;
  }
  let derBytes = 0;
  for (const cert of certificates.values()) {
    derBytes += cert.raw.length;
    if (derBytes > 8_000_000) {
      diagnostics.push({ file: '.', reason: 'Offline path verification exceeds 8 MB of certificate data' });
      return results;
    }
  }
  let directory: string | undefined;
  try {
    directory = mkdtempSync(join(tmpdir(), 'proofbyte-verify-'));
    const args = ['verify', '-x509_strict', '-attime', String(Math.floor(checkedAt.getTime() / 1000)),
      '-trusted', 'anchor.pem'];
    writeFileSync(join(directory, 'anchor.pem'), root.toString());
    const issuers = [...certificates.values()].filter(cert => cert !== root && cert.ca);
    if (issuers.length) {
      writeFileSync(join(directory, 'issuers.pem'), issuers.map(cert => cert.toString()).join('\n'));
      args.push('-untrusted', 'issuers.pem');
    }
    // OpenSSL's -trusted replaces system CA stores. No CRL downloads, application
    // configuration, hostname or application-specific purpose is requested.
    const config = join(directory, 'empty.cnf');
    writeFileSync(config, '');
    const deadline = performance.now() + 15_000;
    for (const [fingerprint, certificate] of certificates) {
      const remaining = Math.floor(deadline - performance.now());
      if (remaining <= 0) {
        diagnostics.push({ file: '.', reason: 'Offline certificate path verification timed out' });
        break;
      }
      const run = spawnSync('openssl', args, {
        cwd: directory, input: certificate.toString(), timeout: Math.min(2000, remaining),
        maxBuffer: 64 * 1024, encoding: 'utf8', windowsHide: true,
        env: { ...process.env, OPENSSL_CONF: config },
      });
      const result = results.get(fingerprint)!;
      if (!run.error && run.status === 0) result.status = 'valid';
      else if (!run.error && run.status === 2 && /^error \d+ at \d+ depth lookup:/m.test(run.stderr)) result.status = 'invalid';
      else {
        diagnostics.push({ file: '.', reason: 'OpenSSL could not complete offline certificate path verification' });
        break;
      }
    }
  } catch {
    diagnostics.push({ file: '.', reason: 'Offline certificate path verification unavailable' });
  } finally {
    if (directory) rmSync(directory, { recursive: true, force: true });
  }
  return results;
}

import { lstatSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { basename, isAbsolute, matchesGlob, posix } from 'node:path';
import { inventory } from './inventory.ts';

const keys = /^(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp(?:256|384|521)|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)$/;
const hybrid = new Set(['mlkem768x25519-sha256', 'sntrup761x25519-sha512', 'sntrup761x25519-sha512@openssh.com']);
const directives = new Map([
  ['kexalgorithms', 'key-exchange'], ['ciphers', 'cipher'], ['macs', 'mac'],
  ['hostkeyalgorithms', 'host-key-signature'], ['pubkeyacceptedalgorithms', 'user-key-signature'],
  ['hostbasedacceptedalgorithms', 'host-based-signature'], ['casignaturealgorithms', 'ca-signature'],
]);
interface SshRecord {
  file: string;
  line: number;
  role: string;
  algorithm: string;
  source: 'configuration' | 'ssh_public_key';
  operation?: string;
  effectiveConfig?: 'client' | 'server';
  hybrid?: boolean;
  fingerprint?: string;
  bits?: number | 'UNKNOWN';
}

function readKey(type: string, encoded: string) {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(encoded) || encoded.length > 32_768) return;
  const key = Buffer.from(encoded, 'base64');
  let offset = 0;
  function field() {
    if (offset + 4 > key.length) throw new Error('Invalid field length');
    const length = key.readUInt32BE(offset);
    const start = offset + 4;
    offset = start + length;
    if (offset > key.length) throw new Error('Truncated field');
    return key.subarray(start, offset);
  }
  try {
    if (field().toString('ascii') !== type) return;
    let bits: number | 'UNKNOWN' = 'UNKNOWN';
    if (type === 'ssh-rsa' || type === 'ssh-dss') {
      if (type === 'ssh-rsa' && !field().length) return;
      const bytes = field();
      const first = bytes.findIndex((value) => value !== 0);
      if (first < 0 || bytes[0] >= 128) return;
      bits = (bytes.length - first - 1) * 8 + 32 - Math.clz32(bytes[first]);
      if (type === 'ssh-dss') for (let i = 0; i < 3; i++) if (!field().length) return;
    } else if (type.includes('ed25519')) {
      if (field().length !== 32) return;
      bits = 256;
    } else {
      const curve = field().toString('ascii');
      if (!/^nistp(?:256|384|521)$/.test(curve) || !type.includes(curve)) return;
      bits = Number(curve.slice(5));
      const point = field();
      if (point[0] !== 4 || point.length !== 1 + 2 * Math.ceil(bits / 8)) return;
    }
    if (type.startsWith('sk-') && !field().length) return;
    if (offset !== key.length) return;
    return { bits, fingerprint: 'SHA256:' + createHash('sha256').update(key).digest('base64').replace(/=+$/, '') };
  } catch {
    return;
  }
}

/** Import an operator-generated ssh -G or sshd -T dump without evaluating config. */
export function scanEffectiveSsh(path: string, mode: 'client' | 'server') {
  if (!lstatSync(path, { throwIfNoEntry: false })?.isFile()) return {
    records: [], inspectedFiles: 0, diagnostics: [{ file: '.', reason: 'Expected one regular effective configuration file' }],
  };
  return inventory<SshRecord>(path, () => false, (data, file, { records, diagnostics }) => {
    const fail = () => diagnostics.push({ file: '.', reason: 'Incomplete or unsupported OpenSSH effective configuration snapshot' });
    const lines = data.toString('utf8').split(/\r?\n/);
    const set = new Set<string>();
    const parsed: SshRecord[] = [];
    let host = false, port = false, user = false, listen = false;
    for (const [index, line] of lines.entries()) {
      if (!line.trim()) continue;
      if (line.length > 65536) { fail(); return; }
      const match = /^([a-z][a-z0-9]*)[ \t]+(.+)$/i.exec(line);
      if (!match) { fail(); return; }
      const directive = match[1].toLowerCase();
      const value = match[2].trim();
      if (directive === 'match' || directive === 'include') { fail(); return; }
      if (directive === 'host') host = true;
      if (directive === 'port') port = true;
      if (directive === 'user') user = true;
      if (directive === 'listenaddress') listen = true;
      const role = directives.get(directive);
      if (!role) continue;
      const algorithms = value.split(',');
      if (set.has(directive) || algorithms.length > 256 || algorithms.some(a => !/^[a-z0-9][a-z0-9@._+-]{0,127}$/i.test(a))) { fail(); return; }
      set.add(directive);
      for (const algorithm of algorithms) parsed.push({ file, line: index + 1, role, algorithm,
        source: 'configuration', effectiveConfig: mode, operation: 'replace',
        ...(role === 'key-exchange' ? { hybrid: hybrid.has(algorithm) } : {}) });
    }
    if (!port || (mode === 'client' ? !host || !user || listen : !listen || host) ||
        !['ciphers', 'macs', 'kexalgorithms', 'hostkeyalgorithms'].every(key => set.has(key))) {
      fail();
      return;
    }
    for (const record of parsed) records.push(record);
  });
}

export function scanSsh(root: string) {
  const includes: { file: string; path: string }[] = [];
  const configFiles = new Set<string>();
  const result = inventory<SshRecord>(root,
    (name) => name.endsWith('.pub') || name.endsWith('.conf') ||
      /^(?:config|ssh_config|sshd_config|authorized_keys(?:2)?|known_hosts(?:\.old)?)$/.test(name),
    (data, file, { records, diagnostics }) => {
      const name = basename(file);
      const config = /^(?:config|ssh_config|sshd_config)$/.test(name) || name.endsWith('.conf');
      if (config) configFiles.add(file);
      const text = data.toString('utf8');
      if (/-----BEGIN [^-\r\n]*PRIVATE KEY-----/.test(text)) {
        diagnostics.push({ file, reason: 'Private key input skipped' });
        return;
      }
      for (const [index, source] of text.split(/\r?\n/).entries()) {
        if (source.length > 65_536) continue;
        const line = index + 1;
        if (config) {
          const match = /^\s*([a-z]+)[\s=]+([^#]*)/i.exec(source);
          if (!match) continue;
          const directive = match[1].toLowerCase();
          const value = match[2].trim();
          if (directive === 'include') {
            for (const token of value.match(/"[^"]+"|[^\s]+/g) ?? []) {
              includes.push({ file, path: token.replace(/^"|"$/g, '') });
            }
            continue;
          }
          const role = directives.get(directive);
          if (!role) continue;
          const operation = ({ '+': 'append', '-': 'remove', '^': 'prepend' })[value[0]] ?? 'replace';
          for (const algorithm of value.replace(/^[+^-]/, '').split(',')) {
            if (!/^[a-z0-9@._*?-]+$/i.test(algorithm)) continue;
            records.push({ file, line, role, algorithm, source: 'configuration', operation,
              ...(role === 'key-exchange' ? { hybrid: operation !== 'remove' && hybrid.has(algorithm) } : {}) });
          }
          continue;
        }
        if (!source.trim() || source.trimStart().startsWith('#')) continue;
        const tokens = source.match(/(?:[^\s"]|"(?:\\.|[^"\\])*")+/g) ?? [];
        const keyIndex = tokens.findIndex((token) => keys.test(token));
        const algorithm = tokens[keyIndex];
        const encoded = tokens[keyIndex + 1];
        if (!algorithm || !encoded) continue;
        const key = readKey(algorithm, encoded);
        if (!key) {
          diagnostics.push({ file, reason: `Malformed OpenSSH public key at line ${line}` });
          continue;
        }
        const role = tokens[0] === '@cert-authority' ? 'host-ca-key' :
          tokens[0] === '@revoked' ? 'revoked-host-key' :
          name.startsWith('known_hosts') || name.startsWith('ssh_host_') ? 'host-key' :
          name.startsWith('authorized_keys') ? 'user-key' : 'public-key';
        records.push({ file, line, role, algorithm, source: 'ssh_public_key', ...key });
      }
    });
  for (const { file, path } of includes) {
    const resolved = posix.normalize(path);
    const allowed = !isAbsolute(path) && !/^[~/]|[:\\]/.test(path) &&
      resolved !== '..' && !resolved.startsWith('../');
    if (!allowed || !((resolved.includes('*') || resolved.includes('?') || resolved.includes('[')) ?
      [...configFiles].some((candidate) => matchesGlob(candidate, resolved)) : configFiles.has(resolved))) result.diagnostics.push({
      file, reason: 'Include outside scope or outside supported configuration paths',
    });
  }
  return result;
}

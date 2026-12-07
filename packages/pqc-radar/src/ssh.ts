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

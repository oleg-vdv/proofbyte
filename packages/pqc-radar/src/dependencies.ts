import { basename, posix } from 'node:path';
import { parse as parseYaml } from 'yaml';
import { parse as parseToml } from 'smol-toml';
import { inventory } from './inventory.ts';

type Relation = 'direct' | 'transitive' | 'UNKNOWN';
interface Dependency {
  file: string;
  ecosystem: string;
  name: string;
  version: string;
  relation: Relation;
  source: 'dependency';
  cryptoCapabilities: string;
  pqcSupport: 'UNKNOWN' | 'documented_upstream';
  pqcEvidence?: { algorithms: string[]; sources: string[]; reviewedOn: string };
}

const files = new Set([
  'package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock',
  'requirements.txt', 'go.mod', 'Cargo.lock', 'poetry.lock', 'gradle.lockfile', 'packages.lock.json',
]);
const hints = new Map([
  ['openssl', 'TLS and general-purpose cryptography'], ['openssl-sys', 'OpenSSL bindings'],
  ['cryptography', 'General-purpose cryptography and X.509'], ['pyopenssl', 'OpenSSL bindings'],
  ['bouncycastle', 'General-purpose cryptography and X.509'], ['bcprov-jdk18on', 'General-purpose cryptography'],
  ['org.bouncycastle:bcprov-jdk18on', 'General-purpose cryptography'],
  ['github.com/cloudflare/circl', 'Classical and post-quantum primitives'],
  ['ring', 'General-purpose cryptography'], ['rustls', 'TLS'], ['libsodium-wrappers', 'General-purpose cryptography'],
]);
// Keys are exact upstream coordinates. The evidence describes a release,
// independently of what was built, linked, enabled or used by a project.
const circl = {
  algorithms: ['ML-KEM', 'ML-DSA'],
  sources: ['kem/mlkem', 'sign/mldsa'].map(path =>
    'https://github.com/cloudflare/circl/tree/c6d33e35234ebf5c4319d12ae7d77d7d17053e56/' + path),
  reviewedOn: '2026-12-08',
};
const openssl = {
  algorithms: ['ML-KEM', 'ML-DSA', 'SLH-DSA'],
  sources: ['https://github.com/openssl/openssl/blob/636dfadc70ce26f2473870570bfd9ec352806b1d/NEWS.md'],
  reviewedOn: '2026-12-08',
};
const upstreamPackages = new Map([
  ['pkg:golang/github.com/cloudflare/circl@v1.6.1', { name: 'github.com/cloudflare/circl', version: 'v1.6.1', evidence: circl }],
  ['pkg:github/openssl/openssl@openssl-3.5.0', { name: 'openssl/openssl', version: 'openssl-3.5.0', evidence: openssl }],
]);

const obj = (data: unknown): Record<string, unknown> =>
  data !== null && typeof data === 'object' && !Array.isArray(data) ? data as Record<string, unknown> : {};
const list = (data: unknown): unknown[] => Array.isArray(data) ? data : [];

export function scanDependencies(root: string) {
  return inventory<Dependency>(root,
    (name) => files.has(name) || /^(?:requirements[-.].+\.txt|.+\.cdx\.json|.+\.spdx\.json|sbom\.json)$/.test(name),
    (buffer, file, { records, diagnostics }) => {
      const text = buffer.toString('utf8');
      const filename = basename(file);
      const found = new Map<string, Dependency>();
      function add(ecosystem: string, name: unknown, version: unknown, relation: Relation = 'UNKNOWN', purl?: unknown) {
        if (typeof name !== 'string' || !/^[a-zA-Z0-9_@/.:+-]{1,300}$/.test(name)) return;
        const safeVersion = typeof version === 'string' && /^[a-zA-Z0-9_+.*^~<>=!|, -]{1,120}$/.test(version)
          ? version : 'UNKNOWN';
        const key = JSON.stringify([ecosystem, name, safeVersion]);
        const existing = found.get(key);
        if (!existing || existing.relation === 'UNKNOWN' || relation === 'direct') {
          const release = typeof purl === 'string' ? upstreamPackages.get(purl) : undefined;
          const documented = release && release.name === name && release.version === safeVersion ? release.evidence : undefined;
          found.set(key, { file, ecosystem, name, version: safeVersion, relation, source: 'dependency',
            cryptoCapabilities: hints.get(name.toLowerCase()) ?? 'UNKNOWN', pqcSupport: documented ? 'documented_upstream' : 'UNKNOWN',
            ...(documented && { pqcEvidence: documented }) });
        }
      }
      const unsupported = () => diagnostics.push({ file, reason: 'Unsupported dependency format or version' });
      if (filename === 'package-lock.json' || filename === 'npm-shrinkwrap.json') {
        const data = obj(JSON.parse(text));
        const packages = obj(data.packages);
        if (data.lockfileVersion !== 2 && data.lockfileVersion !== 3) unsupported();
        const direct = new Set<string>();
        for (const [location, value] of Object.entries(packages)) {
          if (location.split('/').includes('node_modules')) continue;
          const manifest = obj(value);
          for (const field of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
            for (const name of Object.keys(obj(manifest[field]))) {
              let directory = location;
              while (true) {
                const path = posix.join(directory, 'node_modules', name);
                if (Object.hasOwn(packages, path)) { direct.add(path); break; }
                if (!directory || directory === '.') break;
                directory = posix.dirname(directory);
              }
            }
          }
        }
        for (const [location, value] of Object.entries(packages)) {
          const pathName = location.split('node_modules/').at(-1);
          if (pathName === location) continue;
          const entry = obj(value);
          if (!entry.link) add('npm', entry.name ?? pathName, entry.version, direct.has(location) ? 'direct' : 'transitive');
        }
      } else if (filename === 'pnpm-lock.yaml') {
        const data = obj(parseYaml(text, { maxAliasCount: 32 }));
        if (String(data.lockfileVersion) !== '9.0' && String(data.lockfileVersion) !== '9') unsupported();
        const direct = new Set<string>();
        for (const importer of Object.values(obj(data.importers))) {
          for (const field of ['dependencies', 'devDependencies', 'optionalDependencies']) {
            for (const [name, value] of Object.entries(obj(obj(importer)[field]))) {
              const version = obj(value).version;
              if (typeof version === 'string') direct.add(`${name}@${version.split('(')[0]}`);
            }
          }
        }
        for (const key of Object.keys(obj(data.packages))) {
          const i = key.lastIndexOf('@');
          if (i > 0) add('pnpm', key.slice(0, i), key.slice(i + 1), direct.has(key) ? 'direct' : 'transitive');
        }
      } else if (filename === 'yarn.lock' && !text.includes('# yarn lockfile v1')) {
        const data = obj(parseYaml(text, { maxAliasCount: 32 }));
        for (const [selector, value] of Object.entries(data)) {
          const match = /^((?:@[^/]+\/)?[^@,]+)@/.exec(selector);
          if (match) add('yarn', match[1], obj(value).version);
        }
      } else if (filename === 'yarn.lock') {
        let name: string | undefined;
        for (const line of text.split(/\r?\n/)) {
          if (/^[^\s#]/.test(line)) name = /^"?((?:@[^/]+\/)?[^@,"]+)@/.exec(line)?.[1];
          const version = /^\s{2}version\s+"?([^"\s]+)/.exec(line)?.[1];
          if (name && version) add('yarn', name, version);
        }
      } else if (filename === 'Cargo.lock' || filename === 'poetry.lock') {
        const data = parseToml(text);
        for (const value of list(data.package)) {
          const entry = obj(value);
          add(filename === 'Cargo.lock' ? 'cargo' : 'pypi', entry.name, entry.version);
        }
      } else if (filename === 'packages.lock.json') {
        const data = obj(JSON.parse(text));
        for (const framework of Object.values(obj(data.dependencies))) {
          for (const [name, value] of Object.entries(obj(framework))) {
            const entry = obj(value);
            const relation = entry.type === 'Direct' ? 'direct' : entry.type === 'Transitive' ? 'transitive' : 'UNKNOWN';
            add('nuget', name, entry.resolved, relation);
          }
        }
      } else if (filename.endsWith('.json')) {
        const data = obj(JSON.parse(text));
        if (data.bomFormat === 'CycloneDX') {
          const project = obj(obj(data.metadata).component)['bom-ref'];
          const graph = obj(list(data.dependencies).find((entry) => obj(entry).ref === project));
          const direct = new Set(list(graph.dependsOn));
          const visit = (components: unknown[], depth: number) => {
            if (depth > 32) throw new Error('SBOM depth limit');
            for (const component of components.map(obj)) {
              const ref = component['bom-ref'];
              const pkgType = typeof component.purl === 'string' ? /^pkg:([a-z0-9.+-]+)\//.exec(component.purl)?.[1] : undefined;
              const name = typeof component.group === 'string' ? `${component.group}${pkgType === 'maven' ? ':' : '/'}${component.name}` : component.name;
              add(pkgType ?? 'cyclonedx', name, component.version, direct.has(ref) ? 'direct' : 'UNKNOWN', component.purl);
              visit(list(component.components), depth + 1);
            }
          };
          visit(list(data.components), 0);
        } else if (typeof data.spdxVersion === 'string') {
          for (const pkg of list(data.packages).map(obj)) add('spdx', pkg.name, pkg.versionInfo);
        } else unsupported();
      } else {
        let block = false;
        for (const line of text.split(/\r?\n/)) {
          if (filename === 'go.mod') {
            if (/^\s*require\s*\(\s*$/.test(line)) { block = true; continue; }
            if (/^\s*\)/.test(line)) { block = false; continue; }
            const match = (block ? /^\s*(\S+)\s+(v\S+)/ : /^\s*require\s+(\S+)\s+(v\S+)/).exec(line);
            if (match) add('go', match[1], match[2], /\/\/\s*indirect\b/.test(line) ? 'transitive' : 'direct');
          } else if (filename === 'gradle.lockfile') {
            const match = /^([\w.-]+:[\w.-]+):([^=\s]+)=/.exec(line);
            if (match) add('gradle', match[1], match[2]);
          } else {
            const match = /^\s*([a-zA-Z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==\s*([^;#\s]+))?\s*(?:[;#]|$)/.exec(line);
            if (match) add('pypi', match[1], match[2]);
            else if (line.trim() && !line.trimStart().startsWith('#')) unsupported();
          }
        }
      }
      for (const entry of found.values()) records.push(entry);
    });
}

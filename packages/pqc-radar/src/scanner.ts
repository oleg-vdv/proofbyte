import { closeSync, constants, fstatSync, lstatSync, openSync, readdirSync, readSync } from 'node:fs';
import { basename, extname, join, posix, relative, sep as processPathSeparator } from 'node:path';
import { javaDigests } from './java-digest.ts';
import { tlsProtocols } from './config.ts';
import { evidence, type Evidence } from './evidence.ts';
import { CRYPTO_MATERIAL_EXTENSIONS, PATTERNS, SCAN_EXTENSIONS, type CryptoPattern } from './patterns.ts';
import { JS_TS, localModuleInfo, semanticScan, starExport } from './semantic.ts';

export type ScanMode = 'fast' | 'deep' | 'hybrid';

export interface Finding {
  pattern: CryptoPattern;
  file: string;
  line: number;
  snippet: string;
  evidence?: Evidence;
}

export interface CryptoMaterialFile { file: string }

export interface ScanResult {
  root: string;
  scannedFiles: number;
  findings: Finding[];
  materials: CryptoMaterialFile[];
  mode?: ScanMode;
  coverage?: { patternFiles: number; semanticFiles: number; configurationFiles: number; unsupportedFiles: number };
  diagnostics?: { file: string; reason: string }[];
}

const IGNORED_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', 'out', 'target', 'vendor',
  '.venv', 'venv', '__pycache__', '.idea', '.vscode',
]);
const CONFIG_EXTENSIONS = new Set(['.conf', '.cnf', '.config']);
const MAX_FILE_BYTES = 1_000_000;
const MAX_PATTERN_LINE_BYTES = 65_536;
const MAX_DEPTH = 64;
const MAX_ENTRIES = 100_000;

function readBounded(path: string): string | undefined {
  const fd = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > MAX_FILE_BYTES) return;
    const buffer = Buffer.allocUnsafe(stat.size + 1);
    let total = 0;
    while (total < buffer.length) {
      const count = readSync(fd, buffer, total, buffer.length - total, null);
      if (count === 0) return buffer.toString('utf8', 0, total);
      total += count;
    }
  } finally {
    closeSync(fd);
  }
}

export function scan(root: string, mode: ScanMode = 'fast'): ScanResult {
  const findings: Finding[] = [];
  const materials: CryptoMaterialFile[] = [];
  const diagnostics: NonNullable<ScanResult['diagnostics']> = [];
  const coverage = { patternFiles: 0, semanticFiles: 0, configurationFiles: 0, unsupportedFiles: 0 };
  let scannedFiles = 0;
  let entriesLeft = MAX_ENTRIES;

  const facades = new Map<string, NonNullable<ReturnType<typeof localModuleInfo>['bindings']>>();
  const pending: { file: string; text: string }[] = [];
  let bufferedBytes = 0;

  function analyze(file: string, text: string, resolveLocal?: (module: string, name: string) => string | undefined) {
    try {
      const result = semanticScan(file, text, resolveLocal);
      if (!result.malformed) {
        coverage.semanticFiles++;
        for (const finding of result.findings) findings.push(finding);
        return true;
      }
      diagnostics.push({ file, reason: 'JavaScript/TypeScript syntax errors' });
    } catch {
      diagnostics.push({ file, reason: 'JavaScript/TypeScript parser could not analyze this file' });
    }
    return false;
  }

  function inspect(path: string, file: string, name: string) {
    const ext = extname(name).toLowerCase();
    const config = CONFIG_EXTENSIONS.has(ext) || name === '.htaccess';
    if (CRYPTO_MATERIAL_EXTENSIONS.has(ext)) {
      materials.push({ file });
      return;
    }
    const semantic = mode !== 'fast' && JS_TS.has(ext);
    if ((!SCAN_EXTENSIONS.has(ext) && !config) || (mode === 'deep' && !semantic && ext !== '.java' && !config)) {
      coverage.unsupportedFiles++;
      return;
    }
    let text: string | undefined;
    try {
      text = readBounded(path);
    } catch {
      diagnostics.push({ file, reason: 'Cannot read file' });
      return;
    }
    if (text === undefined) {
      diagnostics.push({ file, reason: 'File exceeds size limit, changed while reading or is no longer regular' });
      return;
    }
    scannedFiles++;
    if (semantic) {
      try {
        const info = localModuleInfo(file, text);
        if (info.needsLocal && !info.bindings?.size && bufferedBytes + Buffer.byteLength(text) <= 16_000_000) {
          pending.push({ file, text });
          bufferedBytes += Buffer.byteLength(text);
        } else {
          if (info.needsLocal && !info.bindings?.size) diagnostics.push({ file, reason: 'Cross-file analysis input budget exceeded' });
          if (analyze(file, text) && info.bindings?.size) facades.set(file, info.bindings);
        }
      } catch {
        diagnostics.push({ file, reason: 'JavaScript/TypeScript parser could not analyze this file' });
      }
      return;
    }
    const javaLocations = new Set<string>();
    if (ext === '.java' && mode !== 'fast') {
      try {
        const result = javaDigests(file, text);
        if (result.malformed) diagnostics.push({ file, reason: 'Java syntax errors' });
        else {
          coverage.semanticFiles++;
          for (const finding of result.findings) {
            findings.push(finding);
            javaLocations.add(finding.line + '/' + finding.pattern.id);
          }
        }
      } catch {
        diagnostics.push({ file, reason: 'Java parser could not analyze this file' });
      }
      if (mode === 'deep') return;
    }
    if (config) coverage.configurationFiles++;
    if (mode !== 'deep') coverage.patternFiles++;
    const language = JS_TS.has(ext) ? (/\.[cm]?tsx?$/.test(ext) ? 'TypeScript' : 'JavaScript') :
      config ? 'Configuration' : ext.slice(1);
    const add = (pattern: CryptoPattern, line: number, endLine = line, protocols?: string[]) => {
      findings.push({
        pattern, file, line, snippet: '',
        evidence: evidence({
          ruleId: pattern.id, algorithm: pattern.algorithm, primitive: pattern.primitive,
          language, file, line, endLine, recommendation: pattern.recommendation,
          ...(protocols ? {
            source: 'configuration', confidence: 'MEDIUM', context: protocols.join(','),
            rationale: 'Legacy version explicitly enabled in a supported directive',
          } : {}),
        }),
      });
    };
    const protocolRule = PATTERNS.find(({ id }) => id === 'tls-legacy-protocol')!;
    if (config) {
      for (const { line, endLine, protocols } of tlsProtocols(text)) add(protocolRule, line, endLine, protocols);
    }
    if (mode === 'deep') return;
    const lines = text.split(/\r?\n/);
    let longLine = false;
    for (let i = 0; i < lines.length; i++) {
      if (Buffer.byteLength(lines[i]) > MAX_PATTERN_LINE_BYTES) {
        longLine = true;
        continue;
      }
      const line = config ? lines[i].split('#', 1)[0] : lines[i];
      for (const pattern of PATTERNS) {
        if (pattern !== protocolRule && pattern.regex.test(line) && !javaLocations.has((i + 1) + '/' + pattern.id)) add(pattern, i + 1);
      }
    }
    if (longLine) diagnostics.push({ file, reason: 'Pattern engine skipped lines exceeding 64 KiB' });
  }

  function walk(dir: string, depth: number): void {
    if (depth > MAX_DEPTH) {
      diagnostics.push({ file: relative(root, dir), reason: 'Directory depth limit reached' });
      return;
    }
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name, 'en'));
    } catch {
      diagnostics.push({ file: relative(root, dir) || '.', reason: 'Cannot read directory' });
      return;
    }
    for (const entry of entries) {
      if (entriesLeft-- <= 0) return;
      const full = join(dir, entry.name);
      const file = relative(root, full).split(processPathSeparator).join('/');
      if (entry.isDirectory() && !IGNORED_DIRS.has(entry.name)) walk(full, depth + 1);
      else if (entry.isFile()) inspect(full, file, entry.name);
      else if (entry.isSymbolicLink()) diagnostics.push({ file, reason: 'Symbolic link skipped' });
    }
  }

  let rootStat;
  try {
    rootStat = lstatSync(root);
  } catch {
    diagnostics.push({ file: '.', reason: 'Cannot access scan target' });
  }
  if (rootStat?.isDirectory()) walk(root, 0);
  else if (rootStat?.isFile()) inspect(root, basename(root), basename(root));
  else if (rootStat) diagnostics.push({ file: '.', reason: 'Target must be a regular file or directory' });
  function resolveExport(file: string, module: string, name: string) {
    const visited = new Set<string>();
    for (let depth = 0; depth < 32; depth++) {
      if (!/^(?:\.\/|(?:\.\.\/)+)[^/]+/.test(module) || /[\\%?#]/.test(module) ||
          /\/\.{1,2}(?:\/|$)/.test(module.replace(/^(?:\.\.\/)+/, '')) ||
          /\.d\.[cm]?ts$/i.test(module)) return;
      file = posix.join(posix.dirname(file), module);
      const key = JSON.stringify([file, name]);
      if (visited.has(key)) return;
      visited.add(key);
      const exports = facades.get(file);
      if (!exports) return;
      const explicit = exports.has(name);
      if (!explicit && name === 'default') return;
      const binding = exports.get(explicit ? name : starExport);
      if (!binding) return;
      if (explicit) name = binding.name;
      if (binding.module === 'crypto' || binding.module === 'node:crypto') return name;
      module = binding.module;
    }
  }
  for (const { file, text } of pending) {
    analyze(file, text, (module, name) => resolveExport(file, module, name));
  }
  if (entriesLeft < 0) diagnostics.push({ file: '.', reason: 'Directory entry limit reached' });
  return { root, scannedFiles, findings, materials, mode, coverage, diagnostics };
}

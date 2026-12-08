#!/usr/bin/env node
import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { buildCbom } from './cbom.ts';
import { buildReport } from './report.ts';
import { buildSarif } from './sarif.ts';
import { runAssistant } from './assistant-cli.ts';
import { runUnify } from './unified-inventory-cli.ts';
import { runManagement } from './management-cli.ts';
import { scanEffectiveSsh, scanSsh } from './ssh.ts';
import { buildCertificateCbom, scanPki } from './pki.ts';
import { scanDependencies } from './dependencies.ts';
import { scan, type ScanMode } from './scanner.ts';
import { buildEvidence } from './evidence.ts';
import { checkTlsEndpoint, formatTlsResult, parseEndpoint } from './tls.ts';

const USAGE = `pqc-radar — cryptographic inventory & post-quantum migration report

Usage:
  pqc-radar inventory [--source <file>] [--ssh <file>] [--pki <file>] [--tls <file>] [--deps <file>] [--output <file>]
  pqc-radar assist <evidence.json> --asset <asset-id> [--ollama-model <model>] [--output <file>]
  pqc-radar assist-review <draft.json> --reviewer <name> --decision <approve|reject> --note <text> [--output <file>]
  pqc-radar plan <evidence.json> [--context <file>] [--horizon <years[,years]>] [--output <file>] [--report <file>] [--csv <file>]
  pqc-radar policy <evidence.json> --policy <file> [--baseline <evidence.json>] [--output <file>] [--sarif <file>]
  pqc-radar diff <baseline.json> <current.json> [--policy <file>] [--output <file>]
  pqc-radar scan <path> [--mode fast|deep|hybrid] [--evidence <file>] [--cbom <file>] [--report <file>] [--sarif <file>] [--fail-on-findings]
  pqc-radar scan-ssh <path> [--effective-config client|server] [--json <file>]
  pqc-radar scan-pki <path> [--trust-anchor-sha256 <fingerprint>] [--json <file>] [--cbom <file>]
  pqc-radar scan-deps <path> [--json <file>]
  pqc-radar scan-tls <host[:port]> [more hosts...] [--json <file>] [--diagnostic] [--fail-on-findings]

scan options:
  --mode <mode>        Fast text, deep JS/TS and Java digest checks, or hybrid discovery (default: fast)
  --evidence <file>    Write evidence and coverage diagnostics as JSON
  --cbom <file>        Write CycloneDX 1.6 CBOM JSON to <file>
  --report <file>      Write human-readable Markdown report to <file>
  --sarif <file>       Write SARIF 2.1.0 log to <file> (GitHub code scanning)
  --fail-on-findings   Exit with code 1 if quantum-vulnerable crypto is found (CI gate)

scan-tls options:
  --diagnostic        Observe TLS even when trust validation fails
  --json <file>        Write raw endpoint results as JSON to <file>
  --fail-on-findings   Exit with code 1 if any endpoint lacks hybrid PQC key
                       exchange or uses a legacy protocol (CI gate)

scan-tls connects only to the endpoints you name and performs one TLS
handshake per host to record the negotiated cryptography. It sends no data.
`;

async function runScanTls(rest: string[]): Promise<number> {
  const hosts: Array<{ host: string; port: number }> = [];
  let jsonPath: string | undefined;
  let diagnostic = false;
  let failOnFindings = false;

  for (let i = 0; i < rest.length; i++) {
    if (rest[i] === '--json') {
      if (!rest[i + 1] || rest[i + 1].startsWith('--')) return 2;
      jsonPath = rest[++i];
    } else if (rest[i] === '--diagnostic') diagnostic = true;
    else if (rest[i] === '--fail-on-findings') failOnFindings = true;
    else if (rest[i].startsWith('--')) {
      process.stderr.write(`Unknown option: ${rest[i]}\n${USAGE}`);
      return 2;
    } else hosts.push(parseEndpoint(rest[i]));
  }
  if (hosts.length === 0) {
    process.stdout.write(USAGE);
    return 2;
  }

  if (hosts.length > 256) {
    console.error('scan-tls accepts at most 256 endpoints per invocation');
    return 2;
  }
  const results = [];
  for (let i = 0; i < hosts.length; i += 8) {
    results.push(...await Promise.all(hosts.slice(i, i + 8)
      .map((h) => checkTlsEndpoint(h.host, h.port, 8000, diagnostic))));
  }
  for (const r of results) console.log(formatTlsResult(r) + '\n');

  if (jsonPath) {
    writeFileSync(jsonPath, JSON.stringify(results, null, 2));
    console.log(`JSON written to ${jsonPath}`);
  }

  const bad = results.filter(
    (r) => !r.ok || !r.validation?.trusted || !r.validation.hostname ||
      (r.status !== 'hybrid_observed' && r.status !== 'pqc_observed'),
  );
  return failOnFindings && bad.length > 0 ? 1 : 0;
}

function runInventory(command: 'scan-ssh' | 'scan-pki' | 'scan-deps', args: string[]): number {
  if (!args[0] || args[0].startsWith('--')) return 2;
  const root = resolve(args[0]);
  let jsonPath: string | undefined;
  let effective: 'client' | 'server' | undefined;
  let anchor: string | undefined;
  let cbomPath: string | undefined;
  for (let i = 1; i < args.length; i += 2) {
    const value = args[i + 1];
    if (!value || value.startsWith('--')) return 2;
    if (args[i] === '--json') jsonPath = value;
    else if (args[i] === '--cbom' && command === 'scan-pki') cbomPath = value;
    else if (args[i] === '--effective-config' && command === 'scan-ssh' && !effective &&
        (value === 'client' || value === 'server')) effective = value;
    else if (args[i] === '--trust-anchor-sha256' && command === 'scan-pki' && !anchor &&
        /^(?:[0-9a-f]{64}|(?:[0-9a-f]{2}:){31}[0-9a-f]{2})$/i.test(value)) {
      anchor = value.replaceAll(':', '').toUpperCase().match(/../g)!.join(':');
    } else return 2;
  }
  const pki = command === 'scan-pki' ? scanPki(root, anchor) : undefined;
  const result = pki ?? (effective ? scanEffectiveSsh(root, effective) : command === 'scan-ssh' ? scanSsh(root) : scanDependencies(root));
  const json = JSON.stringify(result, null, 2) + '\n';
  if (cbomPath && pki) writeFileSync(cbomPath, JSON.stringify(buildCertificateCbom(pki), null, 2));
  if (jsonPath) writeFileSync(jsonPath, json);
  else if (!cbomPath) process.stdout.write(json);
  return result.diagnostics.some((item) => effective || item.file === '.') ? 2 : 0;
}

async function main(argv: string[]): Promise<number> {
  const [command, ...rest] = argv;
  if (command === 'inventory') return runUnify(rest);
  if (command === 'assist' || command === 'assist-review') return runAssistant(command, rest);
  if (command === 'plan' || command === 'policy' || command === 'diff') return runManagement(command, rest);
  if (command === 'scan-ssh' || command === 'scan-pki' || command === 'scan-deps') return runInventory(command, rest);
  if (command === 'scan-tls') return runScanTls(rest);
  if (command !== 'scan' || rest.length === 0 || rest[0].startsWith('--')) {
    process.stdout.write(USAGE);
    return command === undefined || command === '--help' ? 0 : 2;
  }

  const target = resolve(rest[0]);
  let mode: ScanMode = 'fast';
  let evidencePath: string | undefined;
  let cbomPath: string | undefined;
  let reportPath: string | undefined;
  let sarifPath: string | undefined;
  let failOnFindings = false;

  for (let i = 1; i < rest.length; i++) {
    const option = rest[i];
    if (['--cbom', '--report', '--sarif', '--evidence', '--mode'].includes(option) &&
        (!rest[i + 1] || rest[i + 1].startsWith('--'))) {
      process.stderr.write(`Missing value for ${option}\n`);
      return 2;
    }
    switch (option) {
      case '--evidence':
        evidencePath = rest[++i];
        break;
      case '--mode': {
        const requested = rest[++i];
        if (requested !== 'fast' && requested !== 'deep' && requested !== 'hybrid') {
          process.stderr.write('Expected scan mode fast, deep or hybrid\n');
          return 2;
        }
        mode = requested;
        break;
      }
      case '--cbom':
        cbomPath = rest[++i];
        break;
      case '--report':
        reportPath = rest[++i];
        break;
      case '--sarif':
        sarifPath = rest[++i];
        break;
      case '--fail-on-findings':
        failOnFindings = true;
        break;
      default:
        process.stderr.write(`Unknown option: ${rest[i]}\n${USAGE}`);
        return 2;
    }
  }

  const result = scan(target, mode);
  const vulnerable = result.findings.filter((f) => f.pattern.quantumVulnerable);

  console.log(
    `pqc-radar: scanned ${result.scannedFiles} files — ` +
      `${vulnerable.length} quantum-vulnerable or legacy protocol occurrences, ` +
      `${result.findings.filter((f) => f.pattern.legacyWeak).length} legacy hash occurrences, ` +
      `${result.materials.length} crypto-material files`,
  );

  if (result.diagnostics?.length) {
    console.error(`pqc-radar: ${result.diagnostics.length} coverage diagnostics`);
  }
  if (evidencePath) {
    writeFileSync(evidencePath, JSON.stringify(buildEvidence(result), null, 2));
    console.log(`Evidence written to ${evidencePath}`);
  }
  if (cbomPath) {
    writeFileSync(cbomPath, JSON.stringify(buildCbom(result), null, 2));
    console.log(`CBOM written to ${cbomPath}`);
  }
  if (reportPath) {
    writeFileSync(reportPath, buildReport(result));
    console.log(`Report written to ${reportPath}`);
  }
  if (sarifPath) {
    writeFileSync(sarifPath, JSON.stringify(buildSarif(result), null, 2));
    console.log(`SARIF written to ${sarifPath}`);
  }
  if (!cbomPath && !reportPath && !sarifPath && !evidencePath) {
    process.stdout.write(buildReport(result) + '\n');
  }

  if (result.diagnostics?.some((item) => item.file === '.' && (item.reason.startsWith('Cannot') || item.reason.startsWith('Target must'))) ||
      (failOnFindings && result.diagnostics?.some((item) => item.reason !== 'Symbolic link skipped'))) return 2;
  return failOnFindings && vulnerable.length > 0 ? 1 : 0;
}

main(process.argv.slice(2)).then((code) => {
  process.exitCode = code;
}).catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 2;
});

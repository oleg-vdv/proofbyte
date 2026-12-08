import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { corpus } from './corpus.mjs';
import { checkPolicy, readPolicy } from '../packages/pqc-radar/dist/policy.js';
import { scan } from '../packages/pqc-radar/dist/scanner.js';

const root = mkdtempSync(join(tmpdir(), 'proofbyte-benchmark-'));
const cases = corpus();
const policy = readPolicy({ name: 'regression', minimum_rsa_bits: 3072, prohibited: ['MD5', 'TLS-1.1'] });
const modes = process.argv.includes('--smoke') ? ['hybrid'] : ['fast', 'deep', 'hybrid'];
try {
  for (const item of cases) writeFileSync(join(root, item.file), item.source);
  for (const mode of modes) {
    const started = performance.now();
    const result = scan(root, mode);
    const elapsedMs = performance.now() - started;
    const found = new Map();
    for (const hit of result.findings) {
      if (!found.has(hit.file)) found.set(hit.file, []);
      found.get(hit.file).push(hit.evidence);
    }
    const metrics = {
      candidateLocation: score((e) => [e.algorithm, e.line]),
      verifiedLocation: score((e) => [e.algorithm, e.line], (e) => e.status === 'Statically verified'),
      resolvedParameters: score((e) => [e.algorithm, e.line, e.keySize], (e) => typeof e.keySize === 'number'),
      purposeAndLocation: score((e) => [e.algorithm, e.line, e.purpose]),
      policyDecision: compare(cases.map(item => ({
        expected: item.policyDecision && JSON.stringify([...item.policyDecision, item.expected.line]),
        actual: checkPolicy(found.get(item.file) ?? [], policy, '2026-12-08')
          .map(decision => JSON.stringify([decision.rule, decision.status, decision.evidence.line])),
      }))),
      statusAndLocation: score((e) => [e.algorithm, e.line, e.status]),
    };
    console.log(JSON.stringify({
      mode, scenarios: cases.length, elapsedMs: Math.round(elapsedMs),
      processPeakRssKiB: process.resourceUsage().maxRSS,
      coverage: result.coverage, diagnostics: result.diagnostics, metrics,
    }));
    if (process.argv.includes('--smoke') &&
        (Object.values(metrics).some(metric => metric.fp || metric.fn) || result.diagnostics.length)) process.exitCode = 1;

    function score(key, include = () => true) {
      return compare(cases.map(item => ({
        expected: item.expected && include(item.expected) ? JSON.stringify(key(item.expected)) : null,
        actual: (found.get(item.file) ?? []).filter(include).map(e => JSON.stringify(key(e))),
      })));
    }
    function compare(pairs) {
      let tp = 0, fp = 0, tn = 0, fn = 0;
      for (const { expected, actual } of pairs) {
        const match = expected !== null && actual.includes(expected);
        tp += Number(match);
        fp += actual.length - Number(match);
        tn += Number(expected === null && !actual.length);
        fn += Number(expected !== null && !match);
      }
      const precision = tp + fp ? tp / (tp + fp) : null;
      const recall = tp + fn ? tp / (tp + fn) : null;
      const f1 = precision === null || recall === null ? null :
        precision + recall ? 2 * precision * recall / (precision + recall) : 0;
      return { tp, fp, tn, fn, precision, recall, f1 };
    }
  }
} finally {
  rmSync(root, { recursive: true, force: true });
}

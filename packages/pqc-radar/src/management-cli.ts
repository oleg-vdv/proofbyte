import { writeFileSync } from 'node:fs';
import { cryptoDiff } from './crypto-diff.ts';
import { readDocument, readInventory } from './migration-inventory.ts';
import { migrationPlan, planCsv, planMarkdown } from './migration-plan.ts';
import { policyReport, policySarif, readPolicy } from './policy.ts';
import { riskSettings } from './quantum-risk.ts';

const options = {
  plan: ['--output', '--report', '--csv', '--context', '--horizon'],
  policy: ['--output', '--policy', '--baseline', '--sarif'],
  diff: ['--output', '--policy'],
};

export function runManagement(command: keyof typeof options, args: string[]) {
  const positionals = command === 'diff' ? 2 : 1;
  if (args.length < positionals || args.slice(0, positionals).some((arg) => arg.startsWith('--'))) {
    throw new Error(`Missing evidence inventory path for ${command}`);
  }
  const flags = new Map<string, string>();
  for (let i = positionals; i < args.length; i += 2) {
    const [flag, value] = args.slice(i, i + 2);
    if (!options[command].includes(flag) || flags.has(flag) || !value || value.startsWith('--')) {
      throw new Error(`Invalid option: ${flag}`);
    }
    flags.set(flag, value);
  }
  const stdoutOrFile = (result: unknown, writeStdout = true) => {
    const json = JSON.stringify(result, null, 2) + '\n';
    const output = flags.get('--output');
    if (output) writeFileSync(output, json);
    else if (writeStdout) process.stdout.write(json);
  };
  const assets = readInventory(readDocument(args[0]));
  if (command === 'plan') {
    const context = flags.get('--context');
    const scenario = flags.get('--horizon');
    const horizons = scenario ? [...new Set(scenario.split(',').map(Number))] : [5, 10, 15, 20];
    if (horizons.some((value) => !Number.isFinite(value) || value <= 0 || value > 100)) {
      throw new Error('Horizon must be greater than 0 and at most 100 years');
    }
    const plan = migrationPlan(assets, riskSettings(context ? readDocument(context, true) : undefined), horizons);
    const report = flags.get('--report');
    const csv = flags.get('--csv');
    if (report) writeFileSync(report, planMarkdown(plan));
    if (csv) writeFileSync(csv, planCsv(plan));
    stdoutOrFile(plan, !report && !csv);
    return 0;
  }
  const config = flags.get('--policy');
  const policy = config ? readPolicy(readDocument(config, true)) : undefined;
  if (command === 'diff') {
    stdoutOrFile(cryptoDiff(assets, readInventory(readDocument(args[1])), policy));
    return 0;
  }
  if (!policy) throw new Error('policy requires --policy <file>');
  const baseline = flags.get('--baseline');
  const report = policyReport(assets, policy, new Date().toISOString().slice(0, 10),
    baseline ? readInventory(readDocument(baseline)) : undefined);
  const sarif = flags.get('--sarif');
  if (sarif) writeFileSync(sarif, JSON.stringify(policySarif(report.decisions), null, 2));
  stdoutOrFile(report, !sarif);
  return report.gateFailed ? 1 : 0;
}

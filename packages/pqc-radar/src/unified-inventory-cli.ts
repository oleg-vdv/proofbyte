import { writeFileSync } from 'node:fs';
import { readDocument } from './migration-inventory.ts';
import { unifyInventory, type ReportType } from './unified-inventory.ts';

export function runUnify(args: string[]) {
  const allowed = new Set(['--source', '--ssh', '--pki', '--tls', '--deps', '--output']);
  const flags = new Map<string, string>();
  for (let i = 0; i < args.length; i += 2) {
    const [flag, value] = args.slice(i, i + 2);
    if (!allowed.has(flag) || flags.has(flag) || !value || value.startsWith('--')) throw new Error(`Invalid option: ${flag}`);
    flags.set(flag, value);
  }
  const reports: Partial<Record<ReportType, unknown>> = {};
  for (const type of ['source', 'ssh', 'pki', 'tls', 'deps'] as const) {
    const path = flags.get('--' + type);
    if (path) reports[type] = readDocument(path);
  }
  const json = JSON.stringify(unifyInventory(reports), null, 2) + '\n';
  if (Buffer.byteLength(json) > 16_000_000) throw new Error('Unified inventory exceeds the 16 MB input limit; split by project');
  const output = flags.get('--output');
  if (output) writeFileSync(output, json, { flag: 'wx', mode: 0o600 });
  else process.stdout.write(json);
  return 0;
}

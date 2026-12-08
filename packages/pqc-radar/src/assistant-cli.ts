import { writeFileSync } from 'node:fs';
import { draftMigration, ollamaProvider, recordReview } from './assistant.ts';
import { readDocument, readInventory } from './migration-inventory.ts';

export async function runAssistant(command: 'assist' | 'assist-review', args: string[]) {
  const [input, ...options] = args;
  if (!input || input.startsWith('--')) throw new Error('Expected an input JSON path');
  const allowed = command === 'assist' ? ['--asset', '--ollama-model', '--output'] :
    ['--reviewer', '--decision', '--note', '--output'];
  const flags = new Map<string, string>();
  for (let i = 0; i < options.length; i += 2) {
    const [flag, value] = options.slice(i, i + 2);
    if (!allowed.includes(flag) || flags.has(flag) || !value || value.startsWith('--')) throw new Error(`Invalid option: ${flag}`);
    flags.set(flag, value);
  }
  const output = flags.get('--output');
  const document = readDocument(input);
  const model = flags.get('--ollama-model');
  const result = command === 'assist'
    ? await draftMigration(readInventory(document), flags.get('--asset') ?? '', model ? ollamaProvider(model) : undefined)
    : recordReview(document, flags.get('--reviewer') ?? '', flags.get('--decision') ?? '', flags.get('--note') ?? '');
  const json = JSON.stringify(result, null, 2) + '\n';
  if (output) writeFileSync(output, json, { flag: 'wx', mode: 0o600 });
  else process.stdout.write(json);
  return 0;
}

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { basename } from 'node:path';

const read = path => JSON.parse(readFileSync(path, 'utf8'));
const labels = read(new URL('./labels.json', import.meta.url));
const algorithms = ['MD5', 'SHA-1'];

function score(path) {
  const bom = read(path);
  assert.equal(bom.bomFormat, 'CycloneDX');
  assert.ok(Array.isArray(bom.components));
  const hits = new Set();
  for (const component of bom.components) {
    if (component.type !== 'cryptographic-asset' || !algorithms.includes(component.name)) continue;
    for (const occurrence of component.evidence?.occurrences ?? []) {
      const file = basename(occurrence.location.replaceAll('\\', '/'));
      assert.ok(Object.hasOwn(labels, file), 'Unexpected scored file: ' + file);
      hits.add([file, component.name, occurrence.line].join(':'));
    }
  }
  const expected = new Set();
  let tn = 0;
  for (const [file, entries] of Object.entries(labels)) {
    for (const algorithm of algorithms) {
      const prefix = [file, algorithm, ''].join(':');
      if (entries[algorithm]) expected.add(prefix + entries[algorithm]);
      else if (![...hits].some(hit => hit.startsWith(prefix))) tn++;
    }
  }
  const missed = [...expected].filter(key => !hits.has(key));
  const extra = [...hits].filter(key => !expected.has(key));
  const tp = expected.size - missed.length;
  const fp = extra.length;
  const fn = missed.length;
  return {tp, fp, fn, tn, precision: hits.size ? tp / hits.size : null,
    recall: tp / expected.size, f1: 2 * tp / (2 * tp + fp + fn), missed, extra};
}

const [ours, theirs] = process.argv.slice(2);
console.log(JSON.stringify({proofbyte: score(ours), cbomkit: score(theirs)}, null, 2));

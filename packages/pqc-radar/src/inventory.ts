import { constants, closeSync, fstatSync, lstatSync, openSync, readdirSync, readSync } from 'node:fs';
import { basename, join, relative, sep } from 'node:path';

export interface Diagnostic { file: string; reason: string }
export interface Inventory<T> { records: T[]; diagnostics: Diagnostic[]; inspectedFiles: number }

export function inventory<T>(
  root: string, select: (name: string) => boolean,
  inspect: (data: Buffer, file: string, result: Inventory<T>) => void,
): Inventory<T> {
  const result: Inventory<T> = { records: [], diagnostics: [], inspectedFiles: 0 };
  const ignored = new Set(['.git', 'node_modules', 'vendor', 'dist', '.venv']);
  let remaining = 20_000;
  function scan(path: string, depth: number): void {
    if (remaining <= 0) return;
    remaining--;
    const file = (relative(root, path) || (depth === 0 ? '.' : basename(path))).split(sep).join('/');
    try {
      const stat = lstatSync(path);
      if (stat.isSymbolicLink()) {
        if (depth === 0 || select(basename(path))) result.diagnostics.push({ file, reason: 'Symbolic link skipped' });
        return;
      }
      if (stat.isDirectory()) {
        if (depth >= 32) {
          result.diagnostics.push({ file, reason: 'Directory depth limit reached' });
          return;
        }
        for (const entry of readdirSync(path).sort()) {
          if (!remaining) break;
          if (!ignored.has(entry)) scan(join(path, entry), depth + 1);
        }
      } else if (stat.isFile() && (depth === 0 || select(basename(path)))) {
        const name = depth === 0 ? basename(path) : file;
        const fd = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
        try {
          const opened = fstatSync(fd);
          if (!opened.isFile() || opened.size > 8_000_000) {
            result.diagnostics.push({ file: name, reason: 'File exceeds inventory read limits' });
            return;
          }
          const buffer = Buffer.allocUnsafe(opened.size + 1);
          let size = 0;
          while (size < buffer.length) {
            const read = readSync(fd, buffer, size, buffer.length - size, null);
            if (!read) break;
            size += read;
          }
          if (size !== opened.size) {
            result.diagnostics.push({ file: name, reason: 'File changed size while reading' });
            return;
          }
          result.inspectedFiles++;
          inspect(buffer.subarray(0, size), name, result);
        } finally {
          closeSync(fd);
        }
      } else if (depth === 0) result.diagnostics.push({ file, reason: 'Unsupported inventory target' });
    } catch {
      result.diagnostics.push({ file, reason: 'Could not read or parse inventory input' });
    }
  }
  scan(root, 0);
  if (remaining === 0) result.diagnostics.push({ file: '.', reason: 'Entry limit reached' });
  return result;
}

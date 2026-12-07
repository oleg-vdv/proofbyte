const legacy = new Set(['sslv3', 'tlsv1', 'tlsv1.0', 'tlsv1.1']);
const valid = new Set([...legacy, 'tlsv1.2', 'tlsv1.3']);

export function tlsProtocols(text: string): { line: number; endLine: number; protocols: string[] }[] {
  const lines = text.split(/\r?\n/);
  const results = [];
  for (let i = 0; i < lines.length; i++) {
    const match = /^\s*(ssl_protocols|SSLProtocol)\s+([^#]+)/i.exec(lines[i]);
    if (!match) continue;
    const start = i;
    let args = match[2];
    const nginx = match[1].toLowerCase() === 'ssl_protocols';
    if (nginx) {
      const fragments = [args];
      let terminated = args.includes(';');
      while (!terminated && i + 1 < lines.length) {
        const next = lines[i + 1].split('#', 1)[0].trim();
        if (next && !next.replace(/;$/, '').trim().split(/\s+/).every((token) => valid.has(token.toLowerCase()))) break;
        fragments.push(next);
        terminated = next.endsWith(';');
        i++;
      }
      if (!terminated) continue;
      args = fragments.join(' ').split(';', 1)[0];
    }
    const tokens = args.trim().toLowerCase().split(/\s+/);
    if (tokens.some((token) => {
      const name = nginx ? token : token.replace(/^[+-]/, '');
      return !valid.has(name) && (nginx || name !== 'all');
    })) continue;

    const explicit = new Set<string>();
    for (const token of tokens) {
      const name = token.replace(/^[+-]/, '').replace(/^tlsv1\.0$/, 'tlsv1');
      if (token.startsWith('-')) {
        if (name === 'all') explicit.clear();
        else explicit.delete(name);
      } else if (legacy.has(name)) {
        explicit.add(name);
      }
    }
    if (explicit.size) results.push({ line: start + 1, endLine: i + 1, protocols: [...explicit].sort() });
  }
  return results;
}

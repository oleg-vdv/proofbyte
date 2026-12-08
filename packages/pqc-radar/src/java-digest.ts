import { parser } from '@lezer/java';
import type { SyntaxNode } from '@lezer/common';
import { evidence } from './evidence.ts';
import { PATTERNS } from './patterns.ts';
import type { Finding } from './scanner.ts';

const digestRules = new Map(PATTERNS.filter(rule => ['md5', 'sha1'].includes(rule.id))
  .map(rule => [rule.algorithm, rule]));

function children(node: SyntaxNode): SyntaxNode[] {
  const result = [];
  for (let child = node.firstChild; child; child = child.nextSibling) {
    if (!child.name.endsWith('Comment')) result.push(child);
  }
  return result;
}

function argumentsOf(call: SyntaxNode) {
  const list = call.getChild('ArgumentList');
  return list ? children(list).filter(n => !['(', ',', ')'].includes(n.name)) : [];
}

export function javaDigests(file: string, text: string) {
  const findings: Finding[] = [];
  const tree = parser.parse(text);
  let malformed = false;
  tree.iterate({ enter(node) { if (node.type.isError) malformed = true; } });
  if (malformed) return { findings, malformed };
  const read = (n: SyntaxNode | null) => n ? text.slice(n.from, n.to) : '';
  const imported = tree.topNode.getChildren('ImportDeclaration').some(n =>
    !n.getChild('static') && !n.getChild('Asterisk') && read(n.getChild('ScopedIdentifier')) === 'java.security.MessageDigest');
  const lines = [0];
  for (let i = 0; i < text.length; i++) if (text[i] === '\n') lines.push(i + 1);
  function add(arg: SyntaxNode, context: string) {
    if (arg.name !== 'StringLiteral') return;
    const value = read(arg).slice(1, -1).toUpperCase();
    const rule = digestRules.get(value === 'SHA1' ? 'SHA-1' : value);
    if (!rule) return;
    let low = 0, high = lines.length;
    while (low + 1 < high) {
      const mid = (low + high) >>> 1;
      if (lines[mid] <= arg.from) low = mid;
      else high = mid;
    }
    const line = low + 1;
    findings.push({ file, line, pattern: rule, snippet: '', evidence: evidence({
      file, line, column: arg.from - lines[low] + 1, ruleId: rule.id, algorithm: rule.algorithm,
      language: 'Java', library: 'java.security.MessageDigest', primitive: rule.primitive,
      purpose: 'hash', source: 'ast_call', confidence: 'MEDIUM', status: 'Candidate', context,
      rationale: 'Java syntax links a digest literal to a JCA factory directly or via one same-class parameter. Full Java type resolution is unavailable.',
    }) });
  }
  // A local declaration can hide the imported JCA type even in expression position.
  let shadowed = false;
  tree.iterate({enter(n) {
    if (n.name === 'Definition' && read(n.node) === 'MessageDigest') shadowed = true;
  }});
  for (const cls of tree.topNode.getChildren('ClassDeclaration')) {
    const body = cls.getChild('ClassBody');
    if (!body) continue;
    const className = read(cls.getChild('Definition'));
    const methods = children(body).filter(n => ['MethodDeclaration', 'ConstructorDeclaration'].includes(n.name));
    const wrappers = new Map<string, number>();
    const seen = new Set<string>();
    const ambiguous = new Set<string>();
    const calls: SyntaxNode[] = [];
    for (const method of methods) {
      const name = method.name === 'ConstructorDeclaration' ? 'new ' + className : read(method.getChild('Definition'));
      const parameters = method.getChild('FormalParameters')!.getChildren('FormalParameter');
      const signature = name + '/' + parameters.length;
      if (seen.has(signature)) ambiguous.add(signature);
      seen.add(signature);
      const methodBody = method.getChild('Block') ?? method.getChild('ConstructorBody');
      if (!methodBody) continue;
      const forwarded = new Set<number>();
      const assigned = new Set<string>();
      methodBody.cursor().iterate(n => {
        if (['ClassBody', 'ClassDeclaration', 'LambdaExpression'].includes(n.name)) return false;
        const node = n.node;
        if (n.name === 'AssignmentExpression') assigned.add(read(node.firstChild));
        if (n.name !== 'MethodInvocation' && n.name !== 'ObjectCreationExpression') return;
        calls.push(node);
        if (read(node.getChild('MethodName')) !== 'getInstance') return;
        const receiver = read(node.firstChild);
        if (receiver !== 'java.security.MessageDigest' && !(receiver === 'MessageDigest' && imported && !shadowed)) return;
        const args = argumentsOf(node);
        if (args.length !== 1) return;
        add(args[0], 'MessageDigest.getInstance');
        if (args[0].name !== 'Identifier') return;
        const index = parameters.findIndex(p => read(p.getChild('Definition')) === read(args[0]) &&
          read(p.getChild('TypeName')) === 'String');
        if (index >= 0) forwarded.add(index);
      });
      if (forwarded.size === 1 && method.getChild('Modifiers')?.getChild('private')) {
        const [index] = forwarded;
        if (!assigned.has(read(parameters[index].getChild('Definition')))) wrappers.set(signature, index);
      }
    }
    for (const call of calls) {
      const name = call.name === 'ObjectCreationExpression' ? 'new ' + read(call.getChild('TypeName')) :
        call.firstChild?.name === 'MethodName' ? read(call.firstChild) : '';
      const args = argumentsOf(call);
      const key = name + '/' + args.length;
      const index = wrappers.get(key);
      if (index !== undefined && !ambiguous.has(key)) add(args[index], name + ' → MessageDigest.getInstance');
    }
  }
  return { findings, malformed };
}

import ts from 'typescript-ast';
import { evidence } from './evidence.ts';
import { UNKNOWN, registryEntry } from './registry.ts';
import { PATTERNS, type CryptoPattern } from './patterns.ts';
import type { Finding } from './scanner.ts';

export const JS_TS = new Set(['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts']);

const keyPairs = new Map([
  ['rsa', 'RSA'], ['rsa-pss', 'RSA-PSS'], ['ec', 'ECC'], ['ed25519', 'Ed25519'],
  ['x25519', 'X25519'], ['dsa', 'DSA'], ['dh', 'DH'], ['ml-kem-768', 'ML-KEM'],
  ['ml-kem-512', 'ML-KEM'], ['ml-kem-1024', 'ML-KEM'],
  ['ml-dsa-44', 'ML-DSA'], ['ml-dsa-65', 'ML-DSA'], ['ml-dsa-87', 'ML-DSA'],
]);
const hashes = new Map([
  ['md5', 'MD5'], ['sha1', 'SHA-1'], ['sha256', 'SHA-2'], ['sha384', 'SHA-2'],
  ['sha512', 'SHA-2'], ['sha3-256', 'SHA-3'], ['sha3-384', 'SHA-3'], ['sha3-512', 'SHA-3'],
]);
const sources = new Set(['crypto', 'node:crypto']);
const legacyIds = new Map([
  ['RSA', 'rsa-keygen'], ['RSA-PSS', 'rsa-signature'], ['ECDH', 'ec-keygen'],
  ['ECC', 'ec-keygen'], ['DSA', 'dsa'], ['DH', 'dh'], ['MD5', 'md5'], ['SHA-1', 'sha1'],
]);

export const semanticRules: CryptoPattern[] = [...new Set([
  ...keyPairs.values(), ...hashes.values(), 'ECDH', UNKNOWN,
])].map((algorithm) => {
  const id = legacyIds.get(algorithm) ?? `node-${algorithm.toLowerCase()}`;
  const existing = PATTERNS.find((pattern) => pattern.id === id);
  const reference = registryEntry(algorithm);
  return {
    id, algorithm, regex: /(?!) /,
    primitive: reference?.purpose === 'key-encapsulation' ? 'key-agreement' :
      (reference?.purpose ?? UNKNOWN) as CryptoPattern['primitive'],
    quantumVulnerable: reference?.quantumRisk.startsWith('Vulnerable') ?? false,
    recommendation: reference?.recommendation ?? 'Resolve the algorithm and parameters before assessment',
    legacyWeak: existing?.id === 'md5' || existing?.id === 'sha1',
  };
});
const byAlgorithm = new Map(semanticRules.map((rule) => [rule.algorithm, rule]));

export const starExport = Symbol('star export');

export function localModuleInfo(file: string, text: string) {
  const imports = ts.preProcessFile(text).importedFiles;
  const needsLocal = imports.some(item => /^\.{1,2}\//.test(item.fileName));
  const bindings = new Map<string | typeof starExport, { module: string; name: string } | null>();
  if (imports.length && text.includes('export')) {
    const source = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true);
    const localExports = new Set<string>();
    for (const stmt of source.statements) {
      if (ts.isFunctionDeclaration(stmt) || ts.isClassDeclaration(stmt) || ts.isVariableStatement(stmt)) {
        if (!stmt.modifiers?.some(mod => mod.kind === ts.SyntaxKind.ExportKeyword)) continue;
        if (stmt.modifiers.some(mod => mod.kind === ts.SyntaxKind.DefaultKeyword)) localExports.add('default');
        else if (ts.isVariableStatement(stmt)) {
          for (const decl of stmt.declarationList.declarations) {
            if (!ts.isIdentifier(decl.name)) return { needsLocal };
            localExports.add(decl.name.text);
          }
        } else if (stmt.name) localExports.add(stmt.name.text);
        continue;
      }
      if (!ts.isExportDeclaration(stmt) || stmt.isTypeOnly || !stmt.moduleSpecifier ||
          !ts.isStringLiteral(stmt.moduleSpecifier)) return { needsLocal };
      if (!stmt.exportClause) {
        const previous = bindings.get(starExport);
        if (previous === undefined) bindings.set(starExport, { module: stmt.moduleSpecifier.text, name: '' });
        else if (previous?.module !== stmt.moduleSpecifier.text) bindings.set(starExport, null);
        continue;
      }
      if (!ts.isNamedExports(stmt.exportClause)) return { needsLocal };
      for (const spec of stmt.exportClause.elements) {
        if (spec.isTypeOnly) continue;
        if (bindings.has(spec.name.text)) return { needsLocal };
        bindings.set(spec.name.text, { module: stmt.moduleSpecifier.text, name: (spec.propertyName ?? spec.name).text });
      }
    }
    for (const name of localExports) bindings.set(name, null);
  }
  return { needsLocal, bindings };
}

export function semanticScan(file: string, text: string, resolveLocal?: (module: string, name: string) => string | undefined): { findings: Finding[]; malformed: boolean } {
  const source = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true);
  const options = { allowJs: true, noLib: true, noResolve: true };
  // The host serves only the supplied source. Discovery never loads project configs or imports.
  const host = ts.createCompilerHost(options);
  host.getSourceFile = (name) => name === file ? source : undefined;
  host.fileExists = (name) => name === file;
  host.readFile = (name) => name === file ? text : undefined;
  host.getCurrentDirectory = () => '';
  host.getCanonicalFileName = (name) => name;
  const program = ts.createProgram([file], options, host);
  if (program.getSyntacticDiagnostics(source).length) return { findings: [], malformed: true };
  const checker = program.getTypeChecker();
  const findings: Finding[] = [];

  function initializer(identifier: ts.Identifier): ts.Expression | undefined {
    const declarations = checker.getSymbolAtLocation(identifier)?.declarations;
    const declaration = declarations?.length === 1 ? declarations[0] : undefined;
    if (declaration && ts.isVariableDeclaration(declaration) &&
        ts.isIdentifier(declaration.name) && declaration.getEnd() < identifier.getStart(source) &&
        ts.isVariableDeclarationList(declaration.parent) &&
        (declaration.parent.flags & ts.NodeFlags.Const)) return declaration.initializer;
  }

  function literal(node: ts.Expression | undefined, budget = 24): string | number | undefined {
    if (!node || budget === 0) return;
    if (ts.isStringLiteralLike(node)) return node.text;
    if (ts.isNumericLiteral(node)) return Number(node.text);
    if (ts.isIdentifier(node)) return literal(initializer(node), budget - 1);
    if (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isSatisfiesExpression(node)) {
      return literal(node.expression, budget - 1);
    }
    if (ts.isConditionalExpression(node)) {
      if (!ts.isLiteralExpression(node.whenTrue) || !ts.isLiteralExpression(node.whenFalse)) return;
      const yes = literal(node.whenTrue, budget - 1);
      const no = literal(node.whenFalse, budget - 1);
      if (yes === no) return yes;
    }
  }

  function replacesLoader(node: ts.Node): boolean {
    if (ts.isBinaryExpression(node) && ts.isIdentifier(node.left) && node.left.text === 'require' &&
        node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && node.operatorToken.kind <= ts.SyntaxKind.LastAssignment) return true;
    return ts.forEachChild(node, replacesLoaderOrContinue) ?? false;
  }
  function replacesLoaderOrContinue(node: ts.Node): true | undefined {
    return replacesLoader(node) || undefined;
  }
  const commonJsLoader = /\.c[jt]s$/i.test(file) && !replacesLoader(source);

  function requiredCrypto(node: ts.Expression | undefined): boolean {
    if (!commonJsLoader || !node || !ts.isCallExpression(node) ||
        !ts.isIdentifier(node.expression) || node.expression.text !== 'require' ||
        node.arguments.length !== 1 || !ts.isStringLiteral(node.arguments[0]) ||
        !sources.has(node.arguments[0].text)) return false;
    // A source-local function or parameter named require is not Node's loader.
    return !checker.getSymbolAtLocation(node.expression)?.declarations?.length;
  }

  function api(node: ts.Expression, budget = 24): string | undefined {
    if (budget === 0) return;
    if (ts.isPropertyAccessExpression(node) && requiredCrypto(node.expression)) return node.name.text;
    if (ts.isPropertyAccessExpression(node) && ts.isIdentifier(node.expression)) {
      if (requiredCrypto(initializer(node.expression))) return node.name.text;
      const declaration = checker.getSymbolAtLocation(node.expression)?.declarations?.[0];
      const clause = declaration && (ts.isNamespaceImport(declaration) ? declaration.parent :
        ts.isImportClause(declaration) ? declaration : undefined);
      if (clause && !clause.isTypeOnly && ts.isImportDeclaration(clause.parent) &&
          ts.isStringLiteral(clause.parent.moduleSpecifier) && sources.has(clause.parent.moduleSpecifier.text)) {
        return node.name.text;
      }
    }
    if (!ts.isIdentifier(node)) return;
    const declaration = checker.getSymbolAtLocation(node)?.declarations?.[0];
    if (declaration && ts.isBindingElement(declaration) && ts.isObjectBindingPattern(declaration.parent) &&
        !declaration.dotDotDotToken && !declaration.initializer) {
      const variable = declaration.parent.parent;
      const property = declaration.propertyName ?? declaration.name;
      if (ts.isVariableDeclaration(variable) && ts.isVariableDeclarationList(variable.parent) &&
          (variable.parent.flags & ts.NodeFlags.Const) && variable.end < node.getStart(source) &&
          ts.isIdentifier(property) && requiredCrypto(variable.initializer)) return property.text;
    }
    if (declaration && ts.isImportSpecifier(declaration)) {
      const clause = declaration.parent.parent;
      const module = clause.parent.moduleSpecifier;
      if (!declaration.isTypeOnly && !clause.isTypeOnly && ts.isStringLiteral(module) ) {
        const name = (declaration.propertyName ?? declaration.name).text;
        return sources.has(module.text) ? name : resolveLocal?.(module.text, name);
      }
    }
    const init = initializer(node);
    if (init) return api(init, budget - 1);
  }

  function visit(node: ts.Node): void {
    if (ts.isCallExpression(node)) {
      const name = api(node.expression);
      const table = name === 'generateKeyPair' || name === 'generateKeyPairSync' ? keyPairs :
        name === 'createHash' ? hashes : undefined;
      if (table || name === 'createECDH' || name === 'createDiffieHellman') {
        const value = literal(node.arguments[0]);
        const algorithm = table ? (typeof value === 'string' ? table.get(value) : undefined) :
          name === 'createECDH' ? 'ECDH' : 'DH';
        const pattern = byAlgorithm.get(algorithm ?? UNKNOWN)!;
        const start = source.getLineAndCharacterOfPosition(node.getStart(source));
        const end = source.getLineAndCharacterOfPosition(node.getEnd());
        const params = node.arguments[1];
        const modulus = params && ts.isObjectLiteralExpression(params) && params.properties.every((prop) => ts.isPropertyAssignment(prop) &&
            (ts.isIdentifier(prop.name) || ts.isStringLiteral(prop.name))) ?
          params.properties.findLast((prop) => ts.isPropertyAssignment(prop) && (ts.isIdentifier(prop.name) || ts.isStringLiteral(prop.name)) &&
            prop.name.text === 'modulusLength') : undefined;
        const bits = modulus && ts.isPropertyAssignment(modulus) ? literal(modulus.initializer) : undefined;
        const location = { file, line: start.line + 1 };
        findings.push({
          ...location, pattern, snippet: '',
          evidence: evidence({
            ...location, endLine: end.line + 1, column: start.character + 1,
            language: /\.[cm]?tsx?$/.test(file) ? 'TypeScript' : 'JavaScript',
            ruleId: pattern.id, algorithm: pattern.algorithm, primitive: pattern.primitive,
            purpose: registryEntry(pattern.algorithm)?.purpose ?? UNKNOWN,
            library: 'node:crypto', context: name,
            keySize: (algorithm === 'RSA' || algorithm === 'RSA-PSS') && typeof bits === 'number' &&
              Number.isSafeInteger(bits) && bits > 0 ? bits : UNKNOWN,
            source: algorithm && node.arguments[0] && ts.isIdentifier(node.arguments[0]) ?
              'dataflow_resolved' : 'resolved_symbol',
            confidence: algorithm ? 'HIGH' : 'MEDIUM',
            status: algorithm ? 'Statically verified' : 'Unknown',
            rationale: algorithm ? 'Resolved an imported binding to a Node crypto API' :
              'Resolved a Node crypto API; algorithm value is dynamic or outside the registry mapping',
          }),
        });
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(source);
  return { findings, malformed: false };
}

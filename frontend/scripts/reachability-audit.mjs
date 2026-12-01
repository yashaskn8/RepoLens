/** Read-only compiler-based inventory of frontend modules, exports and CSS candidates. */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const slash = value => value.split(path.sep).join('/');
const isEntry = name => /^(?:app\/(?:.*\/)?(?:page|layout|template|default|loading|error|global-error|not-found|route)\.[jt]sx?|(?:middleware|instrumentation|instrumentation-client)\.[jt]s)$/.test(name);

function canonical(checker, symbol) {
  if (!symbol || !(symbol.flags & ts.SymbolFlags.Alias)) return symbol;
  try { return checker.getAliasedSymbol(symbol); } catch { return undefined; }
}

export function auditFrontend(root) {
  root = path.resolve(root);
  const src = path.join(root, 'src');
  const config = ts.readConfigFile(path.join(root, 'tsconfig.json'), ts.sys.readFile);
  if (config.error) throw new Error(ts.flattenDiagnosticMessageText(config.error.messageText, '\n'));
  const parsed = ts.parseJsonConfigFileContent(config.config, ts.sys, root);
  if (parsed.errors.length) throw new Error(parsed.errors.map(d => ts.flattenDiagnosticMessageText(d.messageText, '\n')).join('\n'));
  const options = {...parsed.options, noEmit: true, incremental: false, noUnusedLocals: true, noUnusedParameters: true, allowUnreachableCode: false};
  const program = ts.createProgram(parsed.fileNames, options);
  const checker = program.getTypeChecker();
  const files = program.getSourceFiles().filter(f => path.resolve(f.fileName).startsWith(src + path.sep));
  const byName = new Map(files.map(f => [path.resolve(f.fileName), f]));
  const rel = f => slash(path.relative(root, f.fileName));
  const entry = f => isEntry(slash(path.relative(src, f.fileName)));
  const edges = new Map(files.map(f => [f, new Set()]));
  const references = new Map();
  for (const file of files) {
    const walk = node => {
      let literal;
      if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) literal = node.moduleSpecifier;
      if (ts.isCallExpression(node) && (node.expression.kind === ts.SyntaxKind.ImportKeyword ||
        (ts.isIdentifier(node.expression) && node.expression.text === 'require'))) literal = node.arguments[0];
      if (literal && ts.isStringLiteralLike(literal)) {
        const resolution = ts.resolveModuleName(literal.text, file.fileName, options, ts.sys).resolvedModule;
        const target = resolution && byName.get(path.resolve(resolution.resolvedFileName));
        if (target) edges.get(file).add(target);
      }
      if (ts.isIdentifier(node)) {
        const symbol = canonical(checker, checker.getSymbolAtLocation(node));
        if (symbol) {
          if (!references.has(symbol)) references.set(symbol, new Set());
          references.get(symbol).add(file);
        }
      }
      ts.forEachChild(node, walk);
    };
    walk(file);
  }
  const roots = files.filter(entry), reachable = new Set(roots), queue = [...roots];
  while (queue.length) {
    for (const target of edges.get(queue.pop())) {
      if (!reachable.has(target)) { reachable.add(target); queue.push(target); }
    }
  }
  const codes = new Set([6133, 6138, 6192, 6196, 6198, 6199, 7027]);
  const diagnostics = program.getSemanticDiagnostics()
    .filter(d => d.file && byName.has(path.resolve(d.file.fileName)) && codes.has(d.code))
    .map(d => ({path: rel(d.file), line: d.file.getLineAndCharacterOfPosition(d.start ?? 0).line + 1,
      code: d.code, message: ts.flattenDiagnosticMessageText(d.messageText, '\n')}));
  const exports = [];
  let examined = 0;
  for (const file of files) {
    const mod = checker.getSymbolAtLocation(file) || file.symbol;
    if (!mod) continue;
    for (const exported of checker.getExportsOfModule(mod)) {
      examined++;
      if (entry(file)) continue;
      const symbol = canonical(checker, exported);
      const outside = [...(references.get(symbol) ?? [])].some(f => f !== file && reachable.has(f));
      if (!outside) {
        const declaration = exported.declarations?.find(n => n.getSourceFile() === file);
        exports.push({path: rel(file), name: exported.name,
          line: declaration ? file.getLineAndCharacterOfPosition(declaration.getStart(file)).line + 1 : null});
      }
    }
  }
  const cssFiles = ts.sys.readDirectory(src, ['.css']);
  const css = [], reachableText = [...reachable].map(f => f.text).join('\n'), allText = files.map(f => f.text).join('\n');
  let classes = 0;
  for (const filename of cssFiles) {
    const source = fs.readFileSync(filename, 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');
    const names = new Set();
    for (const match of source.matchAll(/([^{};]+)\{/g)) {
      for (const c of match[1].matchAll(/\.([A-Za-z_][\w-]*)/g)) names.add(c[1]);
    }
    classes += names.size;
    for (const name of [...names].sort()) {
      const token = new RegExp('(^|[^\\w-])' + name + '(?![\\w-])');
      if (!token.test(reachableText)) css.push({path: slash(path.relative(root, filename)), name,
        category: token.test(allText) ? 'only_outside_static_entry_graph' : 'no_literal_source_reference'});
    }
  }
  const disconnected = files.filter(f => !reachable.has(f)).map(rel).sort();
  return {
    scope: 'frontend/src compiler sources and CSS',
    summary: {source_files: files.length, source_lines: files.reduce((n,f) => n + f.text.split('\n').length, 0),
      possible_entrypoints: roots.length, module_candidates: disconnected.length,
      compiler_unused_diagnostics: diagnostics.length, exports_examined: examined,
      export_candidates: exports.length, css_files: cssFiles.length, css_classes_examined: classes, css_candidates: css.length},
    limitations: ['Static import paths include type-only references and may miss computed imports.',
      'Cross-file symbol references do not prove execution. CSS literal matches may miss computed classes.',
      'Test and framework entry points outside src require review. This is not a deletion list.'],
    entrypoints: roots.map(rel).sort(), disconnected_modules: disconnected,
    compiler_diagnostics: diagnostics, export_candidates: exports, css_candidates: css,
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const output = path.resolve(process.argv[2] || 'frontend-reachability.json');
  const report = auditFrontend(root);
  fs.mkdirSync(path.dirname(output), {recursive: true});
  fs.writeFileSync(output, JSON.stringify(report, null, 2) + '\n');
  console.log(JSON.stringify(report.summary));
  for (const name of report.disconnected_modules) console.log('Disconnected module candidate: ' + name);
  for (const d of report.compiler_diagnostics.slice(0,40)) console.log(d.path + ':' + d.line + ' TS' + d.code + ' ' + d.message);
  if (report.compiler_diagnostics.length) process.exitCode = 1;
}

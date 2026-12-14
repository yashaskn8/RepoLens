"""Closed-world, bounded cross-module Python value/control-dependence navigation.

The resolver assumes repository-root imports, not the runtime import environment.
No target source is executed. Unsupported modules or bindings abstain.
"""
import ast
import hashlib
import re
from dataclasses import dataclass

from app.agent_runtime.deepresolve_slice import MAX_AST, MAX_DEPTH, MAX_SITES, MAX_SOURCE, MAX_STEPS, Unsupported

MAX_FILES = 8
MAX_BYTES = 4 * MAX_SOURCE
MAX_LOOKUPS = 32
MAX_BRANCH_STATES = 32


def valid_path(path):
    return isinstance(path, str) and len(path) <= 512 and bool(re.fullmatch(
        r"(?:[A-Za-z_][A-Za-z0-9_]*/){0,7}[A-Za-z_][A-Za-z0-9_]*\.py", path))


def resolve_repository_module(name, caller, present, inert):
    """Resolve one unambiguous repository-root module or ordinary package."""
    dots = len(name) - len(name.lstrip('.'))
    parts = name[dots:].split('.')
    if not all(re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', p) for p in parts):
        raise Unsupported()
    if dots:
        package = caller.split('/')[:-1]
        if dots > len(package):
            raise Unsupported()
        parts = package[:len(package) - dots + 1] + parts
    if not 1 <= len(parts) <= 8:
        raise Unsupported()
    base = '/'.join(parts)
    candidates = [path for path in (base + '.py', base + '/__init__.py') if present(path)]
    if len(candidates) != 1:
        raise Unsupported()
    for i in range(1, len(parts)):
        parent = '/'.join(parts[:i])
        init = parent + '/__init__.py'
        if present(parent + '.py') or not present(init) or not inert(init):
            raise Unsupported()
    return candidates[0]


@dataclass(frozen=True, order=True)
class ModuleSite:
    path: str
    line: int
    context: tuple[tuple[str, int, int], ...] = ()


def link_imported_calls(entry, tree, paths, load):
    """Give an attested, passive helper module a separate lexical namespace.

    This is a projection for the two existing replays. No import is executed.
    Only one flat dependency is admitted. Virtual line numbers are reversible,
    so traces from different files cannot accidentally alias one another.
    """
    import sys
    from copy import deepcopy
    from types import CodeType

    from app.agent_runtime.deepresolve_function_scope import (
        ANNOTATION_NAMES, MAX_MODULE_NODES, ModuleBindings, closed_functions,
    )

    if not valid_path(entry) or "/" in entry or entry not in paths:
        return None
    imports = [s for s in tree.body if isinstance(s, (ast.Import, ast.ImportFrom))
               and not (isinstance(s, ast.ImportFrom) and not s.level and s.module == "__future__")]
    if len(imports) != 1 or not closed_functions(tree):
        return None
    statement, = imports
    if len(statement.names) != 1 or getattr(statement, "level", 0):
        return None
    alias, = statement.names
    direct = isinstance(statement, ast.ImportFrom)
    name = statement.module if direct else alias.name
    if not name or "." in name or name in sys.stdlib_module_names:
        return None
    dep = resolve_repository_module(name, entry, paths.__contains__, lambda _: False)
    if dep == entry or dep != name + ".py":
        return None
    other = load(dep)
    if other is None or not all(getattr(t, "_source_sha256", None) for t in (tree, other)):
        return None
    exports = closed_functions(other)
    if not exports or direct and alias.name not in exports:
        return None
    if any(isinstance(s, ast.Import) or isinstance(s, ast.ImportFrom) and (s.level or s.module != "__future__")
           for s in other.body):
        return None
    # A generated name must not collide with a parameter, binding or lookup.
    bound = alias.asname or alias.name
    prefix = "_linked_"
    budget = MAX_MODULE_NODES
    for unit in tree, other:
        symbols = ModuleBindings()
        symbols.visit(unit)
        if symbols.names & (ANNOTATION_NAMES | {"len", "range"}):
            return None  # Projecting functions must not erase a shadowing module binding.
        for node in ast.walk(unit):
            budget -= 1
            if budget < 0 or any(isinstance(value, str) and value.startswith(prefix)
                                 for _, value in ast.iter_fields(node)):
                return None
    offset = max(n.end_lineno for n in tree.body)
    linked = deepcopy(tree)
    helpers = deepcopy(other)
    names = {key: prefix + key for key in exports}
    entered = False
    for unit, dependency in ((linked, False), (helpers, True)):
        # CPython decides local vs global over the entire lexical scope, even
        # for assignments after a return. Do not resolve a local as an import.
        code = compile(unit, "<attested-module>", "exec", dont_inherit=True, optimize=0)
        scopes = {c.co_firstlineno: c for c in code.co_consts if isinstance(c, CodeType)}
        for fn in closed_functions(unit).values():
            scope = scopes.get(fn.lineno)
            if scope is None or scope.co_name != fn.name or scope.co_freevars or scope.co_cellvars:
                return None
            local = set(scope.co_varnames)
            if dependency:
                # A free name in the helper may never be captured from the caller.
                if set(scope.co_names) - names.keys() - {"len", "range"}:
                    return None
                fn.name = names[fn.name]
            for node in ast.walk(fn):
                if not isinstance(node, ast.Call):
                    continue
                callee = node.func
                if isinstance(callee, ast.Name) and callee.id not in local:
                    if dependency and callee.id in names:
                        callee.id = names[callee.id]
                    elif not dependency and direct and callee.id == bound:
                        callee.id = names[alias.name]
                        entered = True
                elif (not dependency and not direct and isinstance(callee, ast.Attribute)
                      and isinstance(callee.value, ast.Name) and callee.value.id == bound
                      and bound not in local and callee.attr in names):
                    node.func = ast.copy_location(ast.Name(id=names[callee.attr], ctx=ast.Load()), callee)
                    entered = True
    if not entered:
        return None
    ast.increment_lineno(helpers, offset)
    linked.body.extend(fn for fn in helpers.body if isinstance(fn, ast.FunctionDef))
    return linked, dep, other, statement.lineno, offset


def _identity_provider(tree, exported):
    """Prove an identity return, or a fresh NullTranslations default.

    Invalidating the lookup, changing the catalog or introducing an arbitrary
    top-level call invalidates the summary. The wrapper is never executed.
    """
    from app.agent_runtime.deepresolve_numeric_witness import _declarations
    from app.agent_runtime.deepresolve_output import _compiles
    from app.agent_runtime.deepresolve_function_scope import passive_signature

    if not _compiles(tree):
        return None
    declarations = _declarations(tree)
    if declarations.keys() & {"*", "AttributeError", "KeyError", "__builtins__"}:
        return None
    local, catalog, functions = {}, {}, {}
    seen = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
            continue
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            names = [a.asname or a.name.split(".")[0] for a in stmt.names]
        elif isinstance(stmt, ast.FunctionDef) and not stmt.decorator_list and passive_signature(stmt):
            names = [stmt.name]
            functions[stmt.name] = stmt
        elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            if isinstance(stmt, ast.Assign) and len(stmt.targets) != 1:
                return None
            target = stmt.targets[0] if isinstance(stmt, ast.Assign) else stmt.target
            if not isinstance(target, ast.Name):
                return None
            names = [target.id]
            expr = stmt.value
            if isinstance(expr, ast.Dict) and len(expr.keys) == 1 and ast.literal_eval(expr.keys[0]) is None:
                factory, = expr.values
                expect, table = "gettext.NullTranslations", catalog
            elif isinstance(expr, ast.Call):
                factory, expect, table = expr, "threading.local", local
            else:
                ast.literal_eval(expr)
                factory = None
            if factory:
                if not isinstance(factory, ast.Call) or factory.args or factory.keywords:
                    return None
                obj = factory.func
                key = obj.value if isinstance(obj, ast.Attribute) else obj
                if not isinstance(key, ast.Name) or key.id not in seen:
                    return None
                kind, binding = declarations.get(key.id, (None, None))
                if isinstance(obj, ast.Attribute) and binding:
                    binding = f"{binding}.{obj.attr}"
                if kind != "symbol" or binding != expect:
                    return None
                table[target.id] = stmt.lineno
        else:
            return None
        if seen.intersection(names) or len(set(names)) != len(names):
            return None
        seen.update(names)

    def body(fn, argc):
        args = fn.args
        if (len(args.args) != argc or args.posonlyargs or args.kwonlyargs or args.vararg or args.kwarg
                or args.defaults or getattr(fn, "type_params", ())):
            raise Unsupported()
        statement, = fn.body[1:] if ast.get_docstring(fn) is not None else fn.body
        return statement

    fn = functions[exported]
    target = body(fn, 1)
    param = fn.args.args[0].arg
    if not isinstance(target, ast.Return):
        return None
    call = target.value
    if isinstance(call, ast.Name) and call.id == param:
        return [target.lineno]
    if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and call.func.attr == "gettext"
            and not call.keywords and len(call.args) == 1 and isinstance(call.args[0], ast.Name)
            and call.args[0].id == param):
        return None
    get = call.func.value
    if (not isinstance(get, ast.Call) or get.args or get.keywords or not isinstance(get.func, ast.Name)
            or get.func.id == param):
        return None
    lookup = body(functions[get.func.id], 0)
    if not isinstance(lookup, ast.Try) or lookup.finalbody or lookup.orelse:
        return None
    handler, = lookup.handlers
    read, = lookup.body
    fallback, = handler.body
    if (not isinstance(handler.type, ast.Tuple) or handler.name
            or not all(isinstance(e, ast.Name) for e in handler.type.elts)
            or {e.id for e in handler.type.elts} != {"KeyError", "AttributeError"}
            or not all(isinstance(s, ast.Return) and isinstance(s.value, ast.Subscript)
                       and isinstance(s.value.value, ast.Name) for s in (read, fallback))):
        return None
    selector = read.value.slice
    if (not isinstance(selector, ast.Attribute) or selector.attr.startswith("_")
            or not isinstance(selector.value, ast.Name) or selector.value.id not in local
            or read.value.value.id != fallback.value.value.id or fallback.value.value.id not in catalog
            or ast.literal_eval(fallback.value.slice) is not None):
        return None
    return [target.lineno, read.lineno, fallback.lineno,
            local[selector.value.id], catalog[fallback.value.value.id]]


def identity_summary(entry, tree, wrapper, present, load):
    """Resolve an exact imported return-value identity in the same snapshot."""
    from app.graph.imports import python_module_paths
    from app.agent_runtime.deepresolve_numeric_witness import _declarations

    try:
        if not valid_path(entry) or _declarations(tree).get(wrapper, ("",))[0] != "symbol":
            return None
        (stmt, alias), = [(s, a) for s in tree.body if isinstance(s, ast.ImportFrom) and s.module
                          for a in s.names if (a.asname or a.name) == wrapper]
        if "." in stmt.module or stmt.level > 1:
            return None
        module = "." * stmt.level + stmt.module
        if stmt.level and not present(entry.rsplit("/", 1)[0]+"/__init__.py"):
            return None
        path, = (p for p in python_module_paths(module, entry) if valid_path(p) and present(p))
        if path == entry or path.endswith("/__init__.py"):
            return None
        other = load(path)
        if not getattr(other, "_source_sha256", None):
            return None
        sites = _identity_provider(other, alias.name)
        if sites:
            return dict(path=path, sha256=other._source_sha256, binding=stmt.lineno, lines=sites)
    except (Unsupported, SyntaxError, LookupError, TypeError, ValueError, RecursionError, OverflowError):
        return None
    return None


def cross_module_slice(entry, anchor, *, load, exists):
    """Return a source-digest-bound navigation certificate or None.

    load and exists are trusted, snapshot-scoped readers, not arbitrary paths
    supplied by an API client. Only literal repository module names are used.
    """
    if not valid_path(entry) or type(anchor) is not int or anchor < 1:
        return None
    files, modules, presence = {}, {}, {}
    steps = total_bytes = branch_states = 0

    def tick():
        nonlocal steps
        steps += 1
        if steps > MAX_STEPS:
            raise Unsupported()

    def combine(*sets):
        result = frozenset().union(*sets)
        if len(result) > MAX_SITES:
            raise Unsupported()
        return result

    def present(path):
        if not valid_path(path):
            raise Unsupported()
        if path not in presence:
            if len(presence) >= MAX_LOOKUPS:
                raise Unsupported()
            presence[path] = bool(exists(path))
        return presence[path]

    def module(path):
        nonlocal total_bytes
        if path in modules:
            return modules[path]
        if not valid_path(path) or len(files) >= MAX_FILES:
            raise Unsupported()
        data = load(path)
        if not isinstance(data, bytes) or len(data) > MAX_SOURCE:
            raise Unsupported()
        total_bytes += len(data)
        if total_bytes > MAX_BYTES:
            raise Unsupported()
        source = data.decode('utf-8')
        tree = ast.parse(source)
        if sum(1 for _ in ast.walk(tree)) > MAX_AST:
            raise Unsupported()
        bindings = {}
        for stmt in tree.body:
            tick()
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                continue
            if isinstance(stmt, ast.ImportFrom) and stmt.module == '__future__' and stmt.level == 0 and all(a.name == 'annotations' for a in stmt.names):
                continue
            if isinstance(stmt, ast.FunctionDef):
                a = stmt.args
                if (stmt.decorator_list or a.defaults or a.kw_defaults or a.kwonlyargs or a.vararg or a.kwarg
                        or stmt.returns is not None or getattr(stmt, 'type_params', [])
                        or any(arg.annotation is not None for arg in (*a.posonlyargs, *a.args))
                        or len({s.lineno for s in stmt.body}) != len(stmt.body)):
                    raise Unsupported()
                additions = [(stmt.name, ('function', stmt, None, None))]
            elif isinstance(stmt, ast.ImportFrom) and stmt.module and all(a.name != '*' for a in stmt.names):
                additions = [(a.asname or a.name, ('from', stmt, '.' * stmt.level + stmt.module, a.name)) for a in stmt.names]
            elif isinstance(stmt, ast.Import) and all('.' not in a.name or a.asname for a in stmt.names):
                additions = [(a.asname or a.name, ('module', stmt, a.name, None)) for a in stmt.names]
            else:
                raise Unsupported()
            for name, binding in additions:
                if name in bindings:
                    raise Unsupported()
                bindings[name] = binding
        files[path] = {'sha256': hashlib.sha256(data).hexdigest(), 'line_count': len(source.splitlines())}
        modules[path] = bindings
        return bindings

    def resolve(name, caller):
        tick()
        return resolve_repository_module(name, caller, present, lambda path: not module(path))

    def follow(path, name, member, context, visited=()):
        tick()
        key = (path, name, member)
        if len(visited) >= MAX_DEPTH or key in visited:
            raise Unsupported()
        binding = module(path).get(name)
        if binding is None:
            raise Unsupported()
        kind, node, imported, symbol = binding
        if kind == 'function' and member is None:
            return path, node, frozenset()
        if (kind == 'from' and member is None) or (kind == 'module' and member is not None):
            target = resolve(imported, path)
            target_path, fn, trail = follow(target, symbol or member, None, context, (*visited, key))
            return target_path, fn, combine(trail, frozenset({ModuleSite(path, node.lineno, context)}))
        raise Unsupported()

    def run(path, fn, args, context, stack, target=None):
        nonlocal branch_states
        tick()
        key = (path, fn.name)
        if key in stack or len(context) > MAX_DEPTH:
            raise Unsupported()
        bindings = module(path)
        names = [a.arg for a in (*fn.args.posonlyargs, *fn.args.args)]
        if len(names) != len(args) or len(names) > 32 or len(set(names)) != len(names) or set(names) & bindings.keys():
            raise Unsupported()
        statements = [stmt for stmt in ast.walk(fn) if isinstance(stmt, ast.stmt) and stmt is not fn]
        if len({stmt.lineno for stmt in statements}) != len(statements):
            raise Unsupported()
        for stmt in statements:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                if stmt.targets[0].id in bindings:
                    raise Unsupported()
            elif isinstance(stmt, (ast.If, ast.Pass)):
                pass
            elif isinstance(stmt, ast.Return) and stmt.value is not None:
                pass
            elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                pass
            else:
                raise Unsupported()

        def value(node, env):
            tick()
            if isinstance(node, ast.Constant) and type(node.value) in (int, float, str, bool, type(None)):
                return frozenset()
            if isinstance(node, ast.Name) and node.id in env:
                return env[node.id]
            if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub, ast.Not)):
                return value(node.operand, env)
            if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod)):
                return combine(value(node.left, env), value(node.right, env))
            if isinstance(node, ast.Compare) and all(isinstance(op, (ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.Is, ast.IsNot)) for op in node.ops):
                return combine(*(value(child, env) for child in (node.left, *node.comparators)))
            if isinstance(node, ast.BoolOp) and isinstance(node.op, (ast.And, ast.Or)):
                return combine(*(value(child, env) for child in node.values))
            if isinstance(node, ast.Call) and not node.keywords:
                if isinstance(node.func, ast.Name):
                    name, member = node.func.id, None
                elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                    name, member = node.func.value.id, node.func.attr
                else:
                    raise Unsupported()
                if name in env:
                    raise Unsupported()
                dest, callee, trail = follow(path, name, member, context)
                inputs = [value(arg, env) for arg in node.args]
                return combine(trail, run(dest, callee, inputs, (*context, (path, node.lineno, node.col_offset)),
                                          (*stack, key)), frozenset({ModuleSite(path, node.lineno, context)}))
            raise Unsupported()

        outcomes = []
        pending = [(tuple(fn.body), dict(zip(names, args)), frozenset())]
        while pending:
            body, env, control = pending.pop()
            while body:
                tick()
                stmt, body = body[0], body[1:]
                site = frozenset({ModuleSite(path, stmt.lineno, context)})
                if isinstance(stmt, ast.If):
                    deps = combine(value(stmt.test, env), site, control)
                    if stmt.lineno == target:
                        outcomes.append(deps)
                        break
                    branch_states += 2
                    if branch_states > MAX_BRANCH_STATES:
                        raise Unsupported()
                    # No feasibility proof: retain both syntactic branches.
                    # Keeping separate environments avoids merging definitions
                    # from an uninitialized or terminated predecessor.
                    pending.append((tuple(stmt.orelse) + body, env.copy(), deps))
                    body, control = tuple(stmt.body) + body, deps
                    continue
                if isinstance(stmt, (ast.Expr, ast.Pass)):
                    if stmt.lineno == target:
                        outcomes.append(combine(site, control))
                        break
                    continue
                deps = combine(value(stmt.value, env), site, control)
                if stmt.lineno == target or isinstance(stmt, ast.Return):
                    if target is None or stmt.lineno == target:
                        outcomes.append(deps)
                    break
                env[stmt.targets[0].id] = deps
            else:
                if target is None:
                    # Implicit None returns are not modeled.
                    raise Unsupported()
        if not outcomes:
            raise Unsupported()
        return combine(*outcomes)

    try:
        owners = [node for kind, node, _, _ in module(entry).values() if kind == 'function'
                  and any(isinstance(stmt, ast.stmt) and stmt is not node and stmt.lineno == anchor for stmt in ast.walk(node))]
        if len(owners) != 1:
            return None
        fn = owners[0]
        sites = sorted(run(entry, fn, [frozenset()] * (len(fn.args.posonlyargs) + len(fn.args.args)), (), (), anchor))
        if not any(site.path != entry for site in sites):
            return None
        return {**({'control_flow': 'BOUNDED_BRANCH_UNION'} if branch_states else {}), 'files': files, 'sites': [{'file_path': site.path, 'line': site.line,
                                          'context': [list(call) for call in site.context]} for site in sites]}
    except (Unsupported, OSError, RuntimeError, SyntaxError, ValueError, TypeError, KeyError, RecursionError):
        return None


def validate_certificate(certificate, entry, anchor, digest):
    """Validate structure and call-site references before displaying recorded sites."""
    if not isinstance(certificate, dict):
        return False
    if 'control_flow' in certificate and certificate['control_flow'] != 'BOUNDED_BRANCH_UNION':
        return False
    files, sites = certificate.get('files'), certificate.get('sites')
    if not isinstance(files, dict) or not 2 <= len(files) <= MAX_FILES or not isinstance(sites, list) or not 1 <= len(sites) <= MAX_SITES:
        return False
    for path, meta in files.items():
        if (not valid_path(path) or not isinstance(meta, dict) or not isinstance(meta.get('sha256'), str)
                or not re.fullmatch(r'[0-9a-f]{64}', meta['sha256']) or type(meta.get('line_count')) is not int
                or not 0 <= meta['line_count'] <= MAX_SOURCE):
            return False
    if entry not in files or files[entry]['sha256'] != digest:
        return False
    seen = set()
    for site in sites:
        if not isinstance(site, dict):
            return False
        path, line, context = site.get('file_path'), site.get('line'), site.get('context')
        if (not isinstance(path, str) or path not in files or type(line) is not int or not 1 <= line <= files[path]['line_count']
                or not isinstance(context, list) or len(context) > MAX_DEPTH):
            return False
        for call in context:
            if (not isinstance(call, list) or len(call) != 3 or not isinstance(call[0], str) or call[0] not in files
                    or type(call[1]) is not int or not 1 <= call[1] <= files[call[0]]['line_count']
                    or type(call[2]) is not int or not 0 <= call[2] <= MAX_SOURCE):
                return False
        if context and context[0][0] != entry:
            return False
        item = ModuleSite(path, line, tuple(tuple(call) for call in context))
        if item in seen:
            return False
        seen.add(item)
    return (ModuleSite(entry, anchor) in seen and any(site.path != entry for site in seen)
            and all(ModuleSite(call[0], call[1], site.context[:i]) in seen
                    for site in seen for i, call in enumerate(site.context)))

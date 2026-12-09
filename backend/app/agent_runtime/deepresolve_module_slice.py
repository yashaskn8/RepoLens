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


@dataclass(frozen=True, order=True)
class ModuleSite:
    path: str
    line: int
    context: tuple[tuple[str, int, int], ...] = ()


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
        # Only ordinary packages with inert initializers; namespace and
        # shadowed packages are intentionally unsupported.
        for i in range(1, len(parts)):
            parent = '/'.join(parts[:i])
            init = parent + '/__init__.py'
            if present(parent + '.py') or not present(init) or module(init):
                raise Unsupported()
        return candidates[0]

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

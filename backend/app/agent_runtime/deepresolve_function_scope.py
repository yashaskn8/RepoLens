"""Select a closed function body for the existing primitive path interpreter."""

import ast
from copy import copy
from inspect import Parameter, Signature

MAX_MODULE_NODES = 16_000
MAX_FUNCTION_NODES = 1500
ANNOTATION_NAMES = {"int", "bool", "float", "str", "list", "dict", "tuple"}
MAX_PARAMETERS = 8


class ScopeUnavailable(ValueError):
    pass


class ModuleBindings(ast.NodeVisitor):
    """Collect module-time binding hazards without visiting deferred bodies."""

    def __init__(self):
        self.names = set()
        self.dynamic = False
        self.namespace = False

    def visit_Name(self, node):
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.names.add(node.id)

    def visit_alias(self, node):
        self.names.add(node.asname or node.name.split(".")[0])

    def visit_comprehension(self, node):
        # Iteration targets are private. Expressions (including named
        # expressions) still contribute calls and enclosing bindings.
        self.visit(node.iter)
        for guard in node.ifs:
            self.visit(guard)

    def visit_Call(self, node):
        self.dynamic = True
        if isinstance(node.func, ast.Name) and node.func.id in {"globals", "locals", "vars", "exec", "eval"}:
            self.namespace = True
        self.generic_visit(node)

    def visit_FunctionDef(self, node):
        self.names.add(node.name)
        if node.decorator_list:
            self.dynamic = True
        for value in (*node.args.defaults, *filter(None, node.args.kw_defaults)):
            self.visit(value)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node):
        self.names.add(node.name)
        self.dynamic = True

    def visit_ExceptHandler(self, node):
        if node.name:
            self.names.add(node.name)
        self.generic_visit(node)

    def visit_MatchAs(self, node):
        if node.name:
            self.names.add(node.name)
        self.generic_visit(node)

    visit_MatchStar = visit_MatchAs

    def visit_MatchMapping(self, node):
        if node.rest:
            self.names.add(node.rest)
        self.generic_visit(node)


def literal_integer(node):
    """A signed integer is a unary operation in the AST, not a Constant."""
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return node.value
    if (isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub))
            and isinstance(node.operand, ast.Constant) and type(node.operand.value) is int):
        return ast.literal_eval(node)
    return None


def integer_signature(args):
    """Bind documented inputs without creating or invoking a Python function."""
    positional = [*args.posonlyargs, *args.args]
    defaults = [None] * (len(positional) - len(args.defaults)) + args.defaults + args.kw_defaults
    params = []
    if args.vararg or args.kwarg or len(defaults) > MAX_PARAMETERS:
        raise ScopeUnavailable("PYTHON_PATH_FUNCTION_ENTRY_UNSUPPORTED")
    for i, (param, expr) in enumerate(zip(positional + args.kwonlyargs, defaults, strict=True)):
        kind = (Parameter.POSITIONAL_ONLY if i < len(args.posonlyargs) else
                Parameter.POSITIONAL_OR_KEYWORD if i < len(positional) else Parameter.KEYWORD_ONLY)
        default = Parameter.empty if expr is None else literal_integer(expr)
        if default is None:
            raise ScopeUnavailable("PYTHON_PATH_FUNCTION_ENTRY_UNSUPPORTED")
        params.append(Parameter(param.arg, kind, default=default))
    return Signature(params)


def passive_signature(fn):
    """Reject unmodeled effects at function definition, even in unused siblings."""
    args = fn.args
    defaults = (*args.defaults, *args.kw_defaults)
    annotations = [fn.returns, *(a.annotation for a in
                   (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg) if a)]
    for expr in defaults:
        if expr is None or isinstance(expr, ast.Constant):
            continue
        if any(isinstance(n, ast.Call) for n in ast.walk(expr)):
            return False
        try:
            ast.literal_eval(expr)
        except (TypeError, ValueError, RecursionError, SyntaxError):
            return False
    return (not getattr(fn, "type_params", ())
            and not any(isinstance(n, (ast.Call, ast.NamedExpr, ast.Lambda, ast.Await))
                        for hint in annotations if hint is not None for n in ast.walk(hint)))


def closed_functions(tree):
    """Resolve passive module bindings without inspecting dormant function bodies.

    An import may introduce a name but never supplies an executable summary.
    Only uniquely bound local definitions can be entered. Calls, star imports
    and rebinding at module initialization invalidate the closed view.
    """
    functions = {}
    bound = set()
    for item in tree.body:
        if isinstance(item, ast.Expr) and isinstance(item.value, ast.Constant):
            continue
        if isinstance(item, (ast.Import, ast.ImportFrom)):
            names = [a.asname or a.name.split(".")[0] for a in item.names]
        elif isinstance(item, ast.FunctionDef):
            args = item.args
            if item.decorator_list or not passive_signature(item):
                return {}
            annotations = [item.returns, *(arg.annotation for arg in
                           (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg) if arg)]
            if any(t is not None and not (isinstance(t, ast.Name) and t.id in ANNOTATION_NAMES
                   or isinstance(t, ast.Constant) and (t.value is None or type(t.value) is str))
                   for t in annotations):
                return {}
            names = [item.name]
            functions[item.name] = item
        elif isinstance(item, ast.Assign) and isinstance(item.value, ast.Constant) and all(
                isinstance(t, ast.Name) for t in item.targets):
            names = [t.id for t in item.targets]
        else:
            return {}
        for name in names:
            if name in bound or name in {"*", "__debug__", "__builtins__"}:
                return {}
            bound.add(name)
    return functions


def select_function(tree, anchor, builtin_names, mark, *, allow_calls=False, definition=None):
    owners = ([definition] if definition is not None else
              [item for item in tree.body if isinstance(item, ast.FunctionDef) and item.lineno < anchor <= item.end_lineno])
    if len(owners) != 1:
        nested = [item for item in ast.walk(tree) if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                  and item.lineno < anchor <= item.end_lineno]
        mark("SCOPE_RESOLVED")
        if any(isinstance(item, ast.AsyncFunctionDef) for item in nested):
            raise ScopeUnavailable("PYTHON_PATH_ASYNC_SCOPE_UNSUPPORTED")
        if nested:
            in_class = any(isinstance(item, ast.ClassDef) and item.lineno < anchor <= item.end_lineno
                           for item in ast.walk(tree))
            reason = "PYTHON_PATH_METHOD_SCOPE_UNSUPPORTED" if in_class else "PYTHON_PATH_NESTED_SCOPE_UNSUPPORTED"
            raise ScopeUnavailable(reason)
        raise ScopeUnavailable("PYTHON_PATH_MODULE_EXECUTION_UNSUPPORTED")
    fn, = owners
    mark("SCOPE_RESOLVED")
    args = fn.args
    params = (*args.posonlyargs, *args.args, *args.kwonlyargs)
    if (fn.decorator_list or getattr(fn, "type_params", ())
            or args.vararg or args.kwarg or len(params) > MAX_PARAMETERS
            or any(d is not None and literal_integer(d) is None for d in (*args.defaults, *args.kw_defaults))):
        raise ScopeUnavailable("PYTHON_PATH_FUNCTION_ENTRY_UNSUPPORTED")

    body = [node for stmt in fn.body for node in ast.walk(stmt)]
    if len(body) > MAX_FUNCTION_NODES:
        mark("BUDGET_EXHAUSTED")
        raise ScopeUnavailable("PYTHON_PATH_FUNCTION_NODE_LIMIT")
    if any(isinstance(node, (ast.Global, ast.Nonlocal)) for node in body):
        raise ScopeUnavailable("PYTHON_PATH_SCOPE_EFFECT_UNSUPPORTED")
    if any(isinstance(node, (ast.Yield, ast.YieldFrom, ast.Await)) for node in body):
        raise ScopeUnavailable("PYTHON_PATH_SUSPENDING_SCOPE_UNSUPPORTED")
    if any(isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)) for node in body):
        raise ScopeUnavailable("PYTHON_PATH_NESTED_SCOPE_UNSUPPORTED")
    target = next((i for i, stmt in enumerate(fn.body) if stmt.lineno <= anchor <= stmt.end_lineno), None)
    if target is None:
        raise ScopeUnavailable("PYTHON_PATH_ANCHOR_OUTSIDE_BODY")
    prefix = fn.body[:target + 1]
    suffix = fn.body[target + 1:]
    if suffix and suffix[0].lineno == prefix[-1].end_lineno:
        raise ScopeUnavailable("PYTHON_PATH_AMBIGUOUS_STATEMENT")
    # Python determines locals for the whole function, even after the anchored
    # statement. Comprehension bindings need their own scope model.
    if any(isinstance(node, (ast.NamedExpr, ast.Yield, ast.YieldFrom, ast.Await)) or
           isinstance(node, ast.comprehension) and node.is_async
           for stmt in suffix for node in ast.walk(stmt)):
        raise ScopeUnavailable("PYTHON_PATH_SUFFIX_BINDING_UNSUPPORTED")
    lexical = ModuleBindings()
    for stmt in fn.body:
        lexical.visit(stmt)
    locals_ = {argument.arg for argument in params} | lexical.names
    dependencies = [node for stmt in prefix for node in ast.walk(stmt)]
    annotations = {child for item in dependencies if isinstance(item, ast.AnnAssign) for child in ast.walk(item.annotation)}
    external = {node.id for node in dependencies if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
                and node not in annotations and node.id not in locals_}
    # A callee is resolved at use. Rejecting every syntactic call here also
    # rejects paths returning before a call or taking the opposite branch.
    callees = {node.func for node in dependencies if allow_calls and isinstance(node, ast.Call)}
    if any(isinstance(node, ast.Name) and node.id in external - builtin_names and node not in callees
           for node in dependencies):
        raise ScopeUnavailable("PYTHON_PATH_GLOBAL_BINDING_UNSUPPORTED")

    module = ModuleBindings()
    dynamic_at_definition = False
    for statement in tree.body:
        if statement is fn:
            dynamic_at_definition = module.dynamic
        else:
            module.visit(statement)
    if fn.name in module.names:
        raise ScopeUnavailable("PYTHON_PATH_FUNCTION_REBOUND")
    if module.namespace:
        raise ScopeUnavailable("PYTHON_PATH_DYNAMIC_NAMESPACE_UNSUPPORTED")
    if external and (module.dynamic or "*" in module.names or (external & builtin_names & module.names)):
        raise ScopeUnavailable("PYTHON_PATH_REQUIRED_BINDING_UNRESOLVED")

    # Sampled parameters represent integer inputs only. Deferred annotations
    # are still checked for that contract. Return annotations need no value.
    deferred = any(isinstance(item, ast.ImportFrom) and item.module == "__future__"
                   and any(alias.name == "annotations" for alias in item.names) for item in tree.body)
    declared = [param.annotation for param in params if param.annotation is not None]
    if any(not isinstance(annotation, ast.Name) or annotation.id != "int" for annotation in declared):
        raise ScopeUnavailable("PYTHON_PATH_INPUT_DOMAIN_UNSUPPORTED")
    if fn.returns is not None and not deferred:
        if not isinstance(fn.returns, ast.Name) or fn.returns.id not in ANNOTATION_NAMES:
            raise ScopeUnavailable("PYTHON_PATH_ANNOTATION_EVALUATION_UNSUPPORTED")
        declared.append(fn.returns)
    # Later executable declarations cannot affect an eager annotation already
    # evaluated. For lazy annotations we only model the declared input domain,
    # never force annotation evaluation. Runtime loads still use the full module.
    if declared and (any(annotation.id in module.names for annotation in declared)
                     or not deferred and (dynamic_at_definition or "*" in module.names)):
        raise ScopeUnavailable("PYTHON_PATH_ANNOTATION_EVALUATION_UNSUPPORTED")

    fn = copy(fn)
    fn.returns = None
    fn.args = copy(args)
    # Defaults are bound at the call boundary, never evaluated as body expressions.
    fn.args.defaults = []
    fn.args.kw_defaults = [None] * len(args.kwonlyargs)
    fn.args.kwonlyargs = [ast.arg(arg=arg.arg) for arg in args.kwonlyargs]
    fn.args.posonlyargs = [ast.arg(arg=arg.arg) for arg in args.posonlyargs]
    fn.args.args = [ast.arg(arg=arg.arg) for arg in args.args]
    fn.body = prefix
    if (fn.body and isinstance(fn.body[0], ast.Expr) and isinstance(fn.body[0].value, ast.Constant)
            and isinstance(fn.body[0].value.value, str)):
        fn.body = fn.body[1:]
    mark("DEPENDENCIES_SLICED")
    return fn, locals_

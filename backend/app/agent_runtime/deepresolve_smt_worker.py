"""Trusted Linux-only Z3 worker. Invoked with generated constraints, never target code.

No arbitrary library paths, source imports, or external solver commands. A
separate process contains native failures; the caller also bounds wall time.
"""
import ctypes as c
import json
import platform
import resource
import sys


def library():
    architecture = {'x86_64': 'x86_64-linux-gnu', 'aarch64': 'aarch64-linux-gnu'}.get(platform.machine())
    if architecture is None:
        raise OSError('Unsupported solver architecture')
    return c.CDLL(f'/usr/lib/{architecture}/libz3.so.4')


def solve(goals, dimensions, bound):
    try:
        z = library()
    except OSError:
        return {'outcomes': ['SOLVER_UNAVAILABLE'], 'models': []}
    pointer, string = c.c_void_p, c.c_char_p

    def bind(name, args, result):
        function = getattr(z, name)
        function.argtypes, function.restype = args, result
        return function

    mk = bind('Z3_mk_config', [], pointer)
    set_param = bind('Z3_set_param_value', [pointer, string, string], None)
    context = bind('Z3_mk_context', [pointer], pointer)
    del_config = bind('Z3_del_config', [pointer], None)
    del_context = bind('Z3_del_context', [pointer], None)
    evaluate = bind('Z3_eval_smtlib2_string', [pointer, string], string)
    callback_type = c.CFUNCTYPE(None, pointer, c.c_int)
    set_error = bind('Z3_set_error_handler', [pointer, callback_type], None)
    import re
    variables = [f'v{i}' for i in range(dimensions)]
    declarations = ''.join(f'(declare-const {v} Int)(assert (<= (- {bound}) {v} {bound}))' for v in variables)
    answers = []
    outcomes = []
    for goal in goals:
        cfg = mk()
        if not cfg:
            raise RuntimeError('Cannot initialize Z3 configuration')
        try:
            set_param(cfg, b'timeout', b'250')
            ctx = context(cfg)
        finally:
            del_config(cfg)
        if not ctx:
            raise RuntimeError('Cannot initialize Z3 context')
        errors = []
        callback = callback_type(lambda _, code: errors.append(code))
        try:
            set_error(ctx, callback)
            script = '(set-option :timeout 250)(set-option :rlimit 40000)' + declarations
            script += ''.join(f'(assert {expr})' for expr in goal) + '(check-sat)'
            status = evaluate(ctx, script.encode('ascii'))
            if errors:
                outcomes.append('INVALID_CONSTRAINT')
                continue
            if status == b'unsat\n':
                outcomes.append('UNSAT')
                continue
            if status == b'unknown\n':
                reason = evaluate(ctx, b'(get-info :reason-unknown)') or b''
                outcomes.append('SOLVER_TIMEOUT' if b'"timeout"' in reason else
                                'RESOURCE_LIMIT' if b'resource limit' in reason else 'UNKNOWN')
                continue
            if status != b'sat\n':
                outcomes.append('UNKNOWN')
                continue
            model = evaluate(ctx, ('(get-value (' + ' '.join(variables) + '))').encode('ascii'))
            if errors or not model or len(model) > 512:
                outcomes.append('INVALID_MODEL')
                continue
            # Require a complete, ordered model; no evaluation of solver text.
            pattern = r'\(\s*' + r'\s*'.join(r'\(' + v + r'\s+([0-9]+|\(-\s+[0-9]+\))\)' for v in variables) + r'\s*\)'
            match = re.fullmatch(pattern, model.decode('ascii').strip())
            if match:
                values = tuple(-int(x[2:-1]) if x.startswith('(-') else int(x) for x in match.groups())
                if all(abs(x) <= bound for x in values):
                    answers.append(values)
                    outcomes.append('SAT')
                    continue
            outcomes.append('INVALID_MODEL')
        finally:
            del_context(ctx)
    return {'outcomes': outcomes, 'models': answers}


def main():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024**2, 512 * 1024**2))
    resource.setrlimit(resource.RLIMIT_CPU, (2, 2))
    raw = sys.stdin.buffer.read(65_537)
    if len(raw) > 65_536:
        return
    request = json.loads(raw)
    goals, dimensions, bound = request['goals'], request['dimensions'], request['bound']
    if type(dimensions) is not int or not 1 <= dimensions <= 2 or type(bound) is not int or not 1 <= bound <= 1_000_000:
        return
    if not isinstance(goals, list) or not 1 <= len(goals) <= 8:
        return
    # The parent emits a closed grammar; reject any other token even inside
    # the worker. In particular no commands, symbols, strings or comments.
    import re
    grammar = re.compile(r'\s*(?:\(|\)|[0-9]{1,7}|v[01]|[+*<>=-]|<=|>=|div|mod|not|and|or)')
    for goal in goals:
        if not isinstance(goal, list) or not 1 <= len(goal) <= 16:
            return
        for expression in goal:
            if not isinstance(expression, str) or not 1 <= len(expression) <= 512:
                return
            if not re.fullmatch(r'[A-Za-z0-9 ()+*<>=-]+', expression):
                return
            tokens = expression.replace('(', ' ( ').replace(')', ' ) ').split()
            if any(not grammar.fullmatch(token) for token in tokens):
                return
            depth = 0
            for token in tokens:
                depth += (token == '(') - (token == ')')
                if not 0 <= depth <= 32:
                    return
            if depth:
                return
    print(json.dumps(solve(goals, dimensions, bound)))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError, RuntimeError):
        sys.exit(1)

"""Restricted ECMAScript semantic facts using the existing tree-sitter parser.

This is a lexical return-contract abstraction, not a JS/TS type checker.
No target expressions execute and unresolved dynamic behavior abstains.
"""
import re

from app.adaptive.core import Fact, MAX_FACTS, JS_VOCABULARY, features_for
from app.ingestion.parser import parse_syntax_tree
from app.adaptive.flow import UnsupportedFlow

MAX_NODES = 8192
MAX_STEPS = 512
MAX_DEPTH = 16
MAX_BINDINGS = 128
JSDOC = re.compile(rb"/\*\*\s*@returns?\s*\{(number|string|boolean|null|undefined|void)\}\s*\*/")


def _named(node):
    return [child for child in node.named_children if child.type != "comment"]


def _raw(source, node):
    return source[node.start_byte:node.end_byte]


def _infer_body(source, function, body, *, resolve_call=None, bindings=None):
    steps = 0
    returned = []

    def value(node, env):
        if node is None:
            return "unknown"
        if node.type == "parenthesized_expression":
            children = _named(node)
            return value(children[0], env) if len(children) == 1 else "unknown"
        if node.type == "number":
            return "unknown" if _raw(source, node).endswith(b"n") else "number"
        if node.type == "string":
            return "string"
        if node.type in {"true", "false"}:
            return "boolean"
        if node.type == "null":
            return "null"
        if node.type == "undefined":
            return "unknown"
        if node.type == "identifier":
            key = _raw(source, node)
            if resolve_call is not None and key not in env:
                raise UnsupportedFlow("unresolved lexical binding")
            return env.get(key, ("unknown", False))[0]
        if resolve_call is not None and node.type == "call_expression":
            return resolve_call(node, env, value)
        # Calls, coercions, member access and dynamic expressions are not modeled.
        raise UnsupportedFlow("unsupported ECMAScript expression")

    def merge(left, right):
        if left is None:
            return right
        if right is None:
            return left
        return {name: (kind if kind == right[name][0] else "unknown", mutable)
                for name, (kind, mutable) in left.items() if name in right}

    def statement(node, env, depth):
        nonlocal steps
        steps += 1
        if steps > MAX_STEPS or depth > MAX_DEPTH:
            raise UnsupportedFlow("ECMAScript flow budget")
        if node.type == "statement_block":
            for child in _named(node):
                if env is None:
                    break
                env = statement(child, env, depth + 1)
            return env
        if node.type == "return_statement":
            children = _named(node)
            if len(children) > 1:
                raise UnsupportedFlow("unsupported return")
            kind = value(children[0], env) if children else "undefined"
            returned.append((node.start_point[0] + 1, kind))
            return None
        if node.type == "lexical_declaration":
            # Do not flatten nested lexical blocks into the outer scope.
            if depth != 1 or not node.children or node.children[0].type not in {"const", "let"}:
                raise UnsupportedFlow("unsupported declaration scope")
            mutable = node.children[0].type == "let"
            for child in _named(node):
                if child.type != "variable_declarator":
                    raise UnsupportedFlow("unsupported declaration")
                name = child.child_by_field_name("name")
                expr = child.child_by_field_name("value")
                if name is None or name.type != "identifier" or expr is None:
                    raise UnsupportedFlow("unsupported binding")
                key = _raw(source, name)
                if key in env:
                    raise UnsupportedFlow("duplicate binding")
                env[key] = (value(expr, env), mutable)
                if len(env) > MAX_BINDINGS:
                    raise UnsupportedFlow("binding budget")
            return env
        if node.type == "expression_statement":
            children = _named(node)
            if len(children) != 1 or children[0].type != "assignment_expression":
                raise UnsupportedFlow("unsupported statement expression")
            assign = children[0]
            left = assign.child_by_field_name("left")
            right = assign.child_by_field_name("right")
            if left is None or left.type != "identifier" or right is None or not any(
                    child.type == "=" for child in assign.children):
                raise UnsupportedFlow("unsupported assignment")
            name = _raw(source, left)
            if name not in env or not env[name][1]:
                raise UnsupportedFlow("unresolved or immutable assignment")
            env[name] = (value(right, env), True)
            return env
        if node.type == "if_statement":
            condition = node.child_by_field_name("condition")
            consequence = node.child_by_field_name("consequence")
            alternative = node.child_by_field_name("alternative")
            if consequence is None or condition is None:
                raise UnsupportedFlow("invalid branch")
            if alternative is not None and alternative.type == "else_clause":
                children = _named(alternative)
                if len(children) != 1:
                    raise UnsupportedFlow("invalid else branch")
                alternative = children[0]
            while condition.type == "parenthesized_expression":
                children = _named(condition)
                if len(children) != 1:
                    raise UnsupportedFlow("invalid condition")
                condition = children[0]
            if condition.type in {"true", "false"}:
                chosen = consequence if condition.type == "true" else alternative
                return statement(chosen, env, depth + 1) if chosen is not None else env
            if (resolve_call is not None or condition.type != "identifier"
                    or value(condition, env) == "unknown"):
                raise UnsupportedFlow("unresolved branch")
            left = statement(consequence, dict(env), depth + 1)
            right = statement(alternative, dict(env), depth + 1) if alternative is not None else dict(env)
            return merge(left, right)
        if node.type == "empty_statement":
            return env
        raise UnsupportedFlow("unsupported ECMAScript statement")

    remaining = statement(body, dict(bindings or {}), 0)
    if remaining is not None:
        returned.append((function.start_point[0] + 1, "undefined"))
    return tuple(sorted(set(returned)))


def extract_ecma_facts(source, *, repository, revision, path_digest, source_digest,
                       vocabulary, diagnostics=None):
    source.decode("utf-8", errors="strict")
    language = "javascript" if vocabulary == JS_VOCABULARY else "typescript"
    root = parse_syntax_tree(language, source)
    if root is None or root.has_error:
        raise ValueError("ECMAScript syntax unavailable")
    count = 0
    pending = [root]
    while pending:
        current = pending.pop()
        count += 1
        if count > MAX_NODES:
            raise ValueError("ECMAScript AST budget exceeded")
        pending.extend(current.children)
    functions = []
    previous = None
    for node in root.named_children:
        declaration = node
        if node.type == "export_statement":
            declaration = node.child_by_field_name("declaration")
        if declaration is not None and declaration.type in {"function_declaration", "generator_function_declaration", "function_signature"}:
            name = declaration.child_by_field_name("name")
            functions.append((declaration, _raw(source, name) if name is not None else b"", previous, node))
        previous = node
    names = {}
    for _, name, _, _ in functions:
        names[name] = names.get(name, 0) + 1
    facts = []
    unsupported = 0
    for function, name, previous, outer in functions:
        body = function.child_by_field_name("body")
        params = function.child_by_field_name("parameters")
        if (function.type != "function_declaration" or not name or names[name] != 1
                or body is None or params is None or _named(params)
                or any(child.type in {"async", "*", "type_parameters"} for child in function.children)):
            unsupported += 1
            continue
        annotation = "unknown"
        if vocabulary == JS_VOCABULARY:
            if previous is not None and previous.type == "comment" and not source[previous.end_byte:outer.start_byte].strip():
                match = JSDOC.fullmatch(_raw(source, previous))
                if match:
                    annotation = match.group(1).decode("ascii")
        else:
            node = function.child_by_field_name("return_type")
            if node is not None:
                text = _raw(source, node).decode("utf-8").strip()
                token = text[1:].strip() if text.startswith(":") else ""
                if token in features_for(vocabulary)["annotation"]:
                    annotation = token
        try:
            results = _infer_body(source, function, body)
        except (UnsupportedFlow, RecursionError):
            unsupported += 1
            continue
        for line, kind in results:
            facts.append(Fact(repository, revision, source_digest, path_digest, line,
                              annotation, kind, "sync", vocabulary))
            if len(facts) > MAX_FACTS:
                raise ValueError("ECMAScript fact budget exceeded")
    if diagnostics is not None:
        diagnostics["unsupported_functions"] = unsupported
        diagnostics["unknown_facts"] = sum("unknown" in (f.annotation, f.returned) for f in facts)
    return tuple(facts)

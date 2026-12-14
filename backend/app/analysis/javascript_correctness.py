"""Small JavaScript/TypeScript interpreter for definite nullish property reads."""

from dataclasses import dataclass

from app.ingestion.parser import parse_syntax_tree
from app.security.redaction import redact_secrets


@dataclass(frozen=True)
class NullishRead:
    line: int
    definition_line: int
    function: str
    value: str
    async_function: bool


class UnsupportedSyntax(ValueError):
    pass


def nullish_property_reads(language: str, raw: bytes) -> tuple[list[NullishRead], int, bool]:
    """Interpret a bounded subset of function bodies under standard JS evaluation.

    A result establishes the fault after entry to that function. Calling context,
    application reachability, and incident severity remain outside this proof.
    """
    root = parse_syntax_tree(language, raw)
    if root is None or root.has_error:
        return [], 0, False
    reads = []
    unsupported = 0
    for declaration in root.named_children[:256]:
        function = declaration.child_by_field_name("declaration") if declaration.type == "export_statement" else declaration
        if function is None or function.type != "function_declaration":
            continue
        body = function.child_by_field_name("body")
        name = function.child_by_field_name("name")
        if body is None or name is None or name.type != "identifier":
            continue
        budget = 160
        symbol = redact_secrets(raw[name.start_byte:name.end_byte].decode("utf-8", errors="replace")[:128])
        async_function = any(child.type == "async" for child in function.children)

        def value(node, bindings, depth=0, *, symbol=symbol, async_function=async_function):
            nonlocal budget
            budget -= 1
            if budget < 0 or depth > 12:
                raise UnsupportedSyntax()
            if node.type == "parenthesized_expression" and node.named_child_count == 1:
                return value(node.named_children[0], bindings, depth + 1)
            if node.type in {"null", "true", "false", "number", "string"}:
                return node.type, node.start_point[0] + 1
            if node.type == "identifier":
                key = raw[node.start_byte:node.end_byte]
                known = bindings.get(key, ("unknown", None))
                if known[0] == "uninitialized":
                    raise UnsupportedSyntax()
                return known
            if node.type in {"member_expression", "subscript_expression"}:
                receiver = node.child_by_field_name("object")
                if receiver is None:
                    raise UnsupportedSyntax()
                kind, origin = value(receiver, bindings, depth + 1)
                if kind == "short-circuit" and receiver.type == "parenthesized_expression":
                    kind = "undefined"
                if kind in {"null", "undefined"}:
                    if any(child.type == "optional_chain" or child.type == "?." for child in node.children):
                        # An outer member of the same optional chain is skipped.
                        return "short-circuit", origin
                    if node.type == "subscript_expression":
                        index = node.child_by_field_name("index")
                        if index is None:
                            raise UnsupportedSyntax()
                        index_state, index_origin = value(index, bindings, depth + 1)
                        if index_state == "fault":
                            return "fault", index_origin
                        if index_state not in {"null", "undefined", "number", "string", "true", "false"}:
                            raise UnsupportedSyntax()
                    reads.append(NullishRead(node.start_point[0] + 1, origin, symbol, kind, async_function))
                    return "fault", origin
                if kind == "short-circuit" and receiver.type != "parenthesized_expression":
                    return kind, origin
                if kind == "fault":
                    return kind, origin
                raise UnsupportedSyntax()
            raise UnsupportedSyntax()

        def suite(nodes, bindings, depth=0):
            nonlocal budget
            if depth > 12:
                raise UnsupportedSyntax()
            declarations = set()
            for node in nodes:
                if node.type != "lexical_declaration":
                    continue
                for binding in node.named_children:
                    target = binding.child_by_field_name("name")
                    if binding.type != "variable_declarator" or target is None or target.type != "identifier":
                        raise UnsupportedSyntax()
                    key = raw[target.start_byte:target.end_byte]
                    if key in declarations:
                        raise UnsupportedSyntax()
                    declarations.add(key)
                    bindings[key] = ("uninitialized", None)
            for node in nodes:
                budget -= 1
                if budget < 0:
                    raise UnsupportedSyntax()
                if node.type == "comment":
                    continue
                if node.type == "lexical_declaration":
                    for binding in node.named_children:
                        target = binding.child_by_field_name("name")
                        initializer = binding.child_by_field_name("value")
                        if binding.type != "variable_declarator" or target is None or target.type != "identifier":
                            raise UnsupportedSyntax()
                        if initializer is None and node.children[0].type != "let":
                            raise UnsupportedSyntax()
                        computed = value(initializer, bindings) if initializer is not None else ("undefined", node.start_point[0] + 1)
                        if computed[0] == "fault":
                            return True
                        if computed[0] == "short-circuit":
                            computed = ("undefined", computed[1])
                        bindings[raw[target.start_byte:target.end_byte]] = computed
                elif node.type == "if_statement":
                    condition = node.child_by_field_name("condition")
                    if condition is None:
                        raise UnsupportedSyntax()
                    truth, _ = value(condition, bindings)
                    if truth == "fault":
                        return True
                    if truth not in {"true", "false", "null", "undefined", "short-circuit"}:
                        raise UnsupportedSyntax()
                    branch = node.child_by_field_name("consequence" if truth == "true" else "alternative")
                    if branch is not None and branch.type == "else_clause":
                        branch = next((child for child in branch.named_children if child.type != "comment"), None)
                    if branch is not None and suite([branch], bindings.copy(), depth + 1):
                        return True
                elif node.type == "statement_block":
                    if suite(node.named_children, bindings.copy(), depth + 1):
                        return True
                elif node.type == "return_statement":
                    expression = next((child for child in node.named_children if child.type != "comment"), None)
                    if expression is not None:
                        value(expression, bindings)
                    return True
                else:
                    raise UnsupportedSyntax()
            return False

        try:
            suite(body.named_children, {})
        except UnsupportedSyntax:
            unsupported += 1
        if len(reads) >= 8:
            return reads, unsupported + 1, True
    return reads, unsupported + int(root.named_child_count > 256), True

"""Experimental operator-local, bounded adaptive analysis.

Learned rules produce advisory observations only. They cannot publish findings,
change verification authority, execute source, or activate themselves.
"""
from __future__ import annotations

import ast
import hashlib
import itertools
import json
import re
import sqlite3
from dataclasses import asdict, dataclass
from pathlib import Path

FEATURES = {
    "annotation": frozenset({"int", "float", "str", "bool", "none", "unknown"}),
    "returned": frozenset({"int", "float", "str", "bool", "none", "unknown"}),
    "function": frozenset({"sync", "async"}),
}
MAX_SOURCE = 128 * 1024
MAX_FACTS = 128
MAX_EXAMPLES = 256
MAX_RULES = 128
MAX_ACTIVATIONS = 256
MAX_CAPTURES = 128
MAX_CAPTURE_BYTES = 256 * 1024
VOCABULARY = "literal-return/1"
DEFAULT_ARGUMENT_VOCABULARY = "default-argument/1"
FLOW_VOCABULARY = "flow-return/1"
HARDENED_FLOW_VOCABULARY = "flow-return/2"
MODULE_VOCABULARY = "module-return/1"
ARGUMENT_MODULE_VOCABULARY = "module-return/2"
MODULE_VOCABULARIES = frozenset({MODULE_VOCABULARY, ARGUMENT_MODULE_VOCABULARY})
JS_VOCABULARY = "javascript-return/1"
TS_VOCABULARY = "typescript-return/1"
JS_MODULE_VOCABULARY = "javascript-module-return/1"
TS_MODULE_VOCABULARY = "typescript-module-return/1"
JS_VOCABULARIES = frozenset({JS_VOCABULARY, JS_MODULE_VOCABULARY})
TS_VOCABULARIES = frozenset({TS_VOCABULARY, TS_MODULE_VOCABULARY})
ECMA_MODULE_VOCABULARIES = frozenset({JS_MODULE_VOCABULARY, TS_MODULE_VOCABULARY})
SNAPSHOT_VOCABULARIES = MODULE_VOCABULARIES | ECMA_MODULE_VOCABULARIES
ECMA_VOCABULARIES = JS_VOCABULARIES | TS_VOCABULARIES
MAX_SUPPORT_FILES = 16
FLOW_VOCABULARIES = frozenset({FLOW_VOCABULARY, HARDENED_FLOW_VOCABULARY, DEFAULT_ARGUMENT_VOCABULARY, *MODULE_VOCABULARIES, *ECMA_VOCABULARIES})
VOCABULARIES = frozenset({VOCABULARY, *FLOW_VOCABULARIES})
HEX = re.compile(r"[0-9a-f]{64}")
REVISION = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
ECMA_FEATURES = {
    "annotation": frozenset({"number", "string", "boolean", "null", "undefined", "void", "unknown"}),
    "returned": frozenset({"number", "string", "boolean", "null", "undefined", "unknown"}),
    "function": frozenset({"sync"}),
}


def features_for(vocabulary):
    return ECMA_FEATURES if vocabulary in ECMA_VOCABULARIES else FEATURES


def file_counter(vocabulary):
    if vocabulary in JS_VOCABULARIES:
        return "javascript_files"
    if vocabulary in TS_VOCABULARIES:
        return "typescript_files"
    return "python_files"


def source_suffixes(vocabulary):
    if vocabulary in JS_VOCABULARIES:
        return (".js", ".mjs", ".cjs")
    if vocabulary in TS_VOCABULARIES:
        return (".ts", ".mts", ".cts")
    return (".py",)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def digest(value):
    return hashlib.sha256(canonical(value).encode("ascii")).hexdigest()


def _check_hex(value):
    if not isinstance(value, str) or HEX.fullmatch(value) is None:
        raise ValueError("expected SHA-256 identity")


@dataclass(frozen=True)
class Fact:
    repository: str
    revision: str
    source_digest: str
    path_digest: str
    line: int
    annotation: str
    returned: str
    function: str
    vocabulary: str = VOCABULARY
    dependencies: tuple[tuple[str, str], ...] = ()

    def __post_init__(self):
        for value in (self.repository, self.source_digest, self.path_digest):
            _check_hex(value)
        if not isinstance(self.revision, str) or not REVISION.fullmatch(self.revision):
            raise ValueError("expected pinned revision")
        if type(self.line) is not int or not 1 <= self.line <= MAX_SOURCE:
            raise ValueError("invalid evidence line")
        if not isinstance(self.vocabulary, str) or self.vocabulary not in VOCABULARIES:
            raise ValueError("unsupported fact vocabulary")
        for name, allowed in features_for(self.vocabulary).items():
            if not isinstance(getattr(self, name), str) or getattr(self, name) not in allowed:
                raise ValueError("invalid feature")

        if not isinstance(self.dependencies, (list, tuple)) or len(self.dependencies) > MAX_SUPPORT_FILES:
            raise ValueError("dependency budget exceeded")
        pairs = []
        for pair in self.dependencies:
            if not isinstance(pair, (list, tuple)) or len(pair) != 2:
                raise ValueError("invalid dependency evidence")
            path, source = pair
            _check_hex(path)
            _check_hex(source)
            if path == self.path_digest:
                raise ValueError("redundant self dependency")
            pairs.append((path, source))
        if (pairs != sorted(pairs) or len({p for p, _ in pairs}) != len(pairs)
                or (pairs and self.vocabulary not in SNAPSHOT_VOCABULARIES)):
            raise ValueError("noncanonical dependency evidence")
        object.__setattr__(self, "dependencies", tuple(pairs))

    @property
    def source_digests(self):
        return frozenset({self.source_digest, *(source for _, source in self.dependencies)})

    @property
    def identity(self):
        return digest(fact_payload(self))


def fact_payload(fact):
    """Legacy serialized identities remain byte-for-byte compatible."""
    data = asdict(fact)
    if fact.vocabulary not in SNAPSHOT_VOCABULARIES:
        data.pop("dependencies")
    return data


def example_payload(example):
    return {"fact": fact_payload(example.fact), "label": example.label,
            "review_digest": example.review_digest, "partition": example.partition}


def _literal(node):
    if isinstance(node, ast.Constant):
        if node.value is None:
            return "none"
        kind = type(node.value).__name__
        if kind in FEATURES["returned"]:
            return kind
    return "unknown"


def extract_facts(source: bytes, *, repository: str, revision: str,
                  path_digest: str, expected_digest: str, vocabulary=VOCABULARY,
                  diagnostics=None) -> tuple[Fact, ...]:
    """Read-only facts for direct literal returns; not a semantic proof.

    Caller supplies an authorized immutable source snapshot. Verify its bytes;
    never execute code or preserve literal values, paths or source text.
    """
    if len(source) > MAX_SOURCE:
        raise ValueError("source budget exceeded")
    _check_hex(expected_digest)
    if hashlib.sha256(source).hexdigest() != expected_digest:
        raise ValueError("source digest mismatch")
    if vocabulary not in VOCABULARIES:
        raise ValueError("unsupported fact vocabulary")
    if vocabulary in ECMA_MODULE_VOCABULARIES:
        from app.adaptive.ecma_modules import extract_ecma_module_facts
        path = "module.js" if vocabulary in JS_VOCABULARIES else "module.ts"
        return extract_ecma_module_facts({path: (source, path_digest, expected_digest)},
            repository=repository, revision=revision, all_paths=(path,),
            vocabulary=vocabulary, diagnostics=diagnostics)
    if vocabulary in ECMA_VOCABULARIES:
        from app.adaptive.ecmascript import extract_ecma_facts
        return extract_ecma_facts(source, repository=repository, revision=revision,
                                  path_digest=path_digest, source_digest=expected_digest,
                                  vocabulary=vocabulary, diagnostics=diagnostics)
    if vocabulary in MODULE_VOCABULARIES:
        from app.adaptive.module_analysis import extract_module_facts
        return extract_module_facts({"module.py": (source, path_digest, expected_digest)},
            repository=repository, revision=revision, all_paths=("module.py",),
            diagnostics=diagnostics, vocabulary=vocabulary)
    tree = ast.parse(source.decode("utf-8"))
    if vocabulary == DEFAULT_ARGUMENT_VOCABULARY:
        from app.adaptive.default_argument import extract_default_facts
        return extract_default_facts(tree, repository, revision, path_digest, expected_digest, diagnostics)
    if vocabulary in FLOW_VOCABULARIES:
        return _extract_flow(tree, repository, revision, path_digest, expected_digest, diagnostics, vocabulary)
    facts = []
    for fn in tree.body:
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or fn.decorator_list:
            continue
        annotation = fn.returns
        declared = annotation.id if isinstance(annotation, ast.Name) else _literal(annotation)
        if declared not in FEATURES["annotation"]:
            declared = "unknown"
        for statement in fn.body:
            if not isinstance(statement, ast.Return):
                continue
            facts.append(Fact(repository, revision, expected_digest, path_digest,
                statement.lineno, declared, _literal(statement.value),
                "async" if isinstance(fn, ast.AsyncFunctionDef) else "sync"))
            if len(facts) > MAX_FACTS:
                raise ValueError("fact budget exceeded")
            # Statements following an unconditional return are unreachable.
            break
    return tuple(facts)


def _extract_flow(tree, repository, revision, path_digest, expected_digest, diagnostics, vocabulary):
    from app.adaptive.flow import infer_returns, UnsupportedFlow
    facts = []
    unsupported = 0
    for fn in tree.body:
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if fn.decorator_list:
            unsupported += 1
            continue
        annotation = fn.returns
        if vocabulary == HARDENED_FLOW_VOCABULARY:
            # Quoted annotations and non-type constants are unresolved, not
            # the primitive type of the literal spelling.
            if isinstance(annotation, ast.Name) and annotation.id in {"int", "float", "str", "bool"}:
                declared = annotation.id
            elif isinstance(annotation, ast.Constant) and annotation.value is None:
                declared = "none"
            else:
                declared = "unknown"
        else:
            declared = annotation.id if isinstance(annotation, ast.Name) else _literal(annotation)
            if declared not in FEATURES["annotation"]:
                declared = "unknown"
        try:
            returns = infer_returns(fn, _literal)
        except UnsupportedFlow:
            unsupported += 1
            continue
        for line, returned in returns:
            facts.append(Fact(repository, revision, expected_digest, path_digest, line,
                declared, returned, "async" if isinstance(fn, ast.AsyncFunctionDef) else "sync",
                vocabulary))
            if len(facts) > MAX_FACTS:
                raise ValueError("fact budget exceeded")
    if diagnostics is not None:
        diagnostics["unsupported_functions"] = unsupported
        diagnostics["unknown_facts"] = sum(f.annotation == "unknown" or f.returned == "unknown" for f in facts)
    return tuple(facts)


@dataclass(frozen=True)
class Example:
    fact: Fact
    label: str
    review_digest: str
    partition: str

    def __post_init__(self):
        if self.label not in {"positive", "negative", "ambiguous"}:
            raise ValueError("invalid reviewed label")
        if self.partition not in {"development", "validation"}:
            raise ValueError("invalid partition")
        _check_hex(self.review_digest)


@dataclass(frozen=True)
class Rule:
    predicates: tuple[tuple[str, str], ...]
    vocabulary: str = VOCABULARY

    def __post_init__(self):
        if self.vocabulary not in VOCABULARIES or not 1 <= len(self.predicates) <= len(FEATURES):
            raise ValueError("invalid rule")
        if tuple(sorted(self.predicates)) != self.predicates:
            raise ValueError("noncanonical rule")
        if len({key for key, _ in self.predicates}) != len(self.predicates):
            raise ValueError("duplicate predicate")
        domain = features_for(self.vocabulary)
        for key, value in self.predicates:
            if key not in domain or value not in domain[key] or value == "unknown":
                raise ValueError("unsupported rule predicate")

    @property
    def identity(self):
        return digest(asdict(self))

    def matches(self, fact):
        return (fact.vocabulary == self.vocabulary
                and (self.vocabulary not in FLOW_VOCABULARIES or "unknown" not in (fact.annotation, fact.returned))
                and all(getattr(fact, key) == value for key, value in self.predicates))


@dataclass(frozen=True)
class RuleUnion:
    """Two bounded conjunctions; legacy single-clause rule identity is unchanged."""
    clauses: tuple[tuple[tuple[str, str], ...], ...]
    vocabulary: str = VOCABULARY
    grammar: str = "two-clause/1"

    def __post_init__(self):
        if self.grammar != "two-clause/1" or self.vocabulary not in VOCABULARIES:
            raise ValueError("unsupported union grammar")
        if len(self.clauses) != 2 or tuple(sorted(self.clauses)) != self.clauses:
            raise ValueError("noncanonical union")
        left, right = (Rule(clause, self.vocabulary) for clause in self.clauses)
        if set(left.predicates) <= set(right.predicates) or set(right.predicates) <= set(left.predicates):
            raise ValueError("redundant union clause")

    @property
    def identity(self):
        return digest(asdict(self))

    def matches(self, fact):
        return (fact.vocabulary == self.vocabulary
                and (self.vocabulary not in FLOW_VOCABULARIES or "unknown" not in (fact.annotation, fact.returned))
                and any(all(getattr(fact, key) == value for key, value in clause)
                        for clause in self.clauses))


MAX_PORTFOLIO_CLAUSES = 4
MAX_PORTFOLIO_STATES = 16384


@dataclass(frozen=True)
class RuleSet:
    """A single qualified portfolio of three or four distinct same-vocabulary rules."""
    clauses: tuple[tuple[tuple[str, str], ...], ...]
    vocabulary: str = VOCABULARY
    grammar: str = "rule-set/1"

    def __post_init__(self):
        if self.grammar != "rule-set/1" or self.vocabulary not in VOCABULARIES:
            raise ValueError("unsupported rule-set grammar")
        if not 3 <= len(self.clauses) <= MAX_PORTFOLIO_CLAUSES or tuple(sorted(self.clauses)) != self.clauses:
            raise ValueError("noncanonical rule set")
        rules = [Rule(clause, self.vocabulary) for clause in self.clauses]
        for left, right in itertools.combinations(rules, 2):
            if set(left.predicates) <= set(right.predicates) or set(right.predicates) <= set(left.predicates):
                raise ValueError("redundant rule-set clause")

    @property
    def identity(self):
        return digest(asdict(self))

    def matches(self, fact):
        return (fact.vocabulary == self.vocabulary
                and (self.vocabulary not in FLOW_VOCABULARIES or "unknown" not in (fact.annotation, fact.returned))
                and any(all(getattr(fact, key) == value for key, value in clause)
                        for clause in self.clauses))


@dataclass(frozen=True)
class ReturnRelation:
    """Closed, advisory-only relation on already extracted primitive values."""
    vocabulary: str
    grammar: str = "incompatible-return/1"

    def __post_init__(self):
        if self.vocabulary != HARDENED_FLOW_VOCABULARY or self.grammar != "incompatible-return/1":
            raise ValueError("unsupported relation")

    @property
    def identity(self):
        return digest(asdict(self))

    def matches(self, fact):
        pair = fact.annotation, fact.returned
        return (fact.vocabulary == self.vocabulary and "unknown" not in pair
                and fact.annotation != fact.returned
                and pair not in {("int", "bool"), ("float", "int"), ("float", "bool")})


def _supported(positive_facts):
    return len(positive_facts) >= 2 and len({f.repository for f in positive_facts}) >= 2


def _unsupported_clauses(rule, examples):
    positives = [e.fact for e in examples if e.label == "positive"]
    clauses = [Rule(predicates, rule.vocabulary) for predicates in rule.clauses]
    # Each branch needs independently supported distinguishing observations,
    # not just positives already covered by the other branch.
    return sum(not _supported([f for f in positives if clause.matches(f)
                              and not any(other.matches(f) for j, other in enumerate(clauses) if j != i)])
               for i, clause in enumerate(clauses))


def _checked(examples, partition):
    if not 1 <= len(examples) <= MAX_EXAMPLES:
        raise ValueError("example budget exceeded")
    if len({e.fact.vocabulary for e in examples}) != 1:
        raise ValueError("mixed fact vocabularies")
    if any(e.partition != partition for e in examples):
        raise ValueError("wrong evaluation partition")
    if len({e.fact.identity for e in examples}) != len(examples):
        raise ValueError("duplicate observations")
    counts = {label: sum(e.label == label for e in examples)
              for label in ("positive", "negative", "ambiguous")}
    if counts["positive"] < 2 or counts["negative"] < 2 or counts["ambiguous"] < 1:
        raise ValueError("insufficient reviewed examples")
    if len({e.fact.repository for e in examples}) < 2:
        raise ValueError("at least two reviewed repositories required")


def assess(rule, examples):
    metrics = {
        "tp": sum(e.label == "positive" and rule.matches(e.fact) for e in examples),
        "fn": sum(e.label == "positive" and not rule.matches(e.fact) for e in examples),
        "fp": sum(e.label == "negative" and rule.matches(e.fact) for e in examples),
        "tn": sum(e.label == "negative" and not rule.matches(e.fact) for e in examples),
        "ambiguous_matches": sum(e.label == "ambiguous" and rule.matches(e.fact) for e in examples),
    }
    if isinstance(rule, (RuleUnion, RuleSet)):
        metrics["unsupported_clauses"] = _unsupported_clauses(rule, examples)
    if isinstance(rule, ReturnRelation):
        hits = [e.fact for e in examples if e.label == "positive" and rule.matches(e.fact)]
        controls = {(e.fact.annotation, e.fact.returned) for e in examples if e.label == "negative"}
        metrics["unsupported_clauses"] = int(
            not _supported(hits) or len({f.annotation for f in hits}) < 2
            or len({f.returned for f in hits}) < 2
            or not any(a == b != "unknown" for a, b in controls)
            or not controls.intersection({("int", "bool"), ("float", "int"), ("float", "bool")})
        )
    return metrics


def passes(metrics):
    return (metrics["tp"] >= 2
            and not any(metrics[k] for k in ("fn", "fp", "ambiguous_matches"))
            and not metrics.get("unsupported_clauses", 0))


def synthesize(development):
    """Prefer legacy conjunctions/unions, then a bounded same-vocabulary portfolio."""
    _checked(development, "development")
    positives = [e.fact for e in development if e.label == "positive"]
    vocabulary = positives[0].vocabulary
    if vocabulary in FLOW_VOCABULARIES and (not _supported(positives) or any(
            "unknown" in (f.annotation, f.returned) for f in positives)):
        return None
    shared = [(key, getattr(positives[0], key)) for key in sorted(FEATURES)
              if getattr(positives[0], key) != "unknown"
              and all(getattr(f, key) == getattr(positives[0], key) for f in positives)]
    for width in range(1, len(shared) + 1):
        for predicates in itertools.combinations(shared, width):
            rule = Rule(predicates, vocabulary)
            if passes(assess(rule, development)):
                return rule
    cover = _synthesize_union(development, positives)
    if cover is None and vocabulary == HARDENED_FLOW_VOCABULARY:
        # Try a cross-field relation only when no existing literal cover works.
        relation = ReturnRelation(vocabulary)
        if passes(assess(relation, development)):
            return relation
    return cover


def _synthesize_union(development, positives):
    # Legacy grammar has 107 possible conjunctions; ECMA has at most 83.
    # All domains retain the same three finite predicate dimensions.
    # Enumerate only clauses instantiated by positives; evaluate each once.
    blockers = [e.fact for e in development if e.label != "positive"]
    candidates = set()
    for fact in positives:
        predicates = [(key, getattr(fact, key)) for key in sorted(FEATURES)
                      if getattr(fact, key) != "unknown"]
        for width in range(1, len(predicates) + 1):
            candidates.update(itertools.combinations(predicates, width))
    eligible = []
    for predicates in sorted(candidates):
        clause = Rule(predicates, positives[0].vocabulary)
        if any(clause.matches(f) for f in blockers):
            continue
        mask = sum(1 << i for i, fact in enumerate(positives) if clause.matches(fact))
        if _supported([f for i, f in enumerate(positives) if mask & (1 << i)]):
            eligible.append((predicates, mask))
    full = (1 << len(positives)) - 1
    best = None
    for (left, a), (right, b) in itertools.combinations(eligible, 2):
        if a | b != full or not (a & ~b) or not (b & ~a):
            continue
        clauses = (left, right)
        # At most 5,671 pairs; prefer fewer predicates, then canonical order.
        key = (len(left) + len(right), clauses)
        if best is not None and key >= best[0]:
            continue
        rule = RuleUnion(clauses, positives[0].vocabulary)
        if _unsupported_clauses(rule, development) == 0:
            best = (key, rule)
    if best is not None:
        return best[1]
    return _synthesize_portfolio(eligible, positives)


def _synthesize_portfolio(eligible, positives):
    """Bounded search for an exact, independently supported three/four-rule cover.

    Adding a clause can only reduce distinguishing support. Prune unsupported
    partial covers; do not generalize from incomplete search evidence.
    """
    eligible = sorted(eligible, key=lambda entry: (len(entry[0]), entry[0]))
    full = (1 << len(positives)) - 1
    repo_masks = {}
    for i, fact in enumerate(positives):
        repo_masks[fact.repository] = repo_masks.get(fact.repository, 0) | (1 << i)

    def supported(mask):
        return mask.bit_count() >= 2 and sum(bool(mask & bits) for bits in repo_masks.values()) >= 2

    def exclusive(masks):
        for i, mask in enumerate(masks):
            other = 0
            for j, other_mask in enumerate(masks):
                if i != j:
                    other |= other_mask
            if not supported(mask & ~other):
                return False
        return True

    suffix = [0] * (len(eligible) + 1)
    for i in range(len(eligible) - 1, -1, -1):
        suffix[i] = suffix[i + 1] | eligible[i][1]
    states = 0

    def search(start, width, chosen, masks, covered):
        nonlocal states
        if not width:
            if covered == full:
                return RuleSet(tuple(sorted(chosen)), positives[0].vocabulary)
            return None
        if covered | suffix[start] != full or len(eligible) - start < width:
            return None
        for index in range(start, len(eligible) - width + 1):
            if states >= MAX_PORTFOLIO_STATES:
                return None
            states += 1
            predicates, mask = eligible[index]
            if not mask & ~covered:
                continue
            new_masks = (*masks, mask)
            if not exclusive(new_masks):
                continue
            result = search(index + 1, width - 1, (*chosen, predicates), new_masks, covered | mask)
            if result is not None:
                return result
        return None

    for width in range(3, MAX_PORTFOLIO_CLAUSES + 1):
        result = search(0, width, (), (), 0)
        if result is not None:
            return result
        if states >= MAX_PORTFOLIO_STATES:
            break
    return None


def qualify(rule, development, validation):
    _checked(development, "development")
    _checked(validation, "validation")
    if any(e.fact.vocabulary != rule.vocabulary for e in development + validation):
        raise ValueError("qualification vocabulary mismatch")
    if rule.vocabulary in FLOW_VOCABULARIES and not _supported([e.fact for e in validation if e.label == "positive"]):
        raise ValueError("insufficient cross-repository positive support")
    if {e.fact.repository for e in development} & {e.fact.repository for e in validation}:
        raise ValueError("validation overlaps development")
    if set().union(*(e.fact.source_digests for e in development)) & set().union(
            *(e.fact.source_digests for e in validation)):
        raise ValueError("validation overlaps development")
    if {e.review_digest for e in development} & {e.review_digest for e in validation}:
        raise ValueError("review evidence overlaps development")
    if not passes(assess(rule, development)):
        raise ValueError("development no longer supports rule")
    if isinstance(rule, ReturnRelation):
        pairs = [(e.fact.annotation, e.fact.returned) for e in development + validation]
        if len(pairs) != len(set(pairs)):
            raise ValueError("reused semantic family in relation evaluation")
    return assess(rule, validation)


def _example(payload):
    data = json.loads(payload)
    return Example(Fact(**data["fact"]), data["label"], data["review_digest"], data["partition"])


def _rule(payload):
    data = json.loads(payload)
    if data.get("grammar") == "incompatible-return/1":
        return ReturnRelation(**data)
    if "clauses" in data:
        cls = RuleSet if data.get("grammar") == "rule-set/1" else RuleUnion
        return cls(tuple(tuple(tuple(p) for p in clause)
                         for clause in data["clauses"]),
                   data["vocabulary"], data["grammar"])
    return Rule(tuple(tuple(p) for p in data["predicates"]), data["vocabulary"])


class LocalKnowledge:
    """Single-operator local prototype; scope keys are not authentication.

    Store only sanitized facts. Not exposed through the production HTTP API.
    """
    def __init__(self, path: Path, scope: str, experiment: str | None = None, *, read_only=False):
        _check_hex(scope)
        if experiment is not None:
            _check_hex(experiment)
        self.owner = scope
        self.experiment = experiment
        self.scope = scope if experiment is None else digest(["experiment/1", scope, experiment])
        if read_only:
            self.db = sqlite3.connect(Path(path).absolute().as_uri() + "?mode=ro",
                                      uri=True, timeout=2)
        else:
            self.db = sqlite3.connect(path, timeout=5)
        self.db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2 * MAX_CAPTURE_BYTES)
        self.db.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
        self.db.execute("PRAGMA trusted_schema=OFF")
        if read_only:
            self.db.execute("PRAGMA query_only=ON")
            try:
                self._namespace_check()
            except Exception:
                self.db.close()
                raise
            return
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS legacy_namespaces (scope TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS policy_revocations (
                owner TEXT PRIMARY KEY, id TEXT NOT NULL, payload TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS policy_rotations (
                owner TEXT NOT NULL, epoch INTEGER NOT NULL, id TEXT NOT NULL,
                payload TEXT NOT NULL, PRIMARY KEY(owner,epoch), UNIQUE(owner,id));
            CREATE TABLE IF NOT EXISTS holdout_custodians (
                owner TEXT PRIMARY KEY, public_key TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS final_holdouts (
                owner TEXT NOT NULL, id TEXT NOT NULL, proposal TEXT NOT NULL,
                corpus TEXT NOT NULL, commitment TEXT NOT NULL, result TEXT,
                PRIMARY KEY(owner,id), UNIQUE(owner,proposal), UNIQUE(owner,corpus));
            CREATE TABLE IF NOT EXISTS observations (
                scope TEXT NOT NULL, id TEXT NOT NULL, partition TEXT NOT NULL,
                payload TEXT NOT NULL, PRIMARY KEY(scope,id));
            CREATE TABLE IF NOT EXISTS rules (
                scope TEXT NOT NULL, id TEXT NOT NULL, payload TEXT NOT NULL,
                development_digest TEXT NOT NULL, PRIMARY KEY(scope,id));
            CREATE TABLE IF NOT EXISTS validation_seals (
                scope TEXT PRIMARY KEY, proposal TEXT NOT NULL,
                validation_digest TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS qualifications (
                scope TEXT NOT NULL, rule_id TEXT NOT NULL, qualification_digest TEXT NOT NULL,
                payload TEXT NOT NULL, PRIMARY KEY(scope,rule_id));
            CREATE TABLE IF NOT EXISTS review_policies (
                owner TEXT PRIMARY KEY, development_key TEXT NOT NULL,
                validation_key TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS approval_policies (
                owner TEXT PRIMARY KEY, approval_key TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS approval_receipts (
                owner TEXT NOT NULL, id TEXT NOT NULL, version INTEGER NOT NULL,
                payload TEXT NOT NULL, PRIMARY KEY(owner,id), UNIQUE(version));
            CREATE TABLE IF NOT EXISTS captured_reports (
                owner TEXT NOT NULL, scope TEXT NOT NULL, id TEXT NOT NULL,
                payload TEXT NOT NULL, PRIMARY KEY(owner,scope,id));
            CREATE TABLE IF NOT EXISTS capture_partitions (
                owner TEXT NOT NULL, scope TEXT NOT NULL, report TEXT NOT NULL,
                partition TEXT NOT NULL CHECK (partition IN ('development','validation')),
                PRIMARY KEY(owner,scope,report));
            CREATE TABLE IF NOT EXISTS scan_capture_origins (
                owner TEXT NOT NULL, scope TEXT NOT NULL, report TEXT NOT NULL,
                scan_id TEXT NOT NULL, PRIMARY KEY(owner,scope,report,scan_id));
            CREATE TABLE IF NOT EXISTS learning_cycle_cursors (
                scope TEXT PRIMARY KEY, vocabulary TEXT NOT NULL, after_id TEXT);
            CREATE TABLE IF NOT EXISTS review_receipts (
                owner TEXT NOT NULL, id TEXT NOT NULL, scope TEXT NOT NULL,
                payload TEXT NOT NULL, PRIMARY KEY(owner,id));
            CREATE TABLE IF NOT EXISTS registry_fact_labels (
                owner TEXT NOT NULL, fact TEXT NOT NULL, label TEXT NOT NULL,
                PRIMARY KEY(owner,fact));
            CREATE TABLE IF NOT EXISTS registry_experiments (
                owner TEXT NOT NULL, experiment TEXT NOT NULL, scope TEXT NOT NULL,
                PRIMARY KEY(owner,experiment), UNIQUE(scope));
            CREATE TABLE IF NOT EXISTS registry_evidence (
                owner TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL,
                partition TEXT NOT NULL, scope TEXT NOT NULL,
                PRIMARY KEY(owner,kind,value));
            CREATE TABLE IF NOT EXISTS registry_seals (
                owner TEXT NOT NULL, validation_digest TEXT NOT NULL, scope TEXT NOT NULL,
                PRIMARY KEY(owner,validation_digest));
            CREATE TABLE IF NOT EXISTS registry_versions (
                version INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL,
                scope TEXT NOT NULL, rule_id TEXT, qualification_digest TEXT,
                approval_digest TEXT NOT NULL,
                CHECK ((rule_id IS NULL) = (qualification_digest IS NULL)));
            CREATE INDEX IF NOT EXISTS registry_versions_owner
                ON registry_versions(owner,version);
            CREATE TABLE IF NOT EXISTS activations (
                version INTEGER PRIMARY KEY AUTOINCREMENT, scope TEXT NOT NULL,
                rule_id TEXT NOT NULL, qualification_digest TEXT NOT NULL,
                approval_digest TEXT NOT NULL);
        """)
        try:
            with self.db:
                self.db.execute("BEGIN IMMEDIATE")
                self._namespace_check(reserve_legacy=True)
        except Exception:
            self.db.close()
            raise

    def _has_table(self, name):
        return self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                               (name,)).fetchone() is not None

    def _namespace_check(self, *, reserve_legacy=False):
        """Legacy and managed namespaces may never address the same state."""
        managed = self.db.execute("SELECT owner,experiment FROM registry_experiments WHERE scope=?",
                                  (self.scope,)).fetchone()
        if self.experiment is None:
            if managed is not None:
                raise ValueError("managed namespace required")
            if reserve_legacy:
                self.db.execute("INSERT OR IGNORE INTO legacy_namespaces VALUES (?)", (self.scope,))
            return
        if managed is not None:
            if managed != (self.owner, self.experiment):
                raise ValueError("managed namespace identity mismatch")
            return
        if self._has_table("legacy_namespaces") and self.db.execute(
                "SELECT 1 FROM legacy_namespaces WHERE scope=?", (self.scope,)).fetchone():
            raise ValueError("legacy namespace cannot be adopted")
        for table in ("observations", "rules", "validation_seals", "qualifications", "activations"):
            if self.db.execute(f"SELECT 1 FROM {table} WHERE scope=? LIMIT 1", (self.scope,)).fetchone():
                raise ValueError("unregistered namespace contains historical state")

    def is_revoked(self):
        return self.experiment is not None and self._has_table("policy_revocations") and (
            self.db.execute("SELECT 1 FROM policy_revocations WHERE owner=?",
                            (self.owner,)).fetchone() is not None)

    def _require_unrevoked(self):
        if self.is_revoked():
            raise ValueError("owner policy revoked")

    def key_status(self):
        from app.adaptive.keyring import load_history
        history = load_history(self)
        return {"epoch": len(history)-1, "roles": history[-1], "revoked": self.is_revoked()}

    def rotate_key(self, **attestation):
        from app.adaptive.keyring import rotate
        return rotate(self, **attestation)

    def revoke_policy(self, *, expected_version, evidence, signatures, epoch=None):
        """Two distinct enrolled role keys may permanently freeze an owner.

        This emergency control has no activation/experiment capacity dependency.
        Historic facts and explicit replay remain available; new use fails closed.
        """
        from app.adaptive.experience import revocation_statement, verify_statement
        from app.adaptive.keyring import load_history, key_for
        statement = revocation_statement(owner=self.owner, expected_version=expected_version,
                                         evidence=evidence, epoch=epoch)
        if self.experiment is None or not isinstance(signatures, dict) or len(signatures) != 2 or not set(signatures) <= {
                "development", "validation", "approval"}:
            raise ValueError("two distinct enrolled roles required")
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self._namespace_check()
            history = load_history(self)
            if set(history[-1]) != {"development", "validation", "approval"}:
                raise ValueError("distinct enrolled roles required")
            for role, signature in sorted(signatures.items()):
                verify_statement(key_for(history, role, epoch, current=True), statement, signature)
            payload = canonical({"statement": statement, "signatures": signatures})
            identity = digest({"statement": statement, "signatures": signatures})
            previous = self.db.execute("SELECT id,payload FROM policy_revocations WHERE owner=?",
                                       (self.owner,)).fetchone()
            if previous is not None:
                if previous != (identity, payload):
                    raise ValueError("owner policy revoked")
                return identity
            current = self._registry_version(None)
            if expected_version != (current[0] if current else None):
                raise ValueError("stale revocation version")
            self.db.execute("INSERT INTO policy_revocations VALUES (?,?,?)", (self.owner, identity, payload))
            return identity

    def _review_policy(self):
        if self.experiment is None:
            return None
        return self.db.execute(
            "SELECT development_key,validation_key FROM review_policies WHERE owner=?",
            (self.owner,)).fetchone()

    def enroll_reviewers(self, development_key, validation_key):
        """Pin separate reviewer keys before an owner has any managed experiments."""
        from app.adaptive.experience import public_key
        public_key(development_key)
        public_key(validation_key)
        if self.experiment is None or development_key == validation_key:
            raise ValueError("distinct reviewer keys and managed experiment required")
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self._require_unrevoked()
            existing = self._review_policy()
            if existing is not None:
                if existing != (development_key, validation_key):
                    raise ValueError("review policy already frozen")
                return
            if self.db.execute("SELECT 1 FROM registry_experiments WHERE owner=? LIMIT 1",
                               (self.owner,)).fetchone():
                raise ValueError("review policy requires fresh owner registry")
            self.db.execute("INSERT INTO review_policies VALUES (?,?,?)",
                            (self.owner, development_key, validation_key))

    def enroll_approver(self, approval_key):
        """Pin a distinct operator-selected approval key for a signed-review owner."""
        from app.adaptive.experience import public_key
        public_key(approval_key)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self._require_unrevoked()
            policy = self._review_policy()
            if policy is None or approval_key in policy:
                raise ValueError("distinct approver and enrolled reviewers required")
            row = self.db.execute("SELECT approval_key FROM approval_policies WHERE owner=?",
                                  (self.owner,)).fetchone()
            if row is not None:
                if row[0] != approval_key:
                    raise ValueError("approval policy already frozen")
                return
            self.db.execute("INSERT INTO approval_policies VALUES (?,?)",
                            (self.owner, approval_key))

    def apply_approval(self, action, expected_version, proposal, qualification,
                       target_version, evidence, signature, epoch=None):
        """Apply a signed compare-and-swap transition under one write transaction."""
        from app.adaptive.experience import approval_statement, verify_statement
        from app.evaluation.execution import current_execution

        if action != "disable":
            current_execution()
        if self.experiment is None:
            raise ValueError("managed experiment required")
        statement = approval_statement(owner=self.owner, scope=self.scope, action=action,
            expected_version=expected_version, proposal=proposal, qualification=qualification,
            target_version=target_version, evidence=evidence, epoch=epoch)
        from app.adaptive.keyring import load_history, key_for
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self._require_unrevoked()
            history = load_history(self)
            if "approval" not in history[-1]:
                raise ValueError("approval policy required")
            receipt = verify_statement(key_for(history, "approval", epoch, current=True), statement, signature)
            if self.db.execute("SELECT 1 FROM approval_receipts WHERE owner=? AND id=?",
                               (self.owner, receipt)).fetchone():
                raise ValueError("approval already consumed")
            current = self._registry_version(None)
            if expected_version != (current[0] if current else None):
                raise ValueError("stale approval version")
            scope = self.scope
            if action == "rollback":
                self.verify_scan_version(target_version)
                old = self._registry_version(target_version)
                scope, proposal, qualification = old[1:]
            if proposal is not None:
                self._qualified_rule(proposal, qualification, scope)
                # Recompute the report from signed evidence on the activation path.
                if action != "rollback":
                    self._verify_qualified_corpus(scope, proposal, qualification)
            if action == "advance":
                from app.adaptive.improvement import compare_qualified
                self.verify_scan_version(expected_version)
                comparison = compare_qualified(self, scope=scope, proposal=proposal,
                    qualification=qualification, baseline_version=expected_version)
                if not comparison["accepted"] or comparison["comparison_digest"] != evidence:
                    raise ValueError("significant improvement not established")
            self._register_experiment()
            version = self._append_registry_version(scope, proposal, qualification, receipt)
            payload = canonical({"statement": statement, "signature": signature})
            self.db.execute("INSERT INTO approval_receipts VALUES (?,?,?,?)",
                            (self.owner, receipt, version, payload))
            return version

    def _verify_qualified_corpus(self, scope, identity, qualification, *, include_development=False):
        rule, development_digest = self._proposal(identity, scope)
        policy = self._review_policy()
        from app.adaptive.keyring import load_history
        history = load_history(self)
        corpora = []
        capture_cache = {}
        for partition in ("development", "validation"):
            rows = self.db.execute(
                "SELECT payload FROM observations WHERE scope=? AND partition=? ORDER BY id LIMIT ?",
                (scope, partition, MAX_EXAMPLES + 1)).fetchall()
            if len(rows) > MAX_EXAMPLES:
                raise ValueError("example budget exceeded")
            examples = [_example(row[0]) for row in rows]
            for example in examples:
                self._verify_review_receipt(example, policy, capture_cache, history, expected_scope=scope)
            corpora.append(examples)
        development, validation = corpora
        if self.corpus_digest(development) != development_digest:
            raise ValueError("signed development corpus mismatch")
        row = self.db.execute(
            "SELECT payload FROM qualifications WHERE scope=? AND rule_id=? AND qualification_digest=?",
            (scope, identity, qualification)).fetchone()
        report = json.loads(row[0])
        if (self.corpus_digest(validation) != report["validation"]
                or qualify(rule, development, validation) != report["metrics"]):
            raise ValueError("signed qualification corpus mismatch")
        return (development, validation) if include_development else validation

    def _require_legacy_approval(self):
        if self._review_policy() is not None:
            raise ValueError("signed approval required")

    def capture_manifest(self, repo_dir, manifest, *, version=None, vocabulary=None):
        """Capture actual immutable-source analysis, never a caller-authored report."""
        from app.adaptive.repository import analyze_manifest
        if self.experiment is None:
            raise ValueError("managed experiment required")
        report = analyze_manifest(self, repo_dir, manifest, version=version, vocabulary=vocabulary)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self._store_capture(report)
        return report

    def _store_capture(self, report):
        """Store a verified capture inside the caller's transaction."""
        from app.adaptive.reports import validate_report
        validate_report(report)
        payload = canonical(report)
        identity = report["report_digest"]
        self._register_experiment()
        existing = self.db.execute(
            "SELECT payload FROM captured_reports WHERE owner=? AND scope=? AND id=?",
            (self.owner, self.scope, identity)).fetchone()
        if existing is not None:
            if existing[0] != payload:
                raise ValueError("captured report identity mismatch")
            return
        count = self.db.execute(
            "SELECT count(*) FROM captured_reports WHERE owner=?",
            (self.owner,)).fetchone()[0]
        if count >= MAX_CAPTURES:
            raise ValueError("capture budget exceeded")
        self.db.execute("INSERT INTO captured_reports VALUES (?,?,?,?)",
                        (self.owner, self.scope, identity, payload))

    def _captured_fact(self, scope, report_id, fact_id, cache=None):
        _check_hex(report_id)
        _check_hex(fact_id)
        cache_key = (scope, report_id)
        if cache is not None and cache_key in cache:
            fact = cache[cache_key].get(fact_id)
            if fact is None:
                raise ValueError("fact absent from captured report")
            return fact
        row = self.db.execute(
            "SELECT payload FROM captured_reports WHERE owner=? AND scope=? AND id=?",
            (self.owner, scope, report_id)).fetchone()
        if row is None:
            raise ValueError("captured report unavailable")
        if len(row[0]) > MAX_CAPTURE_BYTES:
            raise ValueError("capture byte budget exceeded")
        from app.adaptive.reports import validate_report
        report = json.loads(row[0])
        if not isinstance(report, dict) or report.get("report_digest") != report_id:
            raise ValueError("captured report identity mismatch")
        facts = {fact.identity: fact for fact in validate_report(report)}
        if cache is not None:
            if len(cache) >= MAX_CAPTURES:
                raise ValueError("capture verification budget")
            cache[cache_key] = facts
        fact = facts.get(fact_id)
        if fact is None:
            raise ValueError("fact absent from captured report")
        return fact

    def _reserve_capture_partition(self, report_id, partition):
        """A signed review assigns custody to the entire immutable capture.

        All observed source and supporting content identities travel together.
        Existing historical receipts remain readable; new reviews enforce this
        stronger capture-level partition rule before writing a label.
        """
        from app.adaptive.reports import validate_report
        self._register_experiment()
        existing = self.db.execute(
            "SELECT partition FROM capture_partitions WHERE owner=? AND scope=? AND report=?",
            (self.owner, self.scope, report_id)).fetchone()
        if existing is not None and existing[0] != partition:
            raise ValueError("capture partition already assigned")
        row = self.db.execute(
            "SELECT payload FROM captured_reports WHERE owner=? AND scope=? AND id=?",
            (self.owner, self.scope, report_id)).fetchone()
        if row is None:
            raise ValueError("captured report unavailable")
        report = json.loads(row[0])
        if report.get("report_digest") != report_id:
            raise ValueError("captured report identity mismatch")
        facts = validate_report(report)
        keys = {("repository", report["repository"])}
        keys.update(("source", source) for fact in facts for source in fact.source_digests)
        for kind, value in sorted(keys):
            prior = self.db.execute(
                "SELECT partition,scope FROM registry_evidence WHERE owner=? AND kind=? AND value=?",
                (self.owner, kind, value)).fetchone()
            if prior is not None:
                if prior[0] != partition or (partition == "validation" and prior[1] != self.scope):
                    raise ValueError("capture evidence overlaps an existing experiment holdout")
            else:
                self.db.execute("INSERT INTO registry_evidence VALUES (?,?,?,?,?)",
                                (self.owner, kind, value, partition, self.scope))
        if existing is None:
            self.db.execute("INSERT INTO capture_partitions VALUES (?,?,?,?)",
                            (self.owner, self.scope, report_id, partition))

    def record_review(self, report, fact, label, partition, evidence, signature, epoch=None, outcome=None):
        from app.adaptive.experience import review_statement, verify_statement
        from app.adaptive.feedback import feedback_statement, verify_outcome
        if self.experiment is None:
            raise ValueError("managed experiment required")
        make_statement = feedback_statement if outcome is not None else review_statement
        statement = make_statement(owner=self.owner, scope=self.scope, report=report,
                                     fact=fact, label=label, partition=partition, evidence=evidence, epoch=epoch)
        from app.adaptive.keyring import load_history, key_for
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self._require_unrevoked()
            policy = self._review_policy()
            if policy is None:
                raise ValueError("review policy required")
            history = load_history(self)
            key = key_for(history, partition, epoch, current=True)
            receipt = verify_statement(key, statement, signature)
            observation = self._captured_fact(self.scope, report, fact)
            if outcome is not None and verify_outcome(outcome, owner=self.owner, scope=self.scope,
                    report=report, observation=observation, history=history, current=True) != evidence:
                raise ValueError("repair outcome evidence mismatch")
            if partition == "validation" and self.db.execute(
                "SELECT 1 FROM scan_capture_origins WHERE owner=? AND scope=? AND report=? LIMIT 1",
                (self.owner, self.scope, report)).fetchone():
                raise ValueError("production scan captures are development only")
            example = Example(observation, label, receipt, partition)
            envelope = {"statement": statement, "signature": signature}
            if outcome is not None:
                envelope["outcome"] = outcome
            payload = canonical(envelope)
            existing = self.db.execute(
                "SELECT payload FROM review_receipts WHERE owner=? AND id=?",
                (self.owner, receipt)).fetchone()
            if existing is not None and existing[0] != payload:
                raise ValueError("review receipt identity mismatch")
            self._record(example)
            self._reserve_capture_partition(report, partition)
            if existing is None:
                self.db.execute("INSERT INTO review_receipts VALUES (?,?,?,?)",
                                (self.owner, receipt, self.scope, payload))
            return receipt

    def _verify_review_receipt(self, example, policy, cache=None, history=None, *, expected_scope=None):
        from app.adaptive.experience import review_statement, verify_statement
        from app.adaptive.feedback import feedback_statement, verify_outcome
        from app.adaptive.keyring import load_history, key_for
        row = self.db.execute(
            "SELECT scope,payload FROM review_receipts WHERE owner=? AND id=?",
            (self.owner, example.review_digest)).fetchone()
        if row is None:
            raise ValueError("signed review receipt missing")
        if example.partition == "validation" and row[0] != (expected_scope or self.scope):
            raise ValueError("validation review scope mismatch")
        data = json.loads(row[1])
        statement = data["statement"]
        is_feedback = statement.get("type") == "repolens-adaptive-remediation-feedback/1"
        make_statement = feedback_statement if is_feedback else review_statement
        expected = make_statement(owner=self.owner, scope=row[0],
            report=statement["report"], fact=example.fact.identity, label=example.label,
            partition=example.partition, evidence=statement["evidence"], epoch=statement.get("epoch"))
        history = history if history is not None else load_history(self)
        key = key_for(history, example.partition, statement.get("epoch"))
        if is_feedback:
            if verify_outcome(data.get("outcome"), owner=self.owner, scope=row[0],
                    report=statement["report"], observation=example.fact,
                    history=history, current=False) != statement["evidence"]:
                raise ValueError("repair outcome evidence mismatch")
        elif "outcome" in data:
            raise ValueError("unexpected repair outcome evidence")
        if statement != expected or verify_statement(key, statement, data["signature"]) != example.review_digest:
            raise ValueError("signed review receipt mismatch")
        if self._captured_fact(row[0], statement["report"], statement["fact"], cache) != example.fact:
            raise ValueError("signed review fact mismatch")
        if self._has_table("capture_partitions"):
            assigned = self.db.execute(
                "SELECT partition FROM capture_partitions WHERE owner=? AND scope=? AND report=?",
                (self.owner, row[0], statement["report"])).fetchone()
            if assigned is not None and assigned[0] != example.partition:
                raise ValueError("signed review capture partition mismatch")
        if example.partition == "validation" and self.db.execute(
                "SELECT 1 FROM scan_capture_origins WHERE owner=? AND scope=? AND report=? LIMIT 1",
                (self.owner, row[0], statement["report"])).fetchone():
            raise ValueError("production scan captures are development only")

    def _register_experiment(self):
        if self.experiment is None:
            raise ValueError("experiment required")
        self._namespace_check()
        self._require_unrevoked()
        existing = self.db.execute(
            "SELECT scope FROM registry_experiments WHERE owner=? AND experiment=?",
            (self.owner, self.experiment)).fetchone()
        if existing is None:
            count = self.db.execute(
                "SELECT count(*) FROM registry_experiments WHERE owner=?",
                (self.owner,)).fetchone()[0]
            if count >= MAX_RULES:
                raise ValueError("experiment budget exceeded")
            self.db.execute("INSERT INTO registry_experiments VALUES (?,?,?)",
                            (self.owner, self.experiment, self.scope))
        elif existing[0] != self.scope:
            raise ValueError("experiment identity mismatch")

    def _reserve_evidence(self, example):
        if self.experiment is None:
            return
        self._register_experiment()
        label = self.db.execute(
            "SELECT label FROM registry_fact_labels WHERE owner=? AND fact=?",
            (self.owner, example.fact.identity)).fetchone()
        if label is not None and label[0] != example.label:
            raise ValueError("contradictory cross-experiment observation")
        if label is None:
            # Legacy registries can have observations predating this index.
            previous = self.db.execute(
                "SELECT o.payload FROM observations o JOIN registry_experiments e ON e.scope=o.scope "
                "WHERE e.owner=? AND o.id=? LIMIT ?",
                (self.owner, example.fact.identity, MAX_RULES + 1)).fetchall()
            if len(previous) > MAX_RULES or any(_example(row[0]).label != example.label for row in previous):
                raise ValueError("contradictory cross-experiment observation")
            self.db.execute("INSERT INTO registry_fact_labels VALUES (?,?,?)",
                            (self.owner, example.fact.identity, example.label))
        keys = [("repository", example.fact.repository), ("review", example.review_digest)]
        keys.extend(("source", source) for source in sorted(example.fact.source_digests))
        for kind, value in keys:
            row = self.db.execute(
                "SELECT partition,scope FROM registry_evidence WHERE owner=? AND kind=? AND value=?",
                (self.owner, kind, value)).fetchone()
            if row is not None:
                if row[0] != example.partition or (row[0] == "validation" and row[1] != self.scope):
                    raise ValueError("evidence overlaps an existing experiment holdout")
            else:
                self.db.execute("INSERT INTO registry_evidence VALUES (?,?,?,?,?)",
                                (self.owner, kind, value, example.partition, self.scope))

    def close(self):
        self.db.close()

    def _count(self, table):
        # Table identifiers are internal constants, never supplied by callers.
        return self.db.execute(f"SELECT count(*) FROM {table} WHERE scope=?",
                               (self.scope,)).fetchone()[0]

    def examples(self, partition):
        self._namespace_check()
        if partition not in {"development", "validation"}:
            raise ValueError("invalid partition")
        rows = self.db.execute(
            "SELECT payload FROM observations WHERE scope=? AND partition=? ORDER BY id LIMIT ?",
            (self.scope, partition, MAX_EXAMPLES + 1)).fetchall()
        if len(rows) > MAX_EXAMPLES:
            raise ValueError("example budget exceeded")
        examples = [_example(row[0]) for row in rows]
        policy = self._review_policy()
        if policy is not None:
            from app.adaptive.keyring import load_history
            history = load_history(self)
            capture_cache = {}
            for example in examples:
                self._verify_review_receipt(example, policy, capture_cache, history)
        return examples

    @staticmethod
    def corpus_digest(examples):
        return digest(sorted(digest(example_payload(e)) for e in examples))

    def _seal(self):
        return self.db.execute(
            "SELECT proposal,validation_digest FROM validation_seals WHERE scope=?",
            (self.scope,)).fetchone()

    def seal_validation(self, identity, validation_digest):
        """Commit to one candidate and exact validation corpus before disclosure."""
        _check_hex(validation_digest)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            _, development_digest = self._proposal(identity)
            if development_digest != self.corpus_digest(self.examples("development")):
                raise ValueError("development corpus changed; create a new proposal")
            existing = self._seal()
            if existing:
                if existing != (identity, validation_digest):
                    raise ValueError("validation seal already frozen")
                return
            if self.examples("validation"):
                raise ValueError("validation already disclosed; use a fresh scope")
            if self.experiment is not None:
                self._register_experiment()
                row = self.db.execute(
                    "SELECT scope FROM registry_seals WHERE owner=? AND validation_digest=?",
                    (self.owner, validation_digest)).fetchone()
                if row is not None and row[0] != self.scope:
                    raise ValueError("validation corpus already committed to another experiment")
                if row is None:
                    self.db.execute("INSERT INTO registry_seals VALUES (?,?,?)",
                                    (self.owner, validation_digest, self.scope))
            self.db.execute("INSERT INTO validation_seals VALUES (?,?,?)",
                            (self.scope, identity, validation_digest))

    def record(self, example):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if self._review_policy() is not None:
                raise ValueError("signed review required")
            self._record(example)

    def _record(self, example):
        self._namespace_check()
        self._require_unrevoked()
        existing = self.db.execute("SELECT payload FROM observations WHERE scope=? AND id=?",
            (self.scope, example.fact.identity)).fetchone()
        payload = canonical(example_payload(example))
        if existing:
            if existing[0] != payload:
                raise ValueError("contradictory or repartitioned observation")
            return
        seal = self._seal()
        if example.partition == "development" and (seal or self.examples("validation")):
            raise ValueError("development frozen after validation seal or disclosure")
        if example.partition == "validation":
            if seal is None:
                raise ValueError("validation seal required before disclosure")
            if self._count("qualifications"):
                raise ValueError("validation corpus already qualified")
        count = self.db.execute("SELECT count(*) FROM observations WHERE scope=? AND partition=?",
            (self.scope, example.partition)).fetchone()[0]
        if count >= MAX_EXAMPLES:
            raise ValueError("example budget exceeded")
        self._reserve_evidence(example)
        self.db.execute("INSERT INTO observations VALUES (?,?,?,?)",
            (self.scope, example.fact.identity, example.partition, payload))

    def inherit_development(self, previous_experiment):
        """Copy reviewed development observations only; never validation labels."""
        _check_hex(previous_experiment)
        if self.experiment is None or previous_experiment == self.experiment:
            raise ValueError("distinct registered experiment required")
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            row = self.db.execute(
                "SELECT scope FROM registry_experiments WHERE owner=? AND experiment=?",
                (self.owner, previous_experiment)).fetchone()
            if row is None:
                raise ValueError("unknown previous experiment")
            rows = self.db.execute(
                "SELECT payload FROM observations WHERE scope=? AND partition='development' ORDER BY id LIMIT ?",
                (row[0], MAX_EXAMPLES + 1)).fetchall()
            if not rows or len(rows) > MAX_EXAMPLES:
                raise ValueError("invalid previous development corpus")
            policy = self._review_policy()
            from app.adaptive.keyring import load_history
            history = load_history(self) if policy is not None else None
            cache = {}
            for (payload,) in rows:
                example = _example(payload)
                if policy is not None:
                    self._verify_review_receipt(example, policy, cache, history)
                self._record(example)
            return len(rows)

    def propose(self):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self._require_unrevoked()
            examples = self.examples("development")
            rule = synthesize(examples)
            if rule is None:
                return None
            data = self.corpus_digest(examples)
            # A proposal is bound to the reviewed corpus, not just its rule.
            identity = digest([rule.identity, data])
            row = self.db.execute("SELECT payload FROM rules WHERE scope=? AND id=?",
                                  (self.scope, identity)).fetchone()
            if row is None:
                if self._seal() or self.examples("validation"):
                    raise ValueError("proposal frozen after validation seal or disclosure")
                if self._count("rules") >= MAX_RULES:
                    raise ValueError("proposal budget exceeded")
                self.db.execute("INSERT INTO rules VALUES (?,?,?,?)",
                    (self.scope, identity, canonical(asdict(rule)), data))
            return identity

    def _proposal(self, identity, scope=None):
        _check_hex(identity)
        scope = self.scope if scope is None else scope
        row = self.db.execute("SELECT payload,development_digest FROM rules WHERE scope=? AND id=?",
                              (scope, identity)).fetchone()
        if row is None:
            raise ValueError("unknown proposal")
        rule = _rule(row[0])
        if digest([rule.identity, row[1]]) != identity:
            raise ValueError("proposal identity mismatch")
        return rule, row[1]

    def validate(self, identity):
        from app.evaluation.execution import current_execution

        execution = current_execution()
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self._namespace_check()
            self._require_unrevoked()
            rule, development_digest = self._proposal(identity)
            development, validation = self.examples("development"), self.examples("validation")
            if development_digest != self.corpus_digest(development):
                raise ValueError("development corpus changed; create a new proposal")
            seal = self._seal()
            if seal is None or seal[0] != identity:
                raise ValueError("proposal has no matching validation seal")
            validation_digest = self.corpus_digest(validation)
            if seal[1] != validation_digest:
                raise ValueError("validation corpus does not match seal")
            report = {"proposal": identity, "development": development_digest, "execution": execution,
                      "validation": validation_digest,
                      "metrics": qualify(rule, development, validation),
                      "disabled_metrics": {
                          "tp": 0, "fn": sum(e.label == "positive" for e in validation),
                          "fp": 0, "tn": sum(e.label == "negative" for e in validation),
                          "ambiguous_matches": 0,
                      }}
            report["passed"] = passes(report["metrics"])
            qid = digest(report)
            existing = self.db.execute("SELECT qualification_digest FROM qualifications WHERE scope=? AND rule_id=?",
                                       (self.scope, identity)).fetchone()
            if existing and existing[0] != qid:
                raise ValueError("qualification already frozen")
            if not existing:
                self.db.execute("INSERT INTO qualifications VALUES (?,?,?,?)",
                                (self.scope, identity, qid, canonical(report)))
            return {**report, "qualification_digest": qid}

    def _qualified_rule(self, identity, qualification_digest, scope):
        from app.evaluation.execution import running_identity

        _check_hex(qualification_digest)
        rule, development_digest = self._proposal(identity, scope)
        row = self.db.execute(
            "SELECT payload FROM qualifications WHERE scope=? AND rule_id=? AND qualification_digest=?",
            (scope, identity, qualification_digest)).fetchone()
        if row is None:
            raise ValueError("qualification missing")
        report = json.loads(row[0])
        if (digest(report) != qualification_digest or not report["passed"]
                or report["proposal"] != identity or report["development"] != development_digest
                or not passes(report["metrics"])):
            raise ValueError("qualification not passed")
        if report.get("execution", {}).get("identity") != running_identity():
            raise ValueError("qualification engine changed")
        seal = self.db.execute(
            "SELECT proposal,validation_digest FROM validation_seals WHERE scope=?",
            (scope,)).fetchone()
        if seal != (identity, report["validation"]):
            raise ValueError("qualification has no matching validation seal")
        return rule

    def _append_registry_version(self, scope, identity, qualification_digest, approval_digest):
        count = self.db.execute("SELECT count(*) FROM registry_versions WHERE owner=?",
                                (self.owner,)).fetchone()[0]
        # Preserve the final slot for disabling, including a bounded migration
        # exception for a legacy registry already at its old active cap.
        if identity is not None and count >= MAX_ACTIVATIONS - 1:
            raise ValueError("activation budget exceeded; final slot reserved for disable")
        if count >= MAX_ACTIVATIONS:
            current = self._registry_version(None)
            if not (count == MAX_ACTIVATIONS and identity is None and current and current[2] is not None):
                raise ValueError("activation budget exceeded")
        return self.db.execute(
            "INSERT INTO registry_versions(owner,scope,rule_id,qualification_digest,approval_digest) VALUES (?,?,?,?,?)",
            (self.owner, scope, identity, qualification_digest, approval_digest)).lastrowid

    def activate(self, identity, qualification_digest, approval_digest):
        from app.evaluation.execution import current_execution

        _check_hex(approval_digest)
        current_execution()
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self._require_legacy_approval()
            self._qualified_rule(identity, qualification_digest, self.scope)
            if self.experiment is not None:
                self._register_experiment()
                return self._append_registry_version(self.scope, identity, qualification_digest, approval_digest)
            if self._count("activations") >= MAX_ACTIVATIONS:
                raise ValueError("activation budget exceeded")
            return self.db.execute("INSERT INTO activations(scope,rule_id,qualification_digest,approval_digest) VALUES (?,?,?,?)",
                (self.scope, identity, qualification_digest, approval_digest)).lastrowid

    def disable(self, approval_digest):
        _check_hex(approval_digest)
        if self.experiment is None:
            raise ValueError("experiment required")
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self._require_legacy_approval()
            self._register_experiment()
            return self._append_registry_version(self.scope, None, None, approval_digest)

    def _registry_version(self, version):
        if version is None:
            return self.db.execute(
                "SELECT version,scope,rule_id,qualification_digest FROM registry_versions WHERE owner=? ORDER BY version DESC LIMIT 1",
                (self.owner,)).fetchone()
        row = self.db.execute(
            "SELECT version,scope,rule_id,qualification_digest FROM registry_versions WHERE owner=? AND version=?",
            (self.owner, version)).fetchone()
        if row is None:
            raise ValueError("unknown version")
        return row

    def verify_scan_version(self, version):
        """Authenticate the selected version in a consistent registry snapshot."""
        if not self.db.in_transaction:
            # CLI callers and read-only consumers may enter without a transaction.
            # Keep all authority and corpus reads in one snapshot, without taking
            # ownership of a transaction already held by the caller.
            self.db.execute("BEGIN")
            try:
                return self.verify_scan_version(version)
            finally:
                self.db.rollback()
        from app.adaptive.experience import approval_statement, verify_statement
        if self.experiment is None or type(version) is not int or not 1 <= version < 2**63:
            raise ValueError("signed scan version required")
        self._require_unrevoked()
        from app.adaptive.keyring import load_history, key_for
        history = load_history(self)
        if "approval" not in history[-1] or self._review_policy() is None:
            raise ValueError("approval policy required")
        cursor = version
        for _ in range(MAX_ACTIVATIONS + 1):
            row = self._registry_version(cursor)
            receipt = self.db.execute(
                "SELECT a.id,a.payload FROM approval_receipts a JOIN registry_versions v "
                "ON a.version=v.version AND a.owner=v.owner AND a.id=v.approval_digest "
                "WHERE a.owner=? AND a.version=?", (self.owner, cursor)).fetchone()
            if receipt is None:
                raise ValueError("signed approval receipt missing")
            try:
                data = json.loads(receipt[1])
                statement = data["statement"]
                expected = approval_statement(owner=self.owner, scope=statement["scope"],
                    action=statement["action"], expected_version=statement["expected_version"],
                    proposal=statement["proposal"], qualification=statement["qualification"],
                    target_version=statement["target_version"], evidence=statement["evidence"], epoch=statement.get("epoch"))
                key = key_for(history, "approval", statement.get("epoch"))
                if statement != expected or verify_statement(key, statement, data["signature"]) != receipt[0]:
                    raise ValueError("signed approval receipt mismatch")
            except (KeyError, TypeError, ValueError) as exc:
                raise ValueError("signed approval receipt invalid") from exc
            previous = self.db.execute(
                "SELECT version FROM registry_versions WHERE owner=? AND version<? ORDER BY version DESC LIMIT 1",
                (self.owner, cursor)).fetchone()
            if statement["expected_version"] != (previous[0] if previous else None):
                raise ValueError("signed approval predecessor mismatch")
            target = (statement["scope"], statement["proposal"], statement["qualification"])
            if statement["action"] == "rollback":
                next_version = statement["target_version"]
                if next_version >= cursor:
                    raise ValueError("invalid rollback history")
                target = self._registry_version(next_version)[1:]
                if tuple(row[1:]) != tuple(target):
                    raise ValueError("signed approval target mismatch")
                cursor = next_version
                continue
            if tuple(row[1:]) != tuple(target):
                raise ValueError("signed approval target mismatch")
            if row[2] is not None:
                self._qualified_rule(row[2], row[3], row[1])
                self._verify_qualified_corpus(row[1], row[2], row[3])
            if statement["action"] == "advance":
                from app.adaptive.improvement import compare_qualified
                comparison = compare_qualified(self, scope=row[1], proposal=row[2],
                    qualification=row[3], baseline_version=statement["expected_version"])
                if comparison["comparison_digest"] != statement["evidence"]:
                    # Replay historical comparison policies exactly. Only the
                    # current policy can authorize a new signed advance.
                    comparison = compare_qualified(self, scope=row[1], proposal=row[2],
                        qualification=row[3], baseline_version=statement["expected_version"],
                        require_inheritance=False)
                if comparison["comparison_digest"] != statement["evidence"]:
                    comparison = compare_qualified(self, scope=row[1], proposal=row[2],
                        qualification=row[3], baseline_version=statement["expected_version"],
                        retain_development=False)
                if not comparison["accepted"] or comparison["comparison_digest"] != statement["evidence"]:
                    raise ValueError("signed improvement evidence mismatch")
            return version
        raise ValueError("rollback history budget exceeded")

    def version_vocabulary(self, version):
        """Return the exact vocabulary of an active historical version."""
        if version is None:
            return None
        if self.experiment is not None:
            row = self._registry_version(version)
            return None if row[2] is None else self._proposal(row[2], row[1])[0].vocabulary
        row = self.db.execute("SELECT rule_id FROM activations WHERE scope=? AND version=?",
                              (self.scope, version)).fetchone()
        if row is None:
            raise ValueError("unknown version")
        return self._proposal(row[0])[0].vocabulary

    def evaluate(self, facts, version=None):
        self._namespace_check()
        if version is None and self.is_revoked():
            return {"version": None, "advisories": []}
        if len(facts) > MAX_FACTS:
            raise ValueError("fact budget exceeded")
        if self.experiment is not None:
            row = self._registry_version(version)
            if row is None or row[2] is None:
                return {"version": row[0] if row else None, "advisories": []}
            rule = self._qualified_rule(row[2], row[3], row[1])
            return {"version": row[0], "proposal": row[2],
                    "advisories": [{"fact": f.identity, "line": f.line, "status": "ADVISORY_ONLY"}
                                   for f in facts if rule.matches(f)]}
        if version is None:
            row = self.db.execute("SELECT version,rule_id FROM activations WHERE scope=? ORDER BY version DESC LIMIT 1",
                                  (self.scope,)).fetchone()
        else:
            row = self.db.execute("SELECT version,rule_id FROM activations WHERE scope=? AND version=?",
                                  (self.scope, version)).fetchone()
            if row is None:
                raise ValueError("unknown version")
        if row is None:
            return {"version": None, "advisories": []}
        rule, _ = self._proposal(row[1])
        return {"version": row[0], "proposal": row[1],
                "advisories": [{"fact": f.identity, "line": f.line, "status": "ADVISORY_ONLY"}
                               for f in facts if rule.matches(f)]}

    def rollback(self, version, approval_digest):
        from app.evaluation.execution import current_execution

        current_execution()
        if self.experiment is not None:
            _check_hex(approval_digest)
            if type(version) is not int or version < 1:
                raise ValueError("unknown version")
            with self.db:
                self.db.execute("BEGIN IMMEDIATE")
                self._require_legacy_approval()
                row = self._registry_version(version)
                if row[2] is not None:
                    self._qualified_rule(row[2], row[3], row[1])
                return self._append_registry_version(row[1], row[2], row[3], approval_digest)
        row = self.db.execute("SELECT rule_id,qualification_digest FROM activations WHERE scope=? AND version=?",
                              (self.scope, version)).fetchone()
        if row is None:
            raise ValueError("unknown version")
        return self.activate(row[0], row[1], approval_digest)

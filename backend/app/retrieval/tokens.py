"""Shared versioned lexical normalization; no query-time vocabulary scans."""

import re
from collections import Counter

TOKENIZER_VERSION = "identifier-tokens/2"

_STOPWORDS = frozenset({
    "self", "cls", "def", "none", "true", "false", "pass",
    "in", "is", "not", "and", "or", "as",
    "the", "to", "of", "that", "this", "it", "be", "are", "was", "by", "on", "at", "an",
})
_WORD_RE = re.compile(r"\w+")
_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def lexical_tokens(text: str) -> Counter:
    result = Counter()
    for word in _WORD_RE.findall(text):
        lower = word.lower()
        if "_" not in word and word.islower():
            if 1 < len(lower) <= 128 and lower not in _STOPWORDS and not lower.isdigit():
                result[lower] += 1
            continue
        forms = {lower}
        forms.update(part.lower() for part in _CAMEL_RE.sub("_", word).split("_"))
        for form in forms:
            if 1 < len(form) <= 128 and form not in _STOPWORDS and not form.isdigit():
                result[form] += 1
    return result

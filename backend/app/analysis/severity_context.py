"""Narrow configuration-review priority, not a vulnerability severity override.

Recognize only simple literal Terraform security-group egress blocks. Dynamic
HCL, expressions, unresolved deployment, and unsupported rules remain unknown.
"""
import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from app.analysis.config_context import normalize_rule_id


@dataclass(frozen=True)
class ConfigurationPriority:
    priority: str
    reason: str


_RESOURCE = re.compile(r'^\s*resource\s+"aws_security_group"\s+"[A-Za-z0-9_-]+"\s*\{\s*$')
_EGRESS = re.compile(r'^\s*egress\s*\{\s*$')
_CIDR = re.compile(r'^\s*cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"\s*\]\s*$')
_CLOSE = re.compile(r'^\s*\}\s*$')
_LITERAL_FIELD = re.compile(r'^\s*(?:from_port|to_port|protocol|description)\s*=\s*(?:"[^"\\\r\n]*"|[0-9]+)\s*$')


def terraform_priority(path: str, source: str, rule_id: str | None, start: int, end: int) -> ConfigurationPriority | None:
    if PurePosixPath(path).suffix != ".tf" or normalize_rule_id(rule_id) != "AWS-0104" or len(source.encode("utf-8")) > 1_048_576:
        return None
    # This deliberately does not parse HCL expressions or heredocs. Any
    # unsupported syntax in a candidate block prevents independent proof.
    # Block comments/heredocs can contain entire apparent resource blocks;
    # refuse this narrow proof rather than interpret embedded text as HCL.
    if any(token in source for token in ("/*", "*/", "<<")):
        return None
    lines = source.splitlines()
    for i, line in enumerate(lines):
        if not _RESOURCE.fullmatch(line):
            continue
        # Only direct resource children in a simple bounded resource body.
        depth = 1
        matched = False
        for j in range(i + 1, min(len(lines), i + 257)):
            current = lines[j]
            if depth == 1 and _EGRESS.fullmatch(current):
                cidr_line = None
                for k in range(j + 1, min(len(lines), j + 33)):
                    entry = lines[k]
                    if _CLOSE.fullmatch(entry):
                        if cidr_line is not None and start <= cidr_line + 1 <= end:
                            matched = True
                        break
                    if _CIDR.fullmatch(entry):
                        if cidr_line is not None:
                            break
                        cidr_line = k
                    elif not _LITERAL_FIELD.fullmatch(entry) and entry.strip():
                        break
            # Ignore braces inside complete quoted strings and line comments;
            # incomplete quoted expressions are outside this bounded subset.
            structural = re.sub(r'"(?:\\.|[^"\\])*"', '""', current)
            structural = structural.split("#", 1)[0].split("//", 1)[0]
            if structural.count('"') % 2:
                break
            depth += structural.count("{") - structural.count("}")
            if depth <= 0:
                if depth == 0 and matched and _CLOSE.fullmatch(current):
                    return ConfigurationPriority("MEDIUM", "Attested configuration contains unrestricted IPv4 outbound CIDR. This is a network-hardening review priority; deployed exposure and exploitability are not established.")
                break
    return None

"""Independent, bounded structural check of literal workflow references.

No YAML constructors, action execution, network access or expression evaluation.
Only a recorded configuration fact is returned, not runtime impact.
"""
import re

MAX_SOURCE = 65_536
MAX_TOKENS = 8192
MAX_DEPTH = 32
WORKFLOW_SOURCE = 'repolens-workflow-security'
WORKFLOW_RULE = 'github-actions.mutable-action-reference'
WORKFLOW_PATH = re.compile(r'\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml\Z')
ACTION = re.compile(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@([A-Za-z0-9_./-]+)\Z')


def valid_workflow_path(path):
    return isinstance(path, str) and len(path) <= 512 and bool(WORKFLOW_PATH.fullmatch(path))


def mutable_reference(source, anchor):
    if not isinstance(source, str) or not 0 < len(source) <= MAX_SOURCE or type(anchor) is not int or anchor < 1:
        return False
    try:
        import yaml
    except ImportError:
        return False
    try:
        # Reject aliases, explicit tags, directives and excessive structure
        # before composing. BaseLoader creates syntax nodes only.
        for count, token in enumerate(yaml.scan(source, Loader=yaml.BaseLoader), 1):
            if count > MAX_TOKENS or isinstance(token, (yaml.tokens.AliasToken, yaml.tokens.AnchorToken,
                    yaml.tokens.TagToken, yaml.tokens.DirectiveToken)):
                return False
        depth = documents = 0
        for count, event in enumerate(yaml.parse(source, Loader=yaml.BaseLoader), 1):
            if count > MAX_TOKENS:
                return False
            if isinstance(event, yaml.events.DocumentStartEvent):
                documents += 1
                if documents > 1:
                    return False
            elif isinstance(event, (yaml.events.MappingStartEvent, yaml.events.SequenceStartEvent)):
                depth += 1
                if depth > MAX_DEPTH:
                    return False
            elif isinstance(event, (yaml.events.MappingEndEvent, yaml.events.SequenceEndEvent)):
                depth -= 1
        root = yaml.compose(source, Loader=yaml.BaseLoader)
        if not isinstance(root, yaml.nodes.MappingNode):
            return False

        mappings = {}
        pending = [root]
        count = 0
        while pending:
            node = pending.pop()
            count += 1
            if count > MAX_TOKENS:
                return False
            if isinstance(node, yaml.nodes.MappingNode):
                entries = {}
                for key, value in node.value:
                    if not isinstance(key, yaml.nodes.ScalarNode) or key.value == '<<' or key.value in entries:
                        return False
                    entries[key.value] = (key, value)
                    pending.append(value)
                mappings[id(node)] = entries
            elif isinstance(node, yaml.nodes.SequenceNode):
                pending.extend(node.value)
            elif not isinstance(node, yaml.nodes.ScalarNode):
                return False

        def mapping(node):
            return mappings.get(id(node), {})

        def qualifies(pair):
            if pair is None:
                return False
            key, value = pair
            if (not isinstance(value, yaml.nodes.ScalarNode) or value.style not in (None, "'", '"')
                    or key.start_mark.line + 1 != anchor or value.start_mark.line + 1 != anchor
                    or value.end_mark.line + 1 != anchor):
                return False
            match = ACTION.fullmatch(value.value)
            if match is None:
                return False
            ref = match.group(1)
            # A full commit hash is excluded; other literal refs are not pins.
            return not bool(re.fullmatch(r'[0-9a-fA-F]{40}', ref))

        jobs_pair = mapping(root).get('jobs')
        if jobs_pair is None or not isinstance(jobs_pair[1], yaml.nodes.MappingNode):
            return False
        matches = 0
        for _, job in mapping(jobs_pair[1]).values():
            if not isinstance(job, yaml.nodes.MappingNode):
                return False
            job_fields = mapping(job)
            if qualifies(job_fields.get('uses')):
                matches += 1
            steps = job_fields.get('steps')
            if steps is not None:
                if not isinstance(steps[1], yaml.nodes.SequenceNode):
                    return False
                for step in steps[1].value:
                    if not isinstance(step, yaml.nodes.MappingNode):
                        return False
                    if qualifies(mapping(step).get('uses')):
                        matches += 1
        return matches == 1
    except (yaml.YAMLError, RecursionError, ValueError, TypeError, IndexError):
        return False

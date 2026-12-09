"""Bounded, non-executing configuration syntax and local deployment context.

This is deliberately a restricted subset, not a Kubernetes/Kustomize renderer.
Unsupported syntax, ambiguous resources and missing attested files are unknown.
No remote resources, plugins, shell commands, environment expansion or aliases.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from pathlib import PurePosixPath
import posixpath
import re
from typing import Callable

import yaml
from yaml.nodes import MappingNode, ScalarNode, SequenceNode
from yaml.events import AliasEvent, MappingStartEvent, MappingEndEvent, SequenceStartEvent, SequenceEndEvent

MAX_YAML_BYTES = 1_048_576
MAX_YAML_EVENTS = 30_000
MAX_YAML_DEPTH = 48
MAX_CONTEXT_FILES = 64
MAX_CONTEXT_BYTES = 4_194_304
MAX_RENDERED_NODES = 150_000


class ContextUnknown(ValueError):
    """Insufficient bounded, supported configuration evidence."""


def yaml_documents(text: str):
    if len(text.encode("utf-8")) > MAX_YAML_BYTES:
        raise ContextUnknown("YAML byte budget")
    depth = 0
    try:
        for index, event in enumerate(yaml.parse(text, Loader=yaml.SafeLoader)):
            if index >= MAX_YAML_EVENTS or isinstance(event, AliasEvent):
                raise ContextUnknown("YAML event or alias budget")
            if getattr(event, "anchor", None) or getattr(event, "tag", None):
                raise ContextUnknown("YAML anchor or explicit tag unsupported")
            if isinstance(event, (MappingStartEvent, SequenceStartEvent)):
                depth += 1
                if depth > MAX_YAML_DEPTH:
                    raise ContextUnknown("YAML depth budget")
            elif isinstance(event, (MappingEndEvent, SequenceEndEvent)):
                depth -= 1
        return list(yaml.compose_all(text, Loader=yaml.SafeLoader))
    except (yaml.YAMLError, RecursionError) as exc:
        raise ContextUnknown("YAML syntax unavailable") from exc


def scalar_assignments(text: str):
    """Yield scalar string assignments with real source ranges, including block strings."""
    def walk(node):
        if isinstance(node, MappingNode):
            keys = set()
            for key, value in node.value:
                if not isinstance(key, ScalarNode) or key.value in keys:
                    raise ContextUnknown("Ambiguous mapping key")
                keys.add(key.value)
                if isinstance(value, ScalarNode) and value.tag == "tag:yaml.org,2002:str":
                    end = value.end_mark.line + (1 if value.end_mark.column else 0)
                    yield key.value, value.value, key.start_mark.line + 1, max(key.start_mark.line + 1, end)
                elif isinstance(value, (MappingNode, SequenceNode)):
                    yield from walk(value)
        elif isinstance(node, SequenceNode):
            for item in node.value:
                yield from walk(item)
    return [item for doc in yaml_documents(text) for item in walk(doc)]


def _plain(node):
    if isinstance(node, ScalarNode):
        if node.tag == "tag:yaml.org,2002:null":
            return None
        if node.tag == "tag:yaml.org,2002:bool":
            if node.value.lower() not in {"true", "false"}:
                raise ContextUnknown("Ambiguous YAML boolean spelling")
            return node.value.lower() == "true"
        if node.tag not in {"tag:yaml.org,2002:str", "tag:yaml.org,2002:int", "tag:yaml.org,2002:float"}:
            raise ContextUnknown("Unsupported scalar")
        return node.value
    if isinstance(node, SequenceNode):
        return [_plain(child) for child in node.value]
    if isinstance(node, MappingNode):
        result = {}
        for key, value in node.value:
            if not isinstance(key, ScalarNode) or key.value in result or key.value == "<<":
                raise ContextUnknown("Ambiguous mapping")
            result[key.value] = _plain(value)
        return result
    raise ContextUnknown("Unsupported YAML node")


def _local_path(parent: str, target: str) -> str:
    if not isinstance(target, str) or not target or "\\" in target or ":" in target or target.startswith("/"):
        raise ContextUnknown("Nonlocal reference")
    path = posixpath.normpath(posixpath.join(posixpath.dirname(parent), target))
    if path == ".." or path.startswith("../"):
        raise ContextUnknown("Reference leaves repository")
    return path


def _identity(obj):
    metadata = obj.get("metadata")
    if not isinstance(metadata, dict) or not isinstance(metadata.get("name"), str):
        raise ContextUnknown("Resource identity unavailable")
    kind = obj.get("kind")
    api = obj.get("apiVersion")
    if not isinstance(kind, str) or not isinstance(api, str) or not kind or not api or not metadata["name"]:
        raise ContextUnknown("Resource type unavailable")
    if metadata.get("namespace") is not None and not isinstance(metadata["namespace"], str):
        raise ContextUnknown("Resource type unavailable")
    return api, kind, metadata["name"], metadata.get("namespace")


def _merge(base, patch, field=None):
    if isinstance(patch, dict):
        if not isinstance(base, dict):
            base = {}
        if any(str(key).startswith("$") for key in patch):
            raise ContextUnknown("Unsupported patch directive")
        result = dict(base)
        for key, value in patch.items():
            if value is None:
                result.pop(key, None)
            else:
                result[key] = _merge(result.get(key), value, key)
        return result
    if isinstance(patch, list) and base is not None:
        # Only named-list merges used by common workload fields are supported.
        if field not in {"containers", "initContainers", "env", "volumes"} or not isinstance(base, list) or not all(isinstance(item, dict) and isinstance(item.get("name"), str) for item in [*base, *patch]):
            raise ContextUnknown("Ambiguous list patch")
        merged = {item["name"]: item for item in base}
        if len(merged) != len(base) or len({item["name"] for item in patch}) != len(patch):
            raise ContextUnknown("Duplicate named-list item")
        for item in patch:
            merged[item["name"]] = _merge(merged.get(item["name"]), item)
        return list(merged.values())
    return deepcopy(patch)


@dataclass(frozen=True)
class Resource:
    value: dict
    origins: frozenset[str]


class LocalDeploymentContext:
    def __init__(self, paths, read: Callable[[str], str | None]):
        self.paths = frozenset(paths)
        self.read = read
        self.cache = {}
        self.render_cache = {}
        self.bytes_read = 0
        self.render_steps = 0
        self.rendered_nodes = 0

    def documents(self, path):
        if path not in self.paths:
            raise ContextUnknown("Reference is not in the attested manifest")
        if path not in self.cache:
            if len(self.cache) >= MAX_CONTEXT_FILES:
                raise ContextUnknown("Deployment file budget")
            text = self.read(path)
            if text is None:
                raise ContextUnknown("Attested source unavailable")
            self.bytes_read += len(text.encode("utf-8"))
            if self.bytes_read > MAX_CONTEXT_BYTES:
                raise ContextUnknown("Deployment byte budget")
            self.cache[path] = [_plain(node) for node in yaml_documents(text) if node is not None]
        return self.cache[path]

    def _entry(self, path):
        if path in self.paths:
            return path
        possible = [posixpath.join(path, name) for name in ("kustomization.yaml", "kustomization.yml", "Kustomization")]
        found = [item for item in possible if item in self.paths]
        if len(found) != 1:
            raise ContextUnknown("Local base unavailable or ambiguous")
        return found[0]

    def rendered(self, path):
        if path not in self.render_cache:
            try:
                self.render_cache[path] = self.render(path)
            except (ContextUnknown, TypeError, AttributeError, KeyError, ValueError):
                self.render_cache[path] = None
        return self.render_cache[path]

    def _charge_nodes(self, value):
        pending = [value]
        while pending:
            node = pending.pop()
            self.rendered_nodes += 1
            if self.rendered_nodes > MAX_RENDERED_NODES:
                raise ContextUnknown("Rendered configuration node budget")
            if isinstance(node, dict):
                pending.extend(node.values())
            elif isinstance(node, list):
                pending.extend(node)

    def render(self, path, stack=()):
        self.render_steps += 1
        if self.render_steps > 512 or path in stack or len(stack) >= 8:
            raise ContextUnknown("Deployment recursion budget")
        docs = self.documents(path)
        if len(docs) != 1 or not isinstance(docs[0], dict) or docs[0].get("kind") != "Kustomization":
            if not all(isinstance(doc, dict) for doc in docs):
                raise ContextUnknown("Unsupported resource document")
            for doc in docs:
                _identity(doc)
                self._charge_nodes(doc)
            return [Resource(deepcopy(doc), frozenset({path})) for doc in docs]
        cfg = docs[0]
        allowed = {"apiVersion", "kind", "namespace", "resources", "patches", "images"}
        if set(cfg) - allowed:
            raise ContextUnknown("Unsupported Kustomization transformer")
        resources = []
        if not isinstance(cfg.get("resources", []), list):
            raise ContextUnknown("Unsupported resources")
        for reference in cfg.get("resources", []):
            resources.extend(self.render(self._entry(_local_path(path, reference)), (*stack, path)))
            if len(resources) > 512:
                raise ContextUnknown("Deployment resource budget")
        identities = [_identity(resource.value) for resource in resources]
        if len(identities) != len(set(identities)):
            raise ContextUnknown("Duplicate resource identity")
        if not isinstance(cfg.get("patches", []), list):
            raise ContextUnknown("Unsupported patches")
        for spec in cfg.get("patches", []):
            if not isinstance(spec, dict) or set(spec) - {"path", "target"} or "path" not in spec:
                raise ContextUnknown("Unsupported patch form")
            patch_path = _local_path(path, spec["path"])
            patches = self.documents(patch_path)
            if len(patches) != 1 or not isinstance(patches[0], dict):
                raise ContextUnknown("Unsupported patch document")
            patch = patches[0]
            api, kind, name, namespace = _identity(patch)
            target = spec.get("target") or {}
            if not isinstance(target, dict) or set(target) - {"group", "version", "kind", "name", "namespace"}:
                raise ContextUnknown("Unsupported patch selector")
            group, _, version = api.rpartition("/")
            expected = {"group": group, "version": version, "kind": kind, "name": name, "namespace": namespace}
            if any(expected.get(key) != value for key, value in target.items()):
                raise ContextUnknown("Selector and patch identity differ")
            matches = [i for i, resource in enumerate(resources) if _identity(resource.value)[:3] == (api, kind, name) and (namespace is None or _identity(resource.value)[3] == namespace)]
            if len(matches) != 1:
                raise ContextUnknown("Patch target unavailable or ambiguous")
            i = matches[0]
            if patch.get("$patch") == "delete":
                if set(patch) - {"$patch", "apiVersion", "kind", "metadata"}:
                    raise ContextUnknown("Ambiguous delete patch")
                resources.pop(i)
            else:
                merged = _merge(resources[i].value, patch)
                self._charge_nodes(merged)
                resources[i] = Resource(merged, resources[i].origins | {patch_path})
        if cfg.get("namespace") is not None:
            if not isinstance(cfg["namespace"], str) or not cfg["namespace"]:
                raise ContextUnknown("Invalid namespace")
            # Scope is known only for explicitly supported namespaced workload types.
            for i, resource in enumerate(resources):
                if resource.value.get("kind") in {"Deployment", "StatefulSet", "DaemonSet", "Job", "Service", "ConfigMap", "Secret", "PersistentVolumeClaim", "Ingress"}:
                    resources[i] = Resource(_merge(resource.value, {"metadata": {"namespace": cfg["namespace"]}}), resource.origins)
        images = cfg.get("images", [])
        if not isinstance(images, list):
            raise ContextUnknown("Unsupported image transform")
        for transform in images:
            if not isinstance(transform, dict) or set(transform) - {"name", "newName", "newTag", "digest"} or not isinstance(transform.get("name"), str):
                raise ContextUnknown("Unsupported image transform")
            if transform.get("digest") is not None and (not isinstance(transform["digest"], str) or not re.fullmatch(r"sha256:[0-9a-fA-F]{64}", transform["digest"])):
                raise ContextUnknown("Image digest is not a concrete SHA-256 reference")
            if transform.get("newName") is not None and (not isinstance(transform["newName"], str) or not transform["newName"]):
                raise ContextUnknown("Invalid image name")
            for resource in resources:
                template = resource.value.get("spec", {}).get("template", {})
                pod = template.get("spec", {}) if isinstance(template, dict) else {}
                for field in ("containers", "initContainers"):
                    for container in pod.get(field, []):
                        image = container.get("image", "")
                        if not isinstance(image, str):
                            raise ContextUnknown("Unsupported container image")
                        name = image.split("@", 1)[0]
                        if ":" in name.rsplit("/", 1)[-1]:
                            name = name.rsplit(":", 1)[0]
                        if name == transform["name"]:
                            new = transform.get("newName", name)
                            if transform.get("digest"):
                                container["image"] = new + "@" + transform["digest"]
                            elif transform.get("newTag"):
                                container["image"] = new + ":" + transform["newTag"]
                            else:
                                raise ContextUnknown("Image transform without tag or digest")
        identities = [_identity(resource.value) for resource in resources]
        if len(identities) != len(set(identities)):
            raise ContextUnknown("Duplicate effective resource identity")
        return resources


def normalize_rule_id(rule_id: str | None) -> str:
    return str(rule_id or "").strip().upper().removeprefix("AVD-")


def workload_fact(resource, rule_id: str) -> str | None:
    """Describe supported configuration facts, never infer exploitability."""
    rule_id = normalize_rule_id(rule_id)
    obj = resource.value
    if obj.get("kind") not in {"Deployment", "StatefulSet", "DaemonSet", "Job"}:
        return None
    pod = obj.get("spec", {}).get("template", {}).get("spec", {})
    containers = [*pod.get("containers", []), *pod.get("initContainers", [])]
    if not containers or not all(isinstance(c, dict) and isinstance(c.get("image"), str) and c["image"] for c in containers):
        return None
    shared = pod.get("securityContext") or {}
    def context(container, key):
        return (container.get("securityContext") or {}).get(key, shared.get(key))
    if rule_id == "KSV-0014":
        values = [(c.get("securityContext") or {}).get("readOnlyRootFilesystem") is True for c in containers]
        return "All workload containers specify read-only root filesystems." if all(values) else "At least one workload container lacks an explicit read-only root filesystem."
    if rule_id == "KSV-0104":
        profiles = [(context(c, "seccompProfile") or {}).get("type") for c in containers]
        return "An explicit Unconfined seccomp profile is present." if "Unconfined" in profiles else "No explicit Unconfined profile was found in the supported workload fields; runtime policy remains unknown."
    if rule_id == "KSV-0030":
        values = [(context(c, "seccompProfile") or {}).get("type") in {"RuntimeDefault", "Localhost"} for c in containers]
        return "All workload containers have an explicit supported seccomp profile." if all(values) else "At least one workload container lacks an explicit supported seccomp profile; runtime defaults are unknown."
    if rule_id == "KSV-0012":
        values = [context(c, "runAsNonRoot") is True and str(context(c, "runAsUser")) != "0" for c in containers]
        return "All workload containers explicitly require non-root execution." if all(values) else "Non-root execution is not explicitly established for every container."
    if rule_id == "KSV-0013":
        values = [str(c.get("image", "")).endswith(":latest") or ("@" not in str(c.get("image", "")) and ":" not in str(c.get("image", "")).rsplit("/", 1)[-1]) for c in containers]
        return "At least one workload container uses a latest or implicit tag." if any(values) else "No workload container uses a latest or implicit tag in this configuration."
    return None


def contextual_workload_note(path: str, rule_id: str, context: LocalDeploymentContext) -> str | None:
    """Return bounded overlay-specific facts; do not claim all environments covered."""
    overlays = sorted(p for p in context.paths if PurePosixPath(p).name in {"kustomization.yaml", "kustomization.yml", "Kustomization"})
    if len(overlays) > 12:
        return None
    notes = []
    for overlay in overlays:
        try:
            resources = context.rendered(overlay)
            if resources is None:
                continue
            for resource in resources:
                if path in resource.origins:
                    fact = workload_fact(resource, rule_id)
                    if fact:
                        notes.append(f"{overlay}: {fact}")
        except (ContextUnknown, TypeError, AttributeError, KeyError, ValueError):
            continue
    if notes:
        return " ".join(dict.fromkeys(notes))[:1200]
    # A deletion-shaped source alone is not proof that any overlay uses it.
    return None

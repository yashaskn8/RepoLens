"""Protobuf and JSON conversion helpers for RepoLens A2A messages and tasks."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from typing import Any, Mapping
from uuid import uuid4

from google.protobuf import json_format, struct_pb2, timestamp_pb2
from a2a import types as a2a_types

from app.security.redaction import redact_secrets


MAX_TEXT_PART_CHARS = 32_768
MAX_DATA_DEPTH = 8
MAX_DATA_ITEMS = 200


def sanitize_a2a_payload(value: Any, *, depth: int = 0) -> Any:
    """Recursively redact secrets and bound arbitrary structures before A2A serialization."""
    if depth >= MAX_DATA_DEPTH:
        return "[truncated]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return redact_secrets(value)[:MAX_TEXT_PART_CHARS]
    if isinstance(value, Mapping):
        sanitized: dict[str, Any] = {}
        for index, (k, v) in enumerate(value.items()):
            if index >= MAX_DATA_ITEMS:
                break
            key_str = redact_secrets(str(k))[:256]
            lowered = key_str.casefold()
            if any(token in lowered for token in ("password", "secret", "api_key", "private_key", "authorization", "access_token", "refresh_token", "session_token")):
                sanitized[key_str] = "[REDACTED]"
            else:
                sanitized[key_str] = sanitize_a2a_payload(v, depth=depth + 1)
        return sanitized
    if isinstance(value, (list, tuple)):
        return [sanitize_a2a_payload(item, depth=depth + 1) for item in list(value)[:MAX_DATA_ITEMS]]
    return redact_secrets(str(value))[:MAX_TEXT_PART_CHARS]


def dict_to_struct(data: Mapping[str, Any] | None) -> struct_pb2.Struct:
    """Build a Protobuf Struct from sanitized mapping data."""
    struct = struct_pb2.Struct()
    if data:
        struct.update(sanitize_a2a_payload(dict(data)))
    return struct


def dict_to_value(data: Any) -> struct_pb2.Value:
    """Build a Protobuf Value from arbitrary JSON-compatible Python data."""
    sanitized = sanitize_a2a_payload(data)
    value = struct_pb2.Value()
    json_format.ParseDict(sanitized if isinstance(sanitized, dict) else {"value": sanitized}, struct_pb2.Struct())
    if isinstance(sanitized, Mapping):
        value.struct_value.update(sanitized)
    else:
        return json_format.Parse(json.dumps(sanitized), struct_pb2.Value())
    return value


def struct_to_dict(struct: struct_pb2.Struct | None) -> dict[str, Any]:
    """Convert a Protobuf Struct into a plain Python dictionary."""
    if struct is None:
        return {}
    return json_format.MessageToDict(struct)


def value_to_python(value: struct_pb2.Value | None) -> Any:
    """Convert a Protobuf Value into plain JSON-compatible Python types."""
    if value is None:
        return None
    kind = value.WhichOneof("kind")
    if kind is None or kind == "null_value":
        return None
    if kind == "number_value":
        num = value.number_value
        return int(num) if num.is_integer() else num
    if kind == "string_value":
        return value.string_value
    if kind == "bool_value":
        return value.bool_value
    if kind == "struct_value":
        return {k: value_to_python(v) for k, v in value.struct_value.fields.items()}
    if kind == "list_value":
        return [value_to_python(item) for item in value.list_value.values]
    return None


def text_part(text: str) -> a2a_types.Part:
    return a2a_types.Part(
        text=redact_secrets(text)[:MAX_TEXT_PART_CHARS],
        media_type="text/plain",
    )


def data_part(data: Mapping[str, Any]) -> a2a_types.Part:
    value = dict_to_value(dict(data))
    return a2a_types.Part(
        data=value,
        media_type="application/json",
    )


def utc_timestamp(dt: datetime | None = None) -> timestamp_pb2.Timestamp:
    ts = timestamp_pb2.Timestamp()
    target = dt or datetime.now(timezone.utc)
    if target.tzinfo is None:
        target = target.replace(tzinfo=timezone.utc)
    ts.FromDatetime(target)
    return ts


def build_agent_message(
    *,
    text: str | None = None,
    data: Mapping[str, Any] | None = None,
    context_id: str | None = None,
    task_id: str | None = None,
    metadata: Mapping[str, Any] | None = None,
) -> a2a_types.Message:
    parts: list[a2a_types.Part] = []
    if text:
        parts.append(text_part(text))
    if data is not None:
        parts.append(data_part(data))
    if not parts:
        parts.append(text_part("OK"))
    kwargs: dict[str, Any] = {
        "message_id": str(uuid4()),
        "role": a2a_types.Role.ROLE_AGENT,
        "parts": parts,
    }
    if context_id:
        kwargs["context_id"] = context_id
    if task_id:
        kwargs["task_id"] = task_id
    if metadata:
        kwargs["metadata"] = dict_to_struct(metadata)
    return a2a_types.Message(**kwargs)


def extract_message_payload(message: a2a_types.Message | None) -> tuple[str | None, dict[str, Any], list[str]]:
    """Extract optional explicit skill ID, structured dict parameters, and text snippets."""
    if message is None:
        return None, {}, []

    meta = struct_to_dict(message.metadata) if message.HasField("metadata") else {}
    skill_id: str | None = None
    for key in ("skill_id", "skillId", "skill"):
        raw = meta.get(key)
        if isinstance(raw, str) and raw.strip():
            skill_id = raw.strip()
            break

    params: dict[str, Any] = {}
    texts: list[str] = []

    for part in message.parts:
        kind = part.WhichOneof("content")
        if kind == "data":
            extracted = value_to_python(part.data)
            if isinstance(extracted, dict):
                for key, val in extracted.items():
                    if key in ("skill_id", "skillId", "skill"):
                        if isinstance(val, str) and val.strip() and not skill_id:
                            skill_id = val.strip()
                        continue
                    params[str(key)] = val
        elif kind == "text" and part.text:
            stripped = part.text.strip()
            texts.append(stripped)
            if stripped.startswith("{") and stripped.endswith("}"):
                try:
                    decoded = json.loads(stripped)
                except ValueError:
                    decoded = None
                if isinstance(decoded, dict):
                    for key, val in decoded.items():
                        if key in ("skill_id", "skillId", "skill"):
                            if isinstance(val, str) and val.strip() and not skill_id:
                                skill_id = val.strip()
                            continue
                        params.setdefault(str(key), val)

    for key, val in meta.items():
        if key not in ("skill_id", "skillId", "skill"):
            params.setdefault(str(key), val)

    return skill_id, params, texts


def task_to_json(task: a2a_types.Task) -> str:
    return json_format.MessageToJson(task, always_print_fields_with_no_presence=False)


def task_from_json(raw_json: str) -> a2a_types.Task:
    return json_format.Parse(raw_json, a2a_types.Task(), ignore_unknown_fields=True)


__all__ = [
    "build_agent_message",
    "data_part",
    "dict_to_struct",
    "dict_to_value",
    "extract_message_payload",
    "sanitize_a2a_payload",
    "struct_to_dict",
    "task_from_json",
    "task_to_json",
    "text_part",
    "utc_timestamp",
    "value_to_python",
]

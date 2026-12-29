"""Zero-dependency JSON and YAML-subset loader for Scout M1 configs.

Supports standard JSON documents as well as clean block/flow YAML commonly used
for suite manifests, experiment configs, and environment requests (mappings,
lists, nested indentation, inline lists/dicts, quoted strings, numbers,
booleans, null, comments). Rejects anchors, aliases, and custom YAML tags
fail-closed so untrusted configs cannot trigger unsafe constructs.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, List, Tuple

from .errors import BenchError

_INT_RE = re.compile(r"^-?(?:0|[1-9][0-9]*)$")
_FLOAT_RE = re.compile(r"^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$")


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _split_key_value(text: str) -> Tuple[str, str, bool]:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(text) or text[idx + 1].isspace():
                return text[:idx].strip(), text[idx + 1:].strip(), True
    return "", "", False


def _parse_scalar(raw: str, source: str, lineno: int) -> Any:
    val = raw.strip()
    if not val:
        return None
    if val.startswith(("&", "*", "!")):
        raise BenchError(
            "unsupported_yaml_construct",
            f"{source}:{lineno}",
            f"YAML anchors, aliases, or tags ({val[:16]!r}) are not permitted",
            "Use plain literal mappings, lists, and scalars or standard JSON.",
        )
    if val.startswith(("{", "[")):
        try:
            return json.loads(val)
        except json.JSONDecodeError as exc:
            # Support simple unquoted inline YAML lists like [a, b, c]
            if val.startswith("[") and val.endswith("]"):
                inner = val[1:-1].strip()
                if not inner:
                    return []
                return [_parse_scalar(part, source, lineno) for part in _split_flow_items(inner)]
            raise BenchError(
                "invalid_syntax",
                f"{source}:{lineno}",
                f"invalid inline flow value: {exc}",
                "Use valid JSON syntax for inline objects/arrays or block YAML indentation.",
            ) from exc
    if val.startswith('"') and val.endswith('"') and len(val) >= 2:
        try:
            return json.loads(val)
        except json.JSONDecodeError as exc:
            raise BenchError(
                "invalid_syntax",
                f"{source}:{lineno}",
                f"invalid double-quoted string: {exc}",
                "Escape quotes and backslashes properly inside double-quoted strings.",
            ) from exc
    if val.startswith("'") and val.endswith("'") and len(val) >= 2:
        return val[1:-1].replace("''", "'")
    lowered = val.lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if lowered in ("null", "~"):
        return None
    if _INT_RE.fullmatch(val):
        return int(val)
    if _FLOAT_RE.fullmatch(val) and ("." in val or "e" in lowered):
        return float(val)
    return val


def _split_flow_items(inner: str) -> List[str]:
    items: List[str] = []
    buf: List[str] = []
    depth = 0
    in_single = False
    in_double = False
    escaped = False
    for ch in inner:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_double:
            buf.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch in "[{":
                depth += 1
            elif ch in "]}":
                depth -= 1
            elif ch == "," and depth == 0:
                items.append("".join(buf).strip())
                buf = []
                continue
        buf.append(ch)
    if buf:
        items.append("".join(buf).strip())
    return items


def _unquote_key(key: str, source: str, lineno: int) -> str:
    if (key.startswith('"') and key.endswith('"')) or (key.startswith("'") and key.endswith("'")):
        parsed = _parse_scalar(key, source, lineno)
        if not isinstance(parsed, str):
            raise BenchError(
                "invalid_syntax",
                f"{source}:{lineno}",
                "mapping key must be a string",
                "Use a string key.",
            )
        return parsed
    return key


def parse_yaml_or_json(text: str, source: str = "<input>") -> Any:
    """Parse JSON or a deterministic safe subset of YAML."""
    stripped = text.lstrip()
    if not stripped:
        raise BenchError(
            "empty_document",
            source,
            "document is empty",
            "Provide a valid JSON or YAML object matching the required schema.",
        )
    if stripped.startswith(("{", "[")):
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise BenchError(
                "invalid_json",
                f"{source}:{exc.lineno}",
                f"invalid JSON: {exc.msg}",
                "Fix the JSON syntax error at the indicated line.",
            ) from exc

    lines: List[Tuple[int, int, str]] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]:
            raise BenchError(
                "invalid_syntax",
                f"{source}:{lineno}",
                "tabs are not allowed for YAML indentation",
                "Replace leading tabs with spaces.",
            )
        cleaned = _strip_comment(raw_line).rstrip()
        if not cleaned.strip():
            continue
        if cleaned.strip() in ("---", "..."):
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        lines.append((lineno, indent, cleaned.lstrip(" ")))

    if not lines:
        raise BenchError(
            "empty_document",
            source,
            "document contains only comments or whitespace",
            "Provide a valid JSON or YAML object.",
        )

    def parse_block(index: int, min_indent: int) -> Tuple[Any, int]:
        lineno, indent, content = lines[index]
        if content.startswith("- ") or content == "-":
            return parse_list(index, indent)
        return parse_mapping(index, indent)

    def parse_list(index: int, base_indent: int) -> Tuple[List[Any], int]:
        result: List[Any] = []
        while index < len(lines):
            lineno, indent, content = lines[index]
            if indent < base_indent:
                break
            if indent > base_indent:
                raise BenchError(
                    "invalid_syntax",
                    f"{source}:{lineno}",
                    "unexpected indentation inside list",
                    "Align all items of a list at the same indentation level.",
                )
            if not (content.startswith("- ") or content == "-"):
                break
            rest = content[2:].strip() if content.startswith("- ") else ""
            if not rest:
                if index + 1 < len(lines) and lines[index + 1][1] > base_indent:
                    item, index = parse_block(index + 1, lines[index + 1][1])
                else:
                    item = None
                    index += 1
                result.append(item)
                continue
            key, val, is_kv = _split_key_value(rest)
            if is_kv:
                # Inline mapping item starting on the `- key: value` line.
                entry: dict[str, Any] = {}
                key_name = _unquote_key(key, source, lineno)
                item_indent = base_indent + 2
                if val:
                    entry[key_name] = _parse_scalar(val, source, lineno)
                    index += 1
                else:
                    if index + 1 < len(lines) and lines[index + 1][1] > item_indent:
                        entry[key_name], index = parse_block(index + 1, lines[index + 1][1])
                    else:
                        entry[key_name] = None
                        index += 1
                while index < len(lines) and lines[index][1] >= item_indent:
                    next_lineno, next_indent, next_content = lines[index]
                    if next_indent != item_indent:
                        raise BenchError(
                            "invalid_syntax",
                            f"{source}:{next_lineno}",
                            "misaligned mapping key inside list item",
                            "Indent sibling keys to match the first key after '- '.",
                        )
                    nk, nv, nkv = _split_key_value(next_content)
                    if not nkv:
                        raise BenchError(
                            "invalid_syntax",
                            f"{source}:{next_lineno}",
                            "expected 'key: value' inside list item mapping",
                            "Format mapping entries as 'key: value'.",
                        )
                    nk_name = _unquote_key(nk, source, next_lineno)
                    if nk_name in entry:
                        raise BenchError(
                            "duplicate_key",
                            f"{source}:{next_lineno}",
                            f"duplicate key {nk_name!r}",
                            "Remove or rename the duplicate mapping key.",
                        )
                    if nv:
                        entry[nk_name] = _parse_scalar(nv, source, next_lineno)
                        index += 1
                    else:
                        if index + 1 < len(lines) and lines[index + 1][1] > item_indent:
                            entry[nk_name], index = parse_block(index + 1, lines[index + 1][1])
                        else:
                            entry[nk_name] = None
                            index += 1
                result.append(entry)
            else:
                result.append(_parse_scalar(rest, source, lineno))
                index += 1
        return result, index

    def parse_mapping(index: int, base_indent: int) -> Tuple[dict[str, Any], int]:
        result: dict[str, Any] = {}
        while index < len(lines):
            lineno, indent, content = lines[index]
            if indent < base_indent:
                break
            if indent > base_indent:
                raise BenchError(
                    "invalid_syntax",
                    f"{source}:{lineno}",
                    "unexpected indentation inside mapping",
                    "Align sibling mapping keys at the same indentation level.",
                )
            key, val, is_kv = _split_key_value(content)
            if not is_kv:
                raise BenchError(
                    "invalid_syntax",
                    f"{source}:{lineno}",
                    f"expected 'key: value' mapping entry, got {content!r}",
                    "Provide a valid key: value entry or convert the file to JSON.",
                )
            key_name = _unquote_key(key, source, lineno)
            if key_name in result:
                raise BenchError(
                    "duplicate_key",
                    f"{source}:{lineno}",
                    f"duplicate key {key_name!r}",
                    "Remove or rename the duplicate key.",
                )
            if val in ("|", ">", "|-", ">-"):
                raise BenchError(
                    "unsupported_yaml_construct",
                    f"{source}:{lineno}",
                    "block scalar indicators ('|', '>') are not supported by the zero-dep loader",
                    "Use a JSON-escaped double-quoted string or a separate file reference.",
                )
            if val:
                result[key_name] = _parse_scalar(val, source, lineno)
                index += 1
            else:
                if index + 1 < len(lines) and lines[index + 1][1] > base_indent:
                    child, index = parse_block(index + 1, lines[index + 1][1])
                    result[key_name] = child
                else:
                    result[key_name] = None
                    index += 1
        return result, index

    value, end_index = parse_block(0, lines[0][1])
    if end_index != len(lines):
        lineno = lines[end_index][0]
        raise BenchError(
            "invalid_syntax",
            f"{source}:{lineno}",
            "trailing unparsed lines after top-level document",
            "Ensure the file contains a single valid YAML/JSON document.",
        )
    return value


def load_data_file(path: str) -> Any:
    """Load a JSON or YAML file from disk with structured errors."""
    if not os.path.isfile(path):
        raise BenchError(
            "file_not_found",
            path,
            "file does not exist",
            "Provide an existing path to a JSON or YAML file.",
        )
    try:
        with open(path, "r", encoding="utf-8") as stream:
            text = stream.read()
    except (OSError, UnicodeDecodeError) as exc:
        raise BenchError(
            "io_error",
            path,
            f"cannot read UTF-8 document: {exc}",
            "Ensure the file is readable UTF-8 text.",
        ) from exc
    return parse_yaml_or_json(text, source=os.path.basename(path))

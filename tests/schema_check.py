"""A small JSON Schema (draft 7) check, enough for the CycloneDX 1.6 schema and without a dependency.

A keyword it does not know raises an error, so nothing is passed over in silence.
"""
import json
import re

IGNORED = {"$schema", "$id", "$comment", "title", "description", "default", "examples", "format", "definitions",
           "meta:enum", "deprecated", "contentEncoding"}
TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}


def is_type(value, name: str) -> bool:
    if name in ("integer", "number"):
        return isinstance(value, int if name == "integer" else (int, float)) and not isinstance(value, bool)
    return isinstance(value, TYPES[name])


def errors(value, schema, root: dict, path: str = "$") -> list[str]:
    """Every place where value breaks schema, as 'path: reason'."""
    if schema is True:
        return []
    if schema is False:
        return [f"{path}: not allowed"]
    if "$ref" in schema:  # draft 7 ignores the keywords next to $ref
        if not schema["$ref"].startswith("#/"):
            raise NotImplementedError(schema["$ref"])
        target = root
        for part in schema["$ref"][2:].split("/"):
            target = target[part]
        return errors(value, target, root, path)
    out: list[str] = []
    for key, want in schema.items():
        if key in IGNORED or key in ("if", "then", "else"):
            continue
        if key == "type":
            names = want if isinstance(want, list) else [want]
            if not any(is_type(value, n) for n in names):
                out.append(f"{path}: {value!r} is not {want}")
        elif key == "enum":
            if value not in want:
                out.append(f"{path}: {value!r} is not an allowed value")
        elif key == "const":
            if value != want:
                out.append(f"{path}: {value!r} is not {want!r}")
        elif key in ("minimum", "maximum"):
            if is_type(value, "number") and (value < want if key == "minimum" else value > want):
                out.append(f"{path}: {value} breaks {key} {want}")
        elif key == "minLength":
            if isinstance(value, str) and len(value) < want:
                out.append(f"{path}: shorter than {want}")
        elif key == "maxLength":
            if isinstance(value, str) and len(value) > want:
                out.append(f"{path}: longer than {want}")
        elif key == "pattern":
            if isinstance(value, str) and not re.search(want, value):
                out.append(f"{path}: {value!r} does not match {want}")
        elif key == "required":
            if isinstance(value, dict):
                out += [f"{path}: {name} is missing" for name in want if name not in value]
        elif key == "properties":
            if isinstance(value, dict):
                for name in value.keys() & want.keys():
                    out += errors(value[name], want[name], root, f"{path}.{name}")
        elif key == "additionalProperties":
            if isinstance(value, dict):
                if "patternProperties" in schema:
                    raise NotImplementedError("patternProperties")
                for name in value.keys() - schema.get("properties", {}).keys():
                    out += errors(value[name], want, root, f"{path}.{name}")
        elif key == "items":
            if isinstance(value, list):
                for i, item in enumerate(value):
                    out += errors(item, want, root, f"{path}[{i}]")
        elif key == "uniqueItems":
            if want and isinstance(value, list):
                seen = [json.dumps(v, sort_keys=True) for v in value]
                if len(seen) != len(set(seen)):
                    out.append(f"{path}: repeated items")
        elif key == "allOf":
            for part in want:
                out += errors(value, part, root, path)
        elif key in ("anyOf", "oneOf"):
            tried = [errors(value, part, root, path) for part in want]
            fits = sum(not t for t in tried)
            if fits == 0 or (key == "oneOf" and fits > 1):
                out.append(f"{path}: fits {fits} choices of {key}: {min(tried, key=len)[:1]}")
        elif key == "not":
            if not errors(value, want, root, path):
                out.append(f"{path}: matches a forbidden form")
        else:
            raise NotImplementedError(f"{path}: {key}")
    if "if" in schema:
        branch = "else" if errors(value, schema["if"], root, path) else "then"
        out += errors(value, schema.get(branch, True), root, path)
    return out

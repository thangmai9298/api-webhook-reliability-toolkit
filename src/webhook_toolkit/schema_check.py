"""Lightweight JSON payload validator for API & webhook ticket triage."""
from __future__ import annotations

from typing import Any

TYPE_MAP: dict[str, type | tuple[type, ...]] = {
    "str": str,
    "int": int,
    "float": (int, float),
    "bool": bool,
    "list": list,
    "dict": dict,
}


def validate_payload_contract(payload: dict[str, Any], contract: dict[str, str]) -> list[str]:
    """Return a list of diagnostic errors comparing payload against {field: expected_type}."""
    if not isinstance(payload, dict):
        return ["Root payload must be a JSON object."]
    errors: list[str] = []
    for field_name, type_name in contract.items():
        if field_name not in payload:
            errors.append(f"Missing required field: '{field_name}'")
            continue
        val = payload[field_name]
        expected = TYPE_MAP.get(type_name)
        if expected is None:
            errors.append(f"Unsupported contract type '{type_name}' for '{field_name}'")
            continue
        if type_name in {"int", "float"} and isinstance(val, bool):
            errors.append(f"Field '{field_name}' expected {type_name}, got bool")
        elif not isinstance(val, expected):
            errors.append(f"Field '{field_name}' expected {type_name}, got {type(val).__name__}")
    return errors

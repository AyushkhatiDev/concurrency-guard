"""Deterministic Pydantic payload synthesis via model field introspection."""

from __future__ import annotations

import types
from decimal import Decimal
from enum import Enum
from typing import Annotated, Any, Literal, Optional, Union, get_args, get_origin
from uuid import UUID

from pydantic import BaseModel

# Field name patterns that indicate an identifier (set to 1)
_ID_PATTERNS = ("id", "user_id", "item_id", "account_id", "product_id")

# Field name patterns that indicate a delta/amount (set to initial_quota)
_AMOUNT_PATTERNS = (
    "amount",
    "quantity",
    "qty",
    "units",
    "credits",
    "deduct",
    "withdraw",
    "count",
)

# Field name patterns that indicate a string label
_STRING_LABEL_PATTERNS = ("sku", "code", "email", "name")


def _unwrap_annotation(annotation: Any) -> Any:
    """Unwrap Annotated[...] and Optional/Union[..., None] field annotations."""
    none_type = type(None)
    union_types: tuple[Any, ...] = (Union, types.UnionType) if hasattr(types, "UnionType") else (Union,)
    curr = annotation
    for _ in range(8):
        origin = get_origin(curr)
        if origin is Annotated:
            args = get_args(curr)
            if args:
                curr = args[0]
                continue
        if origin in union_types:
            non_none = [arg for arg in get_args(curr) if arg is not none_type]
            if non_none:
                curr = non_none[0]
                continue
        break
    return curr


def synthesize_request_payload(
    pydantic_model: Optional[type[BaseModel]],
    initial_quota: int = 50,
) -> dict[str, Any]:
    """Synthesize a deterministic request payload from Pydantic model field introspection.

    For integer/float/Decimal ID-like fields, sets value to 1.
    For integer/float/Decimal amount-like fields, sets value to initial_quota.
    For UUID fields, sets a deterministic UUIDv4 string.
    For string fields matching label patterns, sets value to "test_item_1".
    For any other required fields, synthesizes a type-appropriate fallback.
    """
    if pydantic_model is None:
        return {}

    payload: dict[str, Any] = {}

    for field_name, field_info in pydantic_model.model_fields.items():
        annotation = _unwrap_annotation(field_info.annotation)
        lower_name = field_name.lower()

        if get_origin(annotation) is Literal:
            literal_choices = get_args(annotation)
            if literal_choices:
                payload[field_name] = literal_choices[0]
                continue

        if isinstance(annotation, type) and issubclass(annotation, Enum):
            members = list(annotation)
            if members:
                payload[field_name] = members[0].value
                continue

        if annotation is UUID:
            payload[field_name] = "00000000-0000-4000-8000-000000000001"
            continue

        is_numeric = annotation in (int, float, Decimal)

        # Determine if this is an ID field
        if (lower_name in _ID_PATTERNS or lower_name.endswith("_id")) and is_numeric:
            payload[field_name] = 1.0 if annotation is float else 1
            continue

        # Determine if this is an amount/delta field
        if any(pat in lower_name for pat in _AMOUNT_PATTERNS) and is_numeric:
            payload[field_name] = float(initial_quota) if annotation is float else initial_quota
            continue

        # Determine if this is a string label field
        if any(pat in lower_name for pat in _STRING_LABEL_PATTERNS) and annotation is str:
            payload[field_name] = "test_item_1"
            continue

        # Fallback: synthesize based on type and numeric/length constraints
        min_int = 1
        min_float = 1.0
        min_len = 0
        for meta in getattr(field_info, "metadata", ()):
            gt = getattr(meta, "gt", None)
            ge = getattr(meta, "ge", None)
            ml = getattr(meta, "min_length", None)
            if isinstance(gt, (int, float)):
                min_int = max(min_int, int(gt) + 1)
                min_float = max(min_float, float(gt) + 1.0)
            if isinstance(ge, (int, float)):
                min_int = max(min_int, int(ge))
                min_float = max(min_float, float(ge))
            if isinstance(ml, int):
                min_len = max(min_len, ml)

        if annotation is int:
            payload[field_name] = min_int
        elif annotation is float:
            payload[field_name] = min_float
        elif annotation is Decimal:
            payload[field_name] = Decimal(str(min_int))
        elif annotation is str:
            payload[field_name] = "t" * max(4, min_len)
        elif annotation is bool:
            payload[field_name] = True
        else:
            # Last resort for unknown types
            payload[field_name] = None

    return payload

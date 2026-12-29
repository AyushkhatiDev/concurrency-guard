"""Regression tests for route_inspector and schema_synthesizer hardening."""
from __future__ import annotations

import ast
from decimal import Decimal
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field

from concurrency_guard.runner.route_inspector import (
    _check_uses_for_update,
    _extract_mutated_attribute,
)
from concurrency_guard.runner.schema_synthesizer import synthesize_request_payload


def test_route_inspector_detects_with_for_update_kwarg_and_direct_assigns() -> None:
    """_check_uses_for_update detects db.get(..., with_for_update=True) and Assign/AnnAssign."""
    tree = ast.parse(
        "async def update_order(db, order_id: int):\n"
        "    order = await db.get(Order, order_id, with_for_update=True)\n"
        "    order.status: str = 'paid'\n"
    )
    fn = tree.body[0]
    assert isinstance(fn, ast.AsyncFunctionDef)
    assert _check_uses_for_update(fn) is True
    assert _extract_mutated_attribute(fn) == "status"


def test_schema_synthesizer_supports_literal_enum_and_field_constraints() -> None:
    """synthesize_request_payload handles Literal, Enum, and Field gt/ge/min_length."""

    class Tier(str, Enum):
        GOLD = "gold"
        SILVER = "silver"

    class RequestPayload(BaseModel):
        action: Literal["debit", "credit"]
        tier: Tier
        retries: int = Field(gt=2)
        ratio: float = Field(ge=1.5)
        tag: str = Field(min_length=8)
        precision: Decimal = Decimal(1)

    payload = synthesize_request_payload(RequestPayload, initial_quota=25)
    assert payload["action"] == "debit"
    assert payload["tier"] == "gold"
    assert payload["retries"] >= 3
    assert payload["ratio"] >= 1.5
    assert len(payload["tag"]) >= 8
    assert isinstance(payload["precision"], Decimal)

"""Regression tests for schema upper-bound synthesis, barrier worker validation, and route inspector."""

from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import BaseModel, Field

from concurrency_guard.runner.barrier_engine import (
    run_barrier_test,
    run_dynamic_barrier_verification,
)
from concurrency_guard.runner.route_inspector import (
    _check_uses_for_update,
    discover_fastapi_targets,
)
from concurrency_guard.runner.schema_synthesizer import synthesize_request_payload


class BoundedRequest(BaseModel):
    score: int = Field(gt=5, lt=8)
    ratio: float = Field(ge=0.5, le=0.8)
    tag: str = Field(min_length=2, max_length=3)


def test_synthesize_request_payload_respects_upper_bounds() -> None:
    payload = synthesize_request_payload(BoundedRequest)
    model = BoundedRequest(**payload)
    assert 5 < model.score < 8
    assert 0.5 <= model.ratio <= 0.8
    assert 2 <= len(model.tag) <= 3


@pytest.mark.asyncio
async def test_barrier_helpers_reject_less_than_two_workers(tmp_path: Path) -> None:
    async def dummy() -> bool:
        return True

    with pytest.raises(ValueError, match="at least 2"):
        await run_barrier_test(handler=dummy, workers=1)

    target = tmp_path / "app.py"
    target.write_text("x = 1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="at least 2"):
        await run_dynamic_barrier_verification(target, workers=1)


def test_route_inspector_prefers_post_and_ignores_nested_lock() -> None:
    source = """
async def update_item():
    def helper():
        return stmt.with_for_update()
    item.count -= 1
"""
    fn = ast.parse(source).body[0]
    assert isinstance(fn, ast.AsyncFunctionDef)
    assert _check_uses_for_update(fn) is False

    async def multi_endpoint() -> dict[str, bool]:
        return {"ok": True}

    route_cls = type("APIRoute", (), {})
    fake_route = route_cls()
    fake_route.methods = {"PATCH", "POST", "PUT"}
    fake_route.endpoint = multi_endpoint
    fake_route.path = "/items"

    app_cls = type("FastAPI", (), {})
    fake_app = app_cls()
    fake_app.routes = [fake_route]

    mod = SimpleNamespace(app=fake_app)
    targets = discover_fastapi_targets(mod, "async def multi_endpoint():\n    x.v = 1\n")  # type: ignore[arg-type]
    assert len(targets) == 1
    assert targets[0].method == "POST"

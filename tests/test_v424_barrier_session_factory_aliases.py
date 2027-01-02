"""Regression tests for SessionLocal and session_factory discovery in barrier engine."""

from __future__ import annotations

from types import SimpleNamespace

from sqlalchemy import Float, Integer
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from concurrency_guard.runner.barrier_engine import _find_sqlalchemy_model_for_field


class _Base(DeclarativeBase):
    pass


class _Wallet(_Base):
    __tablename__ = "wallets_v424"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    balance: Mapped[float] = mapped_column(Float, default=10.0)


def test_find_sqlalchemy_model_accepts_session_factory_aliases() -> None:
    mod_a = SimpleNamespace(engine=object(), SessionLocal=object(), Wallet=_Wallet)
    res_a = _find_sqlalchemy_model_for_field(mod_a, "balance")
    assert res_a is not None and res_a[0] is _Wallet

    mod_b = SimpleNamespace(engine=object(), session_factory=object(), Wallet=_Wallet)
    res_b = _find_sqlalchemy_model_for_field(mod_b, "balance")
    assert res_b is not None and res_b[0] is _Wallet

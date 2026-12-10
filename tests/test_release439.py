import ast

from concurrency_guard.async_rules import handler_reraises


def reraises(body: str) -> bool:
    return handler_reraises(ast.parse(body).body, "exc")


def test_saved_cancellation_identity() -> None:
    assert reraises('saved = exc\nexc = other\nraise saved') is True


def test_annotation_preserves_exception() -> None:
    assert reraises('exc: BaseException\nraise exc') is True

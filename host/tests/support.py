"""Typed unittest helpers.

typeshed models ``unittest.TestCase.assertEqual`` and friends with ``Any``
parameters. With mypy's ``disallow_any_expr`` enabled that makes every
assertion a false positive, so the test suite uses these narrow, typed
wrappers instead. They still report failures through unittest's normal
mechanism and remain subclass-compatible with ``unittest.TestCase``.
"""

from __future__ import annotations

import unittest
from contextlib import contextmanager
from typing import TYPE_CHECKING, Protocol, TypeVar, cast

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator

_F = TypeVar("_F")


class _Comparable(Protocol):
    def __le__(self, other: int, /) -> bool: ...


class RaisesContext:
    """The object bound by ``with self.assertRaises(...) as raised``."""

    exception: BaseException = AssertionError()


class TypedTestCase(unittest.TestCase):
    """``unittest.TestCase`` with assertion methods that mypy can check."""

    def assertEqual(
        self, first: object, second: object, msg: str | None = None
    ) -> None:
        assert first == second, msg or f"{first!r} != {second!r}"

    def assertNotEqual(
        self, first: object, second: object, msg: str | None = None
    ) -> None:
        assert first != second, msg or f"{first!r} == {second!r}"

    def assertIn(
        self, member: object, container: object, msg: str | None = None
    ) -> None:
        assert member in cast("Iterable[object]", container), msg or (
            f"{member!r} not in container"
        )

    def assertNotIn(
        self, member: object, container: object, msg: str | None = None
    ) -> None:
        assert member not in cast("Iterable[object]", container), msg or (
            f"{member!r} unexpectedly in container"
        )

    def assertTrue(self, expr: object, msg: str | None = None) -> None:
        assert expr, msg or f"{expr!r} is not true"

    def assertFalse(self, expr: object, msg: str | None = None) -> None:
        assert not expr, msg or f"{expr!r} is not false"

    def assertIsNone(self, obj: object, msg: str | None = None) -> None:
        assert obj is None, msg or f"{obj!r} is not None"

    def assertIsNotNone(self, obj: object, msg: str | None = None) -> None:
        assert obj is not None, msg or "value is None"

    def assertLessEqual(  # type: ignore[override]  # integer form used by these tests
        self, first: _Comparable, second: int, msg: str | None = None
    ) -> None:
        assert first <= second, msg or f"{first!r} > {second!r}"

    @contextmanager
    def assertRaises(  # type: ignore[override]  # context-manager form only
        self, expected: type[BaseException], msg: str | None = None
    ) -> Iterator[RaisesContext]:
        context = RaisesContext()
        try:
            yield context
        except expected as error:
            context.exception = error
            return
        raise AssertionError(msg or f"{expected.__name__} was not raised")


def skip_unless(condition: object, reason: str) -> Callable[[_F], _F]:
    """Typed equivalent of ``unittest.skipUnless`` for test methods."""

    def decorator(function: _F) -> _F:
        def wrapper(test: object) -> None:
            if not condition:
                raise unittest.SkipTest(reason)
            cast("Callable[[object], None]", function)(test)

        return cast("_F", wrapper)

    return decorator

"""Small helpers for text shown to people."""

from __future__ import annotations


def plural(n: int, word: str, many: str | None = None) -> str:
    """'1 request', '3 requests'; `many` for irregular plurals."""
    return f"{n} {word if n == 1 else many or word + 's'}"


def number(x: float) -> str:
    """A setting's bound without exponent notation: 10, 0.01, 1048576."""
    return f"{x:.10f}".rstrip("0").rstrip(".") if isinstance(x, float) else str(x)

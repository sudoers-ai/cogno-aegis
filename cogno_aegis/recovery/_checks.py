"""Checks of the numbers and names a host passes in. A message names the argument, never its value."""

from __future__ import annotations

import math
from typing import Any


def positive_int(value: Any, name: str) -> int:
    """``value`` when it is a whole number above zero. ``True`` is not one."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be an integer above zero")
    return value


# The same answer as `cogno_homeo.vocabulary.figures.is_finite`.
def is_finite(value: Any) -> bool:
    """Is ``value`` an ordinary number: not a boolean, NaN, infinite or too large for a float?"""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def positive_number(value: Any, name: str) -> float:
    """``value`` when it is a finite number above zero."""
    if not is_finite(value) or not value > 0:
        raise ValueError(f"{name} must be a finite number above zero")
    return value


def required_text(value: Any, name: str) -> str:
    """``value`` when it is text with something in it besides white space."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} is required")
    return value

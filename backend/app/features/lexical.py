"""Lexical measurements of a host. Pure functions on strings."""

import math
from collections import Counter


def entropy(text: str) -> float:
    """Shannon entropy in bits per character (0.0 for empty or single-symbol text)."""
    if not text:
        return 0.0
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values()) + 0.0  # + 0.0 turns -0.0 into 0.0


def digit_ratio(text: str) -> float:
    return sum(c.isdigit() for c in text) / len(text) if text else 0.0

"""Shared fail-closed schema primitives for the limited Ryuk evidence contract."""
import re


TIMESTAMP = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]00:00)")


def check(condition):
    if not condition:
        raise ValueError("Unapproved evidence")

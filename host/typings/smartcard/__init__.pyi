"""Minimal typing surface for pyscard.

Only the attributes used by pqcard are declared. pyscard itself does not ship
PEP 561 type information, so these narrow stubs keep ``disallow_any_unimported``
and ``disallow_any_expr`` meaningful instead of weakening the mypy config.
"""

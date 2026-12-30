"""Locale status-label normalization for the AWG lifecycle suite (#1072).

``.badge`` renders with CSS ``text-transform: uppercase``
(``web/static/css/components.css:169``), so Playwright's ``inner_text()``
returns the upper-cased glyphs while the shipped locale bundle carries the
authored label. Comparing normalized text keeps the exact label assertion
without depending on the stylesheet's casing or weakening it across the five
shipped locales and RTL.

Kept free of Playwright imports so the normalization can be tested offline.
"""

from __future__ import annotations


def normalize_status_label(text: str) -> str:
    """Return ``text`` with whitespace collapsed and casing folded for comparison."""
    return " ".join(text.split()).casefold()

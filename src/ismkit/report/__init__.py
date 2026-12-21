"""Report writers."""

from __future__ import annotations

from collections.abc import Callable

from ismkit.model import Assessment
from ismkit.report import html, jsonout, markdown, oscal_ar, sarif

WRITERS: dict[str, Callable[[Assessment], str]] = {
    "json": jsonout.render,
    "sarif": sarif.render,
    "oscal-ar": oscal_ar.render,
    "markdown": markdown.render,
    "html": html.render,
}

EXTENSIONS = {
    "json": "json",
    "sarif": "sarif",
    "oscal-ar": "oscal.json",
    "markdown": "md",
    "html": "html",
}


def render(assessment: Assessment, fmt: str) -> str:
    try:
        writer = WRITERS[fmt]
    except KeyError:
        raise ValueError(f"unknown format {fmt!r}; choose from {', '.join(WRITERS)}") from None
    return writer(assessment)

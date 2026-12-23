"""A small neutral document model that the Markdown, HTML and DOCX writers all render."""

from __future__ import annotations

from dataclasses import dataclass, field

GAP = "GAP"


def gap(text: str) -> str:
    """Cell/paragraph text that renders as a visible gap."""
    return f"{GAP}: {text}"


def is_gap(text: str) -> bool:
    return text.startswith(f"{GAP}:") or text.startswith(f"{GAP} ")


@dataclass
class Heading:
    level: int
    text: str
    anchor: str = ""


@dataclass
class Para:
    text: str
    kind: str = ""  # "", "notice", "warning", "small"


@dataclass
class Bullets:
    items: list[str]


@dataclass
class Table:
    headers: list[str]
    rows: list[list[str]]
    caption: str = ""
    key_value: bool = False  # first column is a label


Block = Heading | Para | Bullets | Table


@dataclass
class GapItem:
    id: str
    category: str
    where: str
    text: str


@dataclass
class Document:
    title: str
    subtitle: str
    marking: str  # classification marking exactly as supplied ("" if none)
    blocks: list[Block] = field(default_factory=list)
    gaps: list[GapItem] = field(default_factory=list)
    unmapped: list[str] = field(default_factory=list)
    expired_reviews: list[str] = field(default_factory=list)
    provenance: dict[str, str] = field(default_factory=dict)

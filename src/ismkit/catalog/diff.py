"""Compare two ISM releases, restricted to a scope of controls (e.g. cryptography)."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from ismkit.catalog.oscal import Catalog, Control
from ismkit.model import Classification


@dataclass
class ControlChange:
    id: str
    kind: str  # "text", "applicability", "revision"
    before: str
    after: str


@dataclass
class CatalogDiff:
    old_version: str
    new_version: str
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    modified: list[ControlChange] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return bool(self.added or self.removed or self.modified)

    def to_dict(self) -> dict[str, Any]:
        return {
            "old_version": self.old_version,
            "new_version": self.new_version,
            "changed": self.changed,
            "added": self.added,
            "removed": self.removed,
            "modified": [vars(m) for m in self.modified],
        }

    def to_markdown(self) -> str:
        lines = [
            f"# ISM control changes: {self.old_version} to {self.new_version}",
            "",
        ]
        if not self.changed:
            lines.append("No changes to in-scope controls.")
            return "\n".join(lines) + "\n"
        for title, ids in (("Added", self.added), ("Removed", self.removed)):
            if ids:
                lines += [f"## {title}", *[f"- `{i}`" for i in ids], ""]
        if self.modified:
            lines.append("## Modified")
            for m in self.modified:
                lines.append(f"- `{m.id}` ({m.kind}): `{_short(m.before)}` to `{_short(m.after)}`")
            lines.append("")
        lines.append(
            "Review the control index and rule packs against these controls before the new release "
            "is trusted (`ismkit controls check`, `ismkit rules check`)."
        )
        return "\n".join(lines) + "\n"


def _short(text: str, n: int = 160) -> str:
    text = " ".join(text.split())
    return text if len(text) <= n else text[: n - 3] + "..."


def in_scope(control: Control, chapters: Iterable[str], extra_ids: Iterable[str]) -> bool:
    return control.chapter in set(chapters) or control.id in set(extra_ids)


def diff_catalogs(
    old: Catalog, new: Catalog, *, chapters: Iterable[str], extra_ids: Iterable[str] = ()
) -> CatalogDiff:
    chapters = list(chapters)
    extra = list(extra_ids)
    old_s = {i: c for i, c in old.controls.items() if in_scope(c, chapters, extra)}
    new_s = {i: c for i, c in new.controls.items() if in_scope(c, chapters, extra)}
    result = CatalogDiff(old.version, new.version)
    result.added = sorted(set(new_s) - set(old_s))
    result.removed = sorted(set(old_s) - set(new_s))
    for cid in sorted(set(old_s) & set(new_s)):
        a, b = old_s[cid], new_s[cid]
        if a.statement != b.statement:
            result.modified.append(ControlChange(cid, "text", a.statement, b.statement))
        if a.applicability != b.applicability:
            result.modified.append(
                ControlChange(
                    cid,
                    "applicability",
                    _fmt_app(a.applicability),
                    _fmt_app(b.applicability),
                )
            )
        if a.revision != b.revision and a.statement == b.statement:
            result.modified.append(ControlChange(cid, "revision", a.revision, b.revision))
    return result


def _fmt_app(app: frozenset[str]) -> str:
    order = [c.value for c in Classification]
    return ",".join(sorted(app, key=lambda v: order.index(v) if v in order else 99))

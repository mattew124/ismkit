"""Writers: Markdown, self-contained HTML (prints well) and DOCX (optional dependency)."""

from __future__ import annotations

import html
import re
from pathlib import Path

from ismkit.kmp.doc import Bullets, Document, Heading, Para, Table, is_gap

NO_MARKING = "[CLASSIFICATION MARKING NOT SUPPLIED]"


def _marking(doc: Document) -> str:
    return doc.marking or NO_MARKING


# -- markdown ----------------------------------------------------------------------------------
def _md_cell(text: str) -> str:
    t = text.replace("|", "\\|").replace("\r", "").replace("\n", "<br>")
    return f"**{t[:3]}**{t[3:]}" if is_gap(text) else t


def render_markdown(doc: Document) -> str:
    out: list[str] = [f"**{_marking(doc)}**", "", f"# {doc.title}"]
    if doc.subtitle:
        out += ["", f"**{doc.subtitle}**"]
    for b in doc.blocks:
        out.append("")
        if isinstance(b, Heading):
            out.append(f"{'#' * (b.level + 1)} {b.text}")
        elif isinstance(b, Para):
            text = b.text.replace("\n", " ").replace("<", "\\3C ")
            if is_gap(text):
                text = f"**GAP**{text[3:]}"
            if b.kind in ("warning", "notice"):
                out.append(f"> **Note.** {text}")
            else:
                out.append(text)
        elif isinstance(b, Bullets):
            out.extend(f"- {_md_cell(x)}" for x in b.items)
        elif isinstance(b, Table):
            if b.caption:
                out += [f"*{b.caption}*", ""]
            out.append("| " + " | ".join(b.headers) + " |")
            out.append("|" + "|".join("---" for _ in b.headers) + "|")
            for row in b.rows:
                out.append("| " + " | ".join(_md_cell(c) for c in row) + " |")
    out += ["", f"**{_marking(doc)}**", ""]
    return "\n".join(out)


# -- html --------------------------------------------------------------------------------------
CSS = """
:root{--ink:#1b1f24;--muted:#57606a;--line:#d0d7de;--gap:#fff1cc;--gapink:#7a4b00;--band:#f6f8fa;
--accent:#0b4a6f}
*{box-sizing:border-box}
body{font:11pt/1.45 -apple-system,"Segoe UI",Helvetica,Arial,sans-serif;color:var(--ink);
max-width:1100px;margin:0 auto;padding:2.2rem 1.4rem 3rem}
h1{font-size:1.5rem;margin:2.2rem 0 .6rem;padding-bottom:.25rem;
border-bottom:2px solid var(--accent);break-after:avoid}
h2{font-size:1.2rem;margin:1.6rem 0 .5rem;break-after:avoid}
h1.title{font-size:2rem;border:0;margin-top:1rem}
p{margin:.5rem 0}
.banner{position:fixed;left:0;right:0;text-align:center;font-weight:700;letter-spacing:.08em;
background:#fff;color:#000;padding:.25rem;border:1px solid #000;font-size:10pt;z-index:5}
.banner.top{top:0}.banner.bottom{bottom:0}
body{padding-top:3rem;padding-bottom:4rem}
.warning{border-left:5px solid #b35900;background:#fff8ea;padding:.5rem .8rem}
.small{font-size:9.5pt;color:var(--muted)}
table{border-collapse:collapse;width:100%;margin:.6rem 0 1rem;font-size:9.5pt}
caption{caption-side:top;text-align:left;font-weight:600;color:var(--muted);padding:.2rem 0}
th,td{border:1px solid var(--line);padding:.3rem .5rem;vertical-align:top;text-align:left}
th{background:var(--band)}
tr{break-inside:avoid}
td.gap,p.gap,li.gap{background:var(--gap);color:var(--gapink);font-weight:600}
table.kv td:first-child{width:28%;background:var(--band);font-weight:600}
nav.toc{background:var(--band);border:1px solid var(--line);padding:.6rem 1rem;margin:1rem 0}
nav.toc ol{margin:.3rem 0;padding-left:0;list-style:none;columns:2}
code,.mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:9pt;word-break:break-all}
@media print{
 .banner{display:none}
 @page{size:A4;margin:18mm 12mm 18mm;
  @top-center{content:"__MARK__";font:bold 10pt sans-serif}
  @bottom-center{content:"__MARK__";font:bold 10pt sans-serif}
  @bottom-right{content:"Page " counter(page);font:8pt sans-serif}}
 body{max-width:none;padding:0 1px;font-size:10pt}
 nav.toc{break-after:page}
 h1{break-before:auto}
 td.gap,p.gap{-webkit-print-color-adjust:exact;print-color-adjust:exact}
}
"""


def _css_string(text: str) -> str:
    escaped = text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")
    return escaped.replace("<", "\\3C ")


def _h(text: str) -> str:
    return html.escape(text, quote=True)


def _cell(text: str) -> str:
    cls = ' class="gap"' if is_gap(text) else ""
    return f"<td{cls}>{_h(text).replace(chr(10), '<br>')}</td>"


def render_html(doc: Document) -> str:
    mark = _h(_marking(doc))
    heads = [b for b in doc.blocks if isinstance(b, Heading) and b.level == 1]
    toc = "".join(f'<li><a href="#{_h(h.anchor)}">{_h(h.text)}</a></li>' for h in heads)
    parts = [
        "<!DOCTYPE html>",
        '<html lang="en-AU"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        f"<title>{_h(doc.title)}{' - ' + _h(doc.subtitle) if doc.subtitle else ''}</title>",
        f"<style>{CSS.replace('__MARK__', _css_string(_marking(doc)))}</style></head><body>",
        f'<div class="banner top">{mark}</div><div class="banner bottom">{mark}</div>',
        f'<h1 class="title">{_h(doc.title)}</h1>',
    ]
    if doc.subtitle:
        parts.append(f"<p><strong>{_h(doc.subtitle)}</strong></p>")
    parts.append(f'<nav class="toc"><strong>Contents</strong><ol>{toc}</ol></nav>')
    for b in doc.blocks:
        if isinstance(b, Heading):
            parts.append(f'<h{b.level} id="{_h(b.anchor)}">{_h(b.text)}</h{b.level}>')
        elif isinstance(b, Para):
            cls = "gap" if is_gap(b.text) else b.kind
            parts.append(f'<p class="{cls}">{_h(b.text)}</p>' if cls else f"<p>{_h(b.text)}</p>")
        elif isinstance(b, Bullets):
            lis = "".join(f'<li class="{"gap" if is_gap(x) else ""}">{_h(x)}</li>' for x in b.items)
            parts.append(f"<ul>{lis}</ul>")
        elif isinstance(b, Table):
            cap = f"<caption>{_h(b.caption)}</caption>" if b.caption else ""
            head = "<tr>" + "".join(f"<th>{_h(x)}</th>" for x in b.headers) + "</tr>"
            body = "".join("<tr>" + "".join(_cell(c) for c in r) + "</tr>" for r in b.rows)
            parts.append(f'<table class="{"kv" if b.key_value else ""}">{cap}{head}{body}</table>')
    parts.append("</body></html>")
    return "\n".join(parts) + "\n"


# -- docx --------------------------------------------------------------------------------------
class DocxUnavailableError(RuntimeError):
    """python-docx is not installed."""


def render_docx(doc: Document, path: Path) -> None:
    try:
        import docx
        from docx.enum.text import WD_ALIGN_PARAGRAPH
        from docx.oxml import OxmlElement
        from docx.oxml.ns import qn
        from docx.shared import Pt, RGBColor
    except ImportError as exc:
        raise DocxUnavailableError(
            "DOCX output needs the optional dependency python-docx: pip install 'ismkit[docx]'"
        ) from exc
    d = docx.Document()
    d.core_properties.title = doc.title
    d.core_properties.author = "ismkit"
    d.styles["Normal"].font.name = "Calibri"
    d.styles["Normal"].font.size = Pt(10)
    mark = _marking(doc)

    def banner(par: object) -> None:
        run = par.add_run(mark)  # type: ignore[attr-defined]
        run.bold = True
        par.alignment = WD_ALIGN_PARAGRAPH.CENTER  # type: ignore[attr-defined]

    sec = d.sections[0]
    banner(sec.header.paragraphs[0])
    fp = sec.footer.paragraphs[0]
    banner(fp)
    fp2 = sec.footer.add_paragraph()
    fp2.alignment = WD_ALIGN_PARAGRAPH.CENTER
    fp2.add_run("Page ")
    for kind, text in (("begin", None), (None, "PAGE"), ("end", None)):
        run = fp2.add_run()
        if kind:
            el = OxmlElement("w:fldChar")
            el.set(qn("w:fldCharType"), kind)
        else:
            el = OxmlElement("w:instrText")
            el.set(qn("xml:space"), "preserve")
            el.text = text
        run._r.append(el)

    def shade(cell: object, colour: str) -> None:
        tcpr = cell._tc.get_or_add_tcPr()  # type: ignore[attr-defined]
        shd = OxmlElement("w:shd")
        shd.set(qn("w:val"), "clear")
        shd.set(qn("w:fill"), colour)
        tcpr.append(shd)

    d.add_heading(doc.title, 0)
    if doc.subtitle:
        d.add_paragraph().add_run(doc.subtitle).bold = True
    for b in doc.blocks:
        if isinstance(b, Heading):
            d.add_heading(b.text, min(b.level, 3))
        elif isinstance(b, Para):
            p = d.add_paragraph()
            run = p.add_run(re.sub(r"\s+", " ", b.text))
            if is_gap(b.text):
                run.bold = True
                run.font.color.rgb = RGBColor(0x7A, 0x4B, 0x00)
            elif b.kind == "small":
                run.font.size = Pt(8.5)
            elif b.kind in ("warning", "notice"):
                run.bold = True
        elif isinstance(b, Bullets):
            for x in b.items:
                d.add_paragraph(x, style="List Bullet")
        elif isinstance(b, Table):
            if b.caption:
                d.add_paragraph().add_run(b.caption).italic = True
            t = d.add_table(rows=1, cols=len(b.headers))
            t.style = "Table Grid"
            for j, text in enumerate(b.headers):
                t.rows[0].cells[j].text = text
                t.rows[0].cells[j].paragraphs[0].runs[0].bold = True
                shade(t.rows[0].cells[j], "E8EDF2")
            for r in b.rows:
                cells = t.add_row().cells
                for j, text in enumerate(r):
                    cells[j].text = text
                    for run in cells[j].paragraphs[0].runs:
                        run.font.size = Pt(8.5)
                    if is_gap(text):
                        shade(cells[j], "FFF1CC")
                        for run in cells[j].paragraphs[0].runs:
                            run.bold = True
            d.add_paragraph()
    d.save(str(path))

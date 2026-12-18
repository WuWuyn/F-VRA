"""Tables and figures of the Results section (v16) as a Word file, in the styles of the report.

  uv run --no-project --with python-docx python build_results_docx.py [--prose] [--source=DISCUSSION_EN.md] <style .docx> <output.docx>

The tables are read from RESULTS_EN.md, so the Word file and the text never disagree; the figures come from figures/results
(results_figures.py). The style source is only read: its styles and page setup are kept, its content is dropped from the copy.
With --prose the paragraphs of RESULTS_EN.md are included as well; without it the file holds headings, tables and figures only.
"""
import re
import sys
from pathlib import Path

import docx
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt

HERE = Path(__file__).resolve().parent
args = [a for a in sys.argv[1:] if not a.startswith("--")]
SOURCE = next((a.split("=", 1)[1] for a in sys.argv if a.startswith("--source=")), "RESULTS_EN.md")
DISCUSSION = "DISCUSSION" in SOURCE
APPROACH = "APPROACH" in SOURCE
PROSE = "--prose" in sys.argv or DISCUSSION or APPROACH  # these sections are prose throughout
document = docx.Document(args[0])
body = document.element.body
for element in list(body):
    if element.tag != qn("w:sectPr"):
        body.remove(element)
for key, rel in list(document.part.rels.items()):
    if "comments" in rel.reltype or rel.reltype.endswith(("/image", "/hyperlink", "/chart", "/package", "/oleObject")):
        del document.part.rels[key]
for field in ("title", "author", "last_modified_by", "comments"):
    setattr(document.core_properties, field, (Path(SOURCE).stem if field == "title" else ""))
WIDTH = 6.25  # inches between the margins

FIGURES = {
    6: ("results/r2-outcomes", "Answers of each tool on reachable and unreachable queries."),
    7: ("results/r3-recall-by-path", "Recall by path length and by implicit calls."),
    8: ("results/r9-sankey", "Flow of all queries from SCA alert to the decision of F-VRA."),
    9: ("results/r12-donuts", "Witness steps, implicit-call mechanisms and false positives of T1."),
    10: ("results/r4-sca-triage", "SCA alerts kept and removed by F-VRA."),
    11: ("results/r11-config-composition", "True and false paths per configuration."),
    12: ("results/r5-ablation", "F1 lost per removed mechanism."),
    13: ("results/r7-cost", "Elapsed time per application."),
    14: ("reuse/reuse-scale", "Reuse of package facts as applications are added."),
    15: ("results/r8-localization", "Localization outcome and its effect on reachability."),
}
if APPROACH:
    FIGURES = {
        4: ("framework/research-framework-landscape", "Research framework."),
        5: ("framework/fvra-method", "Overview of F-VRA."),
    }
if DISCUSSION:
    FIGURES = {
        16: ("discussion/d1-review-effort", "Reachable alerts found against alerts reviewed."),
        17: ("discussion/d2-cost-accuracy", "Cost and accuracy of each analysis."),
        18: ("discussion/d3-target-count", "Reachability of T1 against the number of localized targets."),
    }


BOLD = re.compile(r"\*\*(.+?)\*\*")


def clean(value):
    return BOLD.sub(r"\1", value).replace("`", "").replace("*Added:*", "Added:").strip()


ITALIC = re.compile(r"(?<![\w*])\*([^*\s][^*]*?)\*(?![\w*])")


def runs(paragraph, content, size=None):
    for i, part in enumerate(BOLD.split(content.replace("`", ""))):
        for j, piece in enumerate(ITALIC.split(part)):
            if not piece:
                continue
            run = paragraph.add_run(piece)
            run.bold = True if i % 2 else None
            run.italic = True if j % 2 else None
            if size:
                run.font.size = Pt(size)


def heading(content, level):
    paragraph = document.add_paragraph(content, style=f"Heading {level}")
    paragraph.paragraph_format.keep_with_next = True


def text(content, indent=0):
    paragraph = document.add_paragraph(style="Body Text")
    paragraph.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    paragraph.paragraph_format.space_after = Pt(6)
    paragraph.paragraph_format.line_spacing = 1.15
    if indent:
        paragraph.paragraph_format.left_indent = Inches(indent)
        paragraph.paragraph_format.first_line_indent = Pt(0)
    runs(paragraph, content)


def caption(content, keep):
    paragraph = document.add_paragraph(style="Caption")
    paragraph.alignment = WD_ALIGN_PARAGRAPH.LEFT
    paragraph.paragraph_format.keep_with_next = keep
    paragraph.paragraph_format.first_line_indent = Pt(0)
    runs(paragraph, content)


def note(content):
    paragraph = document.add_paragraph(style="Normal")
    paragraph.paragraph_format.space_before, paragraph.paragraph_format.space_after = Pt(2), Pt(10)
    paragraph.paragraph_format.line_spacing = 1
    paragraph.paragraph_format.first_line_indent = Pt(0)
    paragraph.add_run(content).font.size = Pt(8.5)


def border(cell, **sides):
    box = OxmlElement("w:tcBorders")
    for side in ("top", "bottom"):
        if side in sides:
            line = OxmlElement(f"w:{side}")
            for key, value in (("val", "single"), ("sz", str(sides[side])), ("space", "0"), ("color", "000000")):
                line.set(qn(f"w:{key}"), value)
            box.append(line)
    cell._tc.get_or_add_tcPr().append(box)


NUMBER = re.compile(r"^[−\-+]?[\d.,]+%?( \[.*\])?( \*+)?$|^[\d,]+ / [\d,]+( \*+| \(p = .*\))?$|^–$|^$|^✓$")


def table(rows):
    header, data = rows[0], rows[1:]
    columns = len(header)
    numeric = [sum(bool(NUMBER.match(clean(r[j]))) for r in data) > len(data) / 2 for j in range(columns)]
    size = 8.5 if columns >= 7 else 9.5
    while True:  # the largest type, down to 7 pt, at which numbers and whole words fit on the line
        char = size / 72 * .56  # inches per character of Times, roughly
        word = [max([len(w) for w in clean(header[j]).split()] or [1]) for j in range(columns)]
        need = [max(word[j], max(len(clean(r[j])) for r in data)) * char + .2 for j in range(columns)]  # .2: cell margins
        if sum(need) > WIDTH:  # wrap the text columns, never the numbers
            fixed = sum(n for n, num in zip(need, numeric) if num)
            loose = [n for n, num in zip(need, numeric) if not num]
            factor = max(.3, (WIDTH - fixed) / sum(loose)) if loose else 1
            floor = [max(len(w) for r in rows for w in (clean(r[j]).split() or [""])) * char + .2 for j in range(columns)]
            need = [n if num else max(floor[j], n * factor) for j, (n, num) in enumerate(zip(need, numeric))]
        if sum(need) <= WIDTH or size <= 7:
            break
        size -= .5
    widths = [n * WIDTH / sum(need) for n in need]  # fill the line
    grid = document.add_table(rows=len(rows), cols=columns)
    grid.alignment, grid.autofit = WD_TABLE_ALIGNMENT.CENTER, False
    layout = OxmlElement("w:tblLayout")
    layout.set(qn("w:type"), "fixed")
    grid._tbl.tblPr.append(layout)
    for column, width in zip(grid.columns, widths):
        column.width = Inches(width)
    for i, row in enumerate(rows):
        line = grid.rows[i]
        prop = line._tr.get_or_add_trPr()
        prop.append(OxmlElement("w:cantSplit"))
        if i == 0:
            prop.append(OxmlElement("w:tblHeader"))
        strong = i == 0 or all(BOLD.fullmatch(v.strip()) or v.strip() in ("", "–") for v in row)
        for j, value in enumerate(row):
            cell = line.cells[j]
            cell.width = Inches(widths[j])
            paragraph = cell.paragraphs[0]
            paragraph.style = document.styles["Normal"]
            paragraph.alignment = WD_ALIGN_PARAGRAPH.RIGHT if numeric[j] and j else WD_ALIGN_PARAGRAPH.LEFT
            if value.strip() in ("✓",):
                paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
            paragraph.paragraph_format.space_before = paragraph.paragraph_format.space_after = Pt(1.5)
            paragraph.paragraph_format.first_line_indent = Pt(0)
            paragraph.paragraph_format.line_spacing = 1
            paragraph.paragraph_format.keep_with_next = i < len(rows) - 1
            run = paragraph.add_run(clean(value))
            run.font.size, run.bold = Pt(size), strong or None
            if i == 0:
                border(cell, top=8, bottom=4)
            elif i == len(rows) - 1:
                border(cell, bottom=8)


def figure(number):
    name, title = FIGURES[number]
    paragraph = document.add_paragraph(style="Normal")
    paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
    paragraph.paragraph_format.keep_with_next = True
    paragraph.paragraph_format.first_line_indent = Pt(0)
    shape = paragraph.add_run().add_picture(str(HERE / f"figures/{name}.png"), width=Inches(WIDTH))
    shape._inline.docPr.set("descr", title)
    caption(f"**Fig. {number}** {title}", False)


lines = (HERE / SOURCE).read_text(encoding="utf-8").split("\n")
lines = lines[:lines.index("---")] if "---" in lines else lines
placed, waiting, in_table_block = set(), [], False


def flush():
    while waiting:
        figure(waiting.pop(0))


i = 0
while i < len(lines):
    line = lines[i].rstrip()
    if not line:
        i += 1
        continue
    if line.startswith("#"):
        flush()
        level = len(line) - len(line.lstrip("#"))
        heading(line.lstrip("#").strip(), level)
    elif line.startswith("**Table"):
        match = re.match(r"\*\*(Table \d+)\.\*\*\s*(.*)", line)
        caption(f"**{match.group(1)}** {match.group(2)}", True)
        i += 1
        while not lines[i].strip():
            i += 1
        rows = []
        while i < len(lines) and lines[i].startswith("|"):
            cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
            if not all(re.fullmatch(r":?-+:?", c) for c in cells):
                rows.append(cells)
            i += 1
        table(rows)
        notes = []
        while i < len(lines) and (not lines[i].strip() or re.match(r"^\*+ p <|^\* p <", lines[i])):
            if lines[i].strip():
                notes.append(lines[i].strip())
            i += 1
        if notes:
            note(" ".join(notes))
        else:
            document.add_paragraph(style="Normal").paragraph_format.space_after = Pt(4)
        flush()
        continue
    elif line.startswith(">"):
        flush()
        if PROSE:
            text(line.lstrip("> ").strip(), indent=.3)
    else:
        if PROSE:
            text(line)
        mentioned = [n for a, b in re.findall(r"Figs?\. (\d+)(?:–(\d+))?", line) for n in range(int(a), int(b or a) + 1)]
        for number in mentioned:
            if number in FIGURES and number not in placed:
                placed.add(number)
                waiting.append(number)
        nxt = next((l for l in lines[i + 1:] if l.strip()), "")
        if not nxt.startswith("**Table"):
            flush()
    i += 1
flush()
missing = set(FIGURES) - placed
if missing:
    raise SystemExit(f"figures never referenced: {sorted(missing)}")
document.save(args[1])
print("wrote", args[1])

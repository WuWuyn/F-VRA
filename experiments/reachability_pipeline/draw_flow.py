"""Draw the two v16 flow figures: repository selection, and from CVE-repository pairs to labelled queries.

  python -m experiments.reachability_pipeline.draw_flow --out experiments/reachability_pipeline/figures

Writes SVG, and PDF and PNG through a headless Edge or Chrome. The numbers are those of
DATASET_V16_STEPS_VI.md; every subtraction is asserted while drawing.
"""
from __future__ import annotations

import argparse
from html import escape
from pathlib import Path
import shutil
import subprocess
import tempfile

INK, GRAY, LIGHT, RULE = "#111", "#595959", "#e3e3e3", "#bdbdbd"
BROWSERS = ("msedge", "chrome", r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe")
# Line icons on a 48 x 48 grid.
ICONS = {
    "github": '<circle cx="24" cy="24" r="21" fill="#111" stroke="none"/><path d="M19 43v-7c-6 1.500-8-2-9-4M29 43v-8c0-2-.6-3-1.500-4 6-.8 9-3.500 9-9.500 0-2.500-.8-4.500-2.300-6 .3-1.500.2-3.500-.5-5.500-2.200 0-4.200 1.200-5.700 2.200a19 19 0 0 0-8 0c-1.500-1-3.500-2.200-5.700-2.200-.7 2-.8 4-.5 5.500-1.500 1.500-2.300 3.500-2.300 6 0 6 3 8.700 9 9.500-.9 1-1.500 2-1.500 4" stroke="#fff" stroke-width="2.600"/>',
    "repo": '<path d="M10 38V9a5 5 0 0 1 5-5h23v30H15a5 5 0 0 0 0 10h3M30 44h8V34M18 39v7l4-3 4 3v-7z"/>',
    "globe": '<circle cx="24" cy="24" r="19"/><ellipse cx="24" cy="24" rx="8" ry="19"/><path d="M6 18h36M6 30h36"/>',
    "code": '<path d="M14 13 4 24l10 11M34 13l10 11-10 11M28 8l-8 32"/>',
    "calendar": '<rect x="6" y="9" width="36" height="33" rx="3"/><path d="M6 19h36M15 4v9M33 4v9"/>',
    "file": '<path d="M10 4h19l10 10v30H10zM29 4v10h10M17 29l5 5 10-11"/>',
    "pin": '<path d="m28 5 15 15-5 1-8 8-1 9L10 19l9-1 8-8zM18 30 5 43"/>',
    "scan": '<path d="M4 14V4h10M34 4h10v10M44 34v10H34M14 44H4V34M19 17l-7 7 7 7M29 17l7 7-7 7"/>',
    "person": '<circle cx="24" cy="14" r="9"/><path d="M7 43c0-10 7-16 17-16s17 6 17 16z"/>',
    "folder": '<path d="M4 40V9h14l5 6h21v25z"/>',
    "kept": '<path d="M4 40V9h14l5 6h21v25z"/><circle cx="39" cy="37" r="9" fill="#111" stroke="#fff" stroke-width="2"/><path d="m35 37 3 3 5-6" stroke="#fff" stroke-width="2.200"/>',
    "box": '<path d="m24 4 18 9v22l-18 9-18-9V13zM6 13l18 9 18-9M24 22v22"/>',
    "target": '<circle cx="24" cy="24" r="19"/><circle cx="24" cy="24" r="10"/><circle cx="24" cy="24" r="2.500" fill="#111"/>',
    "path": '<circle cx="9" cy="39" r="5"/><circle cx="39" cy="9" r="5"/><path d="M14 39h15a7.500 7.500 0 0 0 0-15H19a7.500 7.500 0 0 1 0-15h15"/>',
}


class Figure:
    def __init__(self, width: int, height: int, title: str):
        self.size, self.title, self.parts = (width, height), title, []

    def text(self, x, y, value, size=15, weight=400, anchor="middle", fill=INK):
        self.parts.append(f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{weight}" text-anchor="{anchor}" fill="{fill}">{escape(value)}</text>')

    def icon(self, name, x, y, size=48):
        self.parts.append(f'<g transform="translate({x - size / 2} {y - size / 2}) scale({size / 48})" fill="none" stroke="{INK}" stroke-width="{2.6 if size > 35 else 3}" stroke-linecap="round" stroke-linejoin="round">{ICONS[name]}</g>')

    def line(self, *points, arrow=True, dash=False, color=INK):
        path = "M" + "L".join(f"{x} {y}" for x, y in points)
        self.parts.append(f'<path d="{path}" fill="none" stroke="{color}" stroke-width="1.5"' + (' marker-end="url(#a)"' if arrow else "") + (' stroke-dasharray="4 3"' if dash else "") + "/>")

    def rect(self, x, y, w, h, fill="none", stroke="none"):
        self.parts.append(f'<rect x="{x}" y="{y}" width="{round(w, 1)}" height="{h}" fill="{fill}" stroke="{stroke}"/>')

    def svg(self) -> str:
        w, h = self.size
        return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" font-family="\'Segoe UI\', \'Open Sans\', Arial, sans-serif">'
                f'<title>{escape(self.title)}</title><defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0L10 5L0 10z" fill="{INK}"/></marker></defs>'
                f'<rect width="{w}" height="{h}" fill="#fff"/>' + "\n".join(self.parts) + "</svg>\n")


Y = 78  # the line the main flow runs on


def flow(fig: Figure, x1, x2, top: str, below: str) -> None:
    """An arrow that carries what is left after the step before it."""
    fig.line((x1, Y), (x2, Y))
    fig.text((x1 + x2) / 2 - 3, Y - 10, top, 15, 700)
    fig.text((x1 + x2) / 2 - 3, Y + 20, below, 13, fill=GRAY)


def stage(fig: Figure, x, icon, title: list[str], notes: list[str], removed: int | None, unit: str, reasons: list[str]) -> None:
    """A step: icon, name, notes, and under a dashed line what it removes and why."""
    fig.icon(icon, x, Y)
    for i, row in enumerate(title):
        fig.text(x, Y + 50 + 19 * i, row, 16, 700)
    for i, row in enumerate(notes):
        fig.text(x, Y + 50 + 19 * len(title) + 17 * i, row, 13, fill=GRAY)
    if removed is None:
        return
    fig.line((x, 176), (x, 208), dash=True, color=GRAY)
    fig.text(x, 227, f"−{removed:,} {unit}", 15, 700)
    for i, row in enumerate(reasons):
        fig.text(x, 246 + 17 * i, row, 13, fill=GRAY)


def selection() -> Figure:
    fig = Figure(1252, 372, "Repository selection")
    rows = [("github", "GitHub repos", 62749), ("repo", "Metadata & status", 45196), ("globe", "Web app scope", 9866),
            ("code", "Python & size", 6359), ("calendar", "Commit activity", 3546)]
    fig.text(128, 24, "Repository filters", 19, 700)
    fig.text(128, 44, "14 rules · 5.7% retained", 13, fill=GRAY)
    for i, (icon, name, left) in enumerate(rows):
        y = 78 + 63 * i
        fig.icon(icon, 26, y, 28)
        fig.text(50, y + 1, name, 15, anchor="start")
        fig.text(236, y + 1, f"{left:,}", 16, 700, "end")
        fig.rect(50, y + 8, 186, 6, LIGHT)
        fig.rect(50, y + 8, 186 * left / rows[0][2], 6, INK)
        if i:
            fig.text(236, y + 29, f"−{rows[i - 1][2] - left:,}", 13, anchor="end", fill=GRAY)
            fig.line((26, y - 44), (26, y - 18))
    # candidates, split by whether GitHub has an SBOM
    fig.line((242, 325), (262, 325), (262, Y), (284, Y))
    fig.rect(286, 14, 224, 150, stroke=RULE)
    fig.text(398, 38, "3,546 candidates", 17, 700)
    fig.icon("repo", 344, Y + 2, 38)
    fig.icon("repo", 452, Y + 2, 38)
    for x, name, count in ((344, "With SBOM", 2280), (452, "No SBOM", 1266)):
        fig.text(x, 126, name, 15, 700)
        fig.text(x, 146, f"{count:,}", 15)
    assert 2280 + 1266 == 3546 and 357 + 1266 == 1623
    fig.line((474, Y), (548, Y), arrow=False)
    fig.text(528, Y - 10, "direct", 13, fill=GRAY)
    fig.line((344, 164), (344, 214))
    fig.text(352, 193, "SBOM screening", 14, 700, "start")
    fig.icon("globe", 344, 236, 34)
    fig.icon("pin", 468, 236, 34)
    fig.line((366, 236), (446, 236))
    for x, name, count in ((344, ["Web framework"], 1898), (468, ["Affected version", "pinned"], 357)):
        for i, row in enumerate(name):
            fig.text(x, 272 + 17 * i, row, 14, 700)
        fig.text(x, 272 + 18 * len(name), f"{count:,} pass", 14)
    fig.line((490, 236), (548, 236), (548, Y), arrow=False)
    fig.parts.append(f'<circle cx="548" cy="{Y}" r="3.500" fill="{INK}"/>')
    # checks on the files and the source
    flow(fig, 548, 650, "1,623 repos", "15,573 pairs")
    assert 1623 - 974 - 182 - 1 == 466 and 466 - 57 == 409 and 409 - 32 - 1 == 376 == 371 + 5
    assert 1899 - 325 == 1574 and 1574 - 204 - 2 == 1368 == 1363 + 5
    stage(fig, 680, "file", ["Check files"], ["at last commit", "before cutoff"], 1157, "repos", ["974 no eligible pair", "182 no web framework", "1 unreadable"])
    flow(fig, 706, 800, "466 repos", "1,899 pairs")
    stage(fig, 832, "scan", ["Source screen"], ["app code present?"], 57, "repos", ["no web, API or", "MCP app code"])
    flow(fig, 860, 954, "409 repos", "1,574 pairs")
    stage(fig, 984, "person", ["Library check"], ["76 of 409 flagged;", "agent label + human check"], 33, "repos", ["32 libraries", "1 other"])
    flow(fig, 1010, 1104, "376 repos", "1,368 pairs")
    stage(fig, 1136, "kept", ["376 retained"], [], None, "", [])
    fig.line((1136, 140), (1136, 222), arrow=False)
    fig.parts.append(f'<circle cx="1136" cy="222" r="3.500" fill="{INK}"/>')
    for x, name, repos, pairs in ((1086, "Main", 371, 1363), (1186, "Development", 5, 5)):
        fig.line((1136, 222), (x, 222), (x, 246))
        fig.icon("folder", x, 268, 36)
        fig.text(x, 306, name, 15, 700)
        fig.text(x, 325, f"{repos} repos", 14)
        fig.text(x, 343, f"{pairs:,} pairs", 13, fill=GRAY)
    return fig


def benchmark() -> Figure:
    fig = Figure(1240, 318, "From CVE-repository pairs to labelled queries")
    assert 1363 - 49 - 5 == 1309 and 1309 - 8 == 1301 and 1301 - 12 - 10 - 7 == 1272 and 1272 - 2 == 1270 == 480 + 790
    xs = (60, 262, 464, 666, 868)
    stage(fig, xs[0], "folder", ["Main cohort"], ["315 CVEs", "105 packages"], None, "", [])
    stage(fig, xs[1], "pin", ["Resolve versions"], ["Linux x86-64 target"], 54, "pairs", ["49 other version used", "5 not installed on target"])
    stage(fig, xs[2], "box", ["Install packages"], ["releases before cutoff"], 8, "pairs", ["vulnerable package", "could not be built"])
    stage(fig, xs[3], "target", ["Bind start & target"], ["vulnerable function (agent)", "+ entry points (scanner)"], 29, "queries", ["12 no function bound", "10 no entry point", "7 flaw absent in release"])
    stage(fig, xs[4], "path", ["Label paths"], ["agent review +", "automatic checks"], 2, "queries", ["Python 2 code"])
    for (a, b), top, below in zip(zip(xs, (*xs[1:], 1046)), ("1,363 pairs", "1,309 pairs", "1,301 queries", "1,272 queries", "1,270 queries"),
                                  ("371 repos", "362 repos", "362 repos", "358 repos", "358 repos")):
        flow(fig, a + 34, b - 34 if b != 1046 else b - 4, top, below)
    # the final benchmark
    fig.rect(1044, 14, 182, 290, stroke=RULE)
    fig.text(1135, 40, "1,270 queries", 18, 700)
    for i, row in enumerate(("358 applications", "285 CVEs", "99 packages")):
        fig.text(1135, 63 + 18 * i, row, 14, fill=GRAY)
    share = 154 * 480 / 1270
    fig.rect(1058, 122, share, 16, INK)
    fig.rect(1058 + share, 122, 154 - share, 16, LIGHT)
    fig.rect(1058, 122, 154, 16, stroke=INK)
    for y, fill, count, name, part in ((166, INK, 480, "Reachable", "37.8%"), (222, LIGHT, 790, "Unreachable in scope", "62.2%")):
        fig.rect(1058, y - 11, 12, 12, fill, INK)
        fig.text(1078, y, f"{count} · {part}", 16, 700, "start")
        fig.text(1078, y + 19, name, 14, anchor="start")
    fig.text(1135, 274, "Agent-reviewed labels;", 13, fill=GRAY)
    fig.text(1135, 291, "no human review yet", 13, fill=GRAY)
    return fig


def export(fig: Figure, out: Path, name: str, browser: str) -> None:
    w, h = fig.size
    (out / f"{name}.svg").write_text(fig.svg(), encoding="utf-8", newline="\n")
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        page = Path(folder) / "page.html"
        page.write_text(f"<!doctype html><meta charset=utf-8><style>@page{{size:{w}px {h}px;margin:0}}body{{margin:0}}svg{{display:block}}</style>{fig.svg()}", encoding="utf-8")
        base = [browser, "--headless=new", "--disable-gpu", f"--user-data-dir={folder}/profile"]
        for extra in (["--no-pdf-header-footer", f"--print-to-pdf={(out / f'{name}.pdf').resolve()}"],
                      [f"--window-size={w},{h}", "--hide-scrollbars", "--force-device-scale-factor=3", f"--screenshot={(out / f'{name}.png').resolve()}"]):
            subprocess.run([*base, *extra, page.as_uri()], check=True, capture_output=True, timeout=90)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    browser = next((found for name in BROWSERS if (found := shutil.which(name))), None)
    if not browser:
        raise SystemExit("Edge or Chrome is needed for the PDF and PNG")
    args.out.mkdir(parents=True, exist_ok=True)
    export(selection(), args.out, "fig1_repository_selection", browser)
    export(benchmark(), args.out, "fig2_benchmark_construction", browser)


if __name__ == "__main__":
    main()

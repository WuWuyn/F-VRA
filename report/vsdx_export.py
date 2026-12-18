"""Write editable Visio (.vsdx) files for the report figures.

  .venv/Scripts/python.exe report/vsdx_export.py

Writes figures/visio/{sdlc-motivation, research-framework-landscape, fvra-transform}.vsdx.
The two framework figures are converted from their matplotlib scripts: every box, frame, arrow and label
becomes a separate Visio shape, the text of a box is placed inside the box, and mathtext is turned into
Unicode text with italic, subscript and superscript runs. The SDLC figure has no script and is drawn here.
"""
from __future__ import annotations

import math
import re
import runpy
import zipfile
from dataclasses import dataclass, field, replace
from pathlib import Path
from xml.sax.saxutils import escape

HERE = Path(__file__).resolve().parent
OUT = HERE / "figures/visio"
NS = "http://schemas.microsoft.com/office/visio/2012/main"
RNS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
MATH_FONT = "Cambria Math"
MATH_ONLY = set("⟨⟩⟦⟧↦⊤⊇⊆≻≼𝟙ℒℰ𝒟ℬℱℋℳℛℐ⋃∅⊈")


# ======================================================================== text runs
@dataclass(frozen=True)
class Style:
    bold: bool = False
    italic: bool = False
    pos: int = 0            # 0 normal, 1 superscript, 2 subscript
    font: str | None = None
    size: float | None = None
    color: str = "#000000"


@dataclass
class Run:
    text: str
    style: Style = field(default_factory=Style)


def R(text, **kw):
    return Run(text, Style(**kw))


# ======================================================================== mathtext -> runs
GREEK = {"alpha": "α", "beta": "β", "gamma": "γ", "delta": "δ", "epsilon": "ε", "varphi": "φ", "phi": "ϕ",
         "pi": "π", "rho": "ρ", "sigma": "σ", "kappa": "κ", "mu": "μ", "tau": "τ", "theta": "θ", "lambda": "λ",
         "omega": "ω", "Lambda": "Λ", "Delta": "Δ", "Sigma": "Σ", "Phi": "Φ", "Pi": "Π", "Omega": "Ω",
         "Gamma": "Γ"}
SYMBOL = {"in": "∈", "notin": "∉", "cap": "∩", "cup": "∪", "bigcup": "⋃", "mapsto": "↦", "rightarrow": "→",
          "to": "→", "leftarrow": "←", "Rightarrow": "⇒", "leq": "≤", "le": "≤", "geq": "≥", "neq": "≠",
          "ne": "≠", "supseteq": "⊇", "subseteq": "⊆", "succ": "≻", "preceq": "≼", "langle": "⟨", "rangle": "⟩",
          "llbracket": "⟦", "rrbracket": "⟧", "ldots": "…", "dots": "…", "cdot": "·", "cdots": "⋯", "top": "⊤",
          "emptyset": "∅", "varnothing": "∅", "times": "×", "mid": "|", "prime": "′", "sum": "Σ", "neg": "¬",
          "wedge": "∧", "vee": "∨", "infty": "∞", "approx": "≈", "pm": "±", "{": "{", "}": "}", "_": "_",
          "%": "%", "#": "#", "&": "&", "$": "$"}
SPACE = {",": " ", ";": " ", ":": " ", " ": " ", "!": "", "quad": "  ", "qquad": "    "}
FONTCMD = {"mathit": "it", "textit": "it", "mathrm": "rm", "mathsf": "rm", "textsf": "rm", "text": "rm",
           "operatorname": "rm", "mathbf": "bf", "mathcal": "cal", "mathbb": "bb"}
CAL = {"L": "ℒ", "E": "ℰ", "F": "ℱ", "B": "ℬ", "D": "𝒟", "H": "ℋ", "M": "ℳ", "R": "ℛ", "I": "ℐ"}
BB = {"1": "𝟙", "R": "ℝ", "N": "ℕ"}
ACCENT = {"hat": "̂", "tilde": "̃", "bar": "̄", "vec": "⃗"}
SPACED = set("=∈∉↦→←⇒≤≥≠⊇⊆⊈≻≼∪∩∧∨≈+−<>")


def _tokens(s):
    s = s.replace(r"[\![", r"\llbracket ").replace(r"]\!]", r"\rrbracket ").replace(r"\not\subseteq", "⊈")
    out, i = [], 0
    while i < len(s):
        ch = s[i]
        if ch == "\\":
            m = re.match(r"\\([A-Za-z]+)", s[i:])
            if m:
                out.append("\\" + m.group(1))
                i += len(m.group(0))
                while i < len(s) and s[i] == " ":      # a space after a command word is a separator
                    i += 1
                continue
            out.append(s[i:i + 2])
            i += 2
            continue
        out.append(ch)
        i += 1
    return out


def _math(tokens, i, mode, pos, stop_one=False):
    """Parse tokens from i; return (runs, i). mode: math|it|rm|bf|cal|bb."""
    runs = []

    def emit(text, italic=False, bold=False):
        if text:
            runs.append(Run(text, Style(bold=bold, italic=italic, pos=pos)))

    while i < len(tokens):
        t = tokens[i]
        if t == "}":
            if stop_one:
                break
            return runs, i + 1
        i += 1
        if t == "{":
            sub, i = _math(tokens, i, mode, pos)
            runs += sub
        elif t in ("^", "_"):
            sub, i = _math(tokens, i, mode, pos or (1 if t == "^" else 2), stop_one=True)
            runs += sub
        elif t.startswith("\\") and len(t) > 1:
            name = t[1:]
            if name in FONTCMD:
                sub, i = _math(tokens, i, FONTCMD[name], pos, stop_one=True)
                runs += sub
            elif name in ACCENT:
                sub, i = _math(tokens, i, mode, pos, stop_one=True)
                if sub:
                    sub[0].text = sub[0].text[0] + ACCENT[name] + sub[0].text[1:]
                runs += sub
            elif name in GREEK:
                emit(GREEK[name], italic=name[0].islower() and mode != "rm")
            elif name in SYMBOL:
                ch = SYMBOL[name]
                emit(f" {ch} " if ch in SPACED and pos == 0 else ch)
            elif name in SPACE:
                emit(SPACE[name])
            else:
                emit(name, italic=mode in ("math", "it"))
        elif t == " ":
            if mode == "rm":
                emit(" ")
        elif t.isalpha():
            if mode == "cal":
                emit(CAL.get(t, t))
            elif mode == "bb":
                emit(BB.get(t, t))
            else:
                emit(t, italic=mode in ("math", "it"), bold=mode == "bf")
        elif t.isdigit():
            emit(BB.get(t, t) if mode == "bb" else t)
        elif t == "'":
            emit("′")
        elif t == "-":
            emit(" − " if pos == 0 else "−")
        elif t == "," and pos == 0 and mode == "math":
            emit(", ")
        elif t in SPACED:
            emit(f" {t} " if pos == 0 else t)
        else:
            emit(t)
        if stop_one:
            break
    return runs, i


def text_runs(s, base: Style):
    """A matplotlib text line (with optional $...$ parts) as Visio runs."""
    runs = []
    parts = re.split(r"(?<!\\)\$", s)
    for k, part in enumerate(parts):
        if not part:
            continue
        if k % 2 == 0:
            runs.append(Run(part, base))
        else:
            sub, _ = _math(_tokens(part), 0, "math", 0)
            for r in sub:
                runs.append(Run(r.text, replace(base, italic=r.style.italic, bold=r.style.bold or False,
                                                pos=r.style.pos)))
    out = []
    for r in runs:                           # split symbols that Times lacks into Cambria Math runs
        buf, math = "", None
        for ch in r.text:
            m = ch in MATH_ONLY or (0x1D400 <= ord(ch) <= 0x1D7FF)
            if math is not None and m != math and buf:
                out.append(Run(buf, replace(r.style, font=MATH_FONT) if math else r.style))
                buf = ""
            buf += ch
            math = m
        if buf:
            out.append(Run(buf, replace(r.style, font=MATH_FONT) if math else r.style))
    merged = []
    for r in out:
        if merged and merged[-1].style == r.style:
            merged[-1].text += r.text
        else:
            merged.append(r)
    for r in merged:                          # collapse doubled spaces from operator spacing
        r.text = re.sub(" {2,}", " ", r.text)
    return merged


# ======================================================================== Visio document
def _v(x):
    return f"{x:.6g}"


@dataclass
class Shape:
    kind: str                       # rect | ellipse | text | poly
    x0: float
    y0: float
    x1: float
    y1: float
    paras: list = field(default_factory=list)     # list[list[Run]]
    fill: str | None = None
    line: str | None = "#000000"
    lw: float = .9                   # points
    pattern: int = 1                 # 1 solid, 2 dash, 3 dot
    rounding: float = 0.0            # inches
    halign: int = 1                  # 0 left, 1 center, 2 right
    valign: int = 1                  # 0 top, 1 middle, 2 bottom
    margin: float = .03              # inches
    spline: float = -1.15            # line spacing, negative = percent
    angle: float = 0.0               # radians
    points: list = field(default_factory=list)
    end_arrow: bool = False
    begin_arrow: bool = False
    font: str = "Times New Roman"
    size: float = 9.0


class Doc:
    def __init__(self, font="Times New Roman", size=9.0):
        self.font, self.size, self.shapes = font, size, []

    # --- builders (inches, origin bottom-left) ---------------------------------------------------
    def rect(self, x0, y0, x1, y1, paras=None, **kw):
        s = Shape("rect", min(x0, x1), min(y0, y1), max(x0, x1), max(y0, y1), paras or [], font=self.font,
                  size=self.size, **kw)
        self.shapes.append(s)
        return s

    def ellipse(self, x0, y0, x1, y1, paras=None, **kw):
        s = self.rect(x0, y0, x1, y1, paras, **kw)
        s.kind = "ellipse"
        return s

    def text(self, x, y, paras, ha="center", va="center", rotation=0.0, size=None, width=None):
        size = size or self.size
        paras = [p for p in paras]
        w = width or max(_text_width(p, size) for p in paras) * 1.15 + .04
        h = len(paras) * size * 1.3 / 72 + .02
        rot = rotation % 360
        fw, fh = (h, w) if rot in (90, 270) else (w, h)
        cx = x - fw / 2 if ha == "right" else x + fw / 2 if ha == "left" else x
        cy = y - fh / 2 if va == "top" else y + fh / 2 if va in ("bottom", "baseline") else y
        s = Shape("text", cx - w / 2, cy - h / 2, cx + w / 2, cy + h / 2, paras, line=None, margin=0, font=self.font,
                  size=size, angle=math.radians(rot),
                  halign={"left": 0, "center": 1, "right": 2}[ha] if rot == 0 else 1,
                  valign={"top": 0, "center": 1, "center_baseline": 1, "bottom": 2, "baseline": 2}[va] if rot == 0
                  else 1)
        self.shapes.append(s)
        return s

    def poly(self, points, end_arrow=True, begin_arrow=False, **kw):
        xs, ys = zip(*points)
        s = Shape("poly", min(xs), min(ys), max(xs), max(ys), points=list(points), end_arrow=end_arrow,
                  begin_arrow=begin_arrow, font=self.font, size=self.size, **kw)
        self.shapes.append(s)
        return s

    # --- writing ---------------------------------------------------------------------------------
    def save(self, path, pad=.12):
        xs0 = min(s.x0 for s in self.shapes) - pad
        ys0 = min(s.y0 for s in self.shapes) - pad
        pw = max(s.x1 for s in self.shapes) + pad - xs0
        ph = max(s.y1 for s in self.shapes) + pad - ys0
        body = "".join(self._shape(i + 1, s, xs0, ys0) for i, s in enumerate(self.shapes))
        fonts = sorted({self.font, MATH_FONT} | {r.style.font for s in self.shapes for p in s.paras for r in p
                                                   if r.style.font} | {s.font for s in self.shapes})
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
            class Fixed:  # entries dated 1980-01-01, so the same drawing gives the same bytes
                @staticmethod
                def writestr(name, data):
                    archive.writestr(zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0)), data, zipfile.ZIP_DEFLATED)
            z = Fixed
            z.writestr("[Content_Types].xml", CONTENT_TYPES)
            z.writestr("_rels/.rels", ROOT_RELS)
            z.writestr("docProps/app.xml", APP)
            z.writestr("docProps/core.xml", CORE)
            z.writestr("visio/document.xml", _document(fonts, self.font, self.size))
            z.writestr("visio/_rels/document.xml.rels", DOC_RELS)
            z.writestr("visio/windows.xml", WINDOWS)
            z.writestr("visio/pages/pages.xml", _pages(pw, ph))
            z.writestr("visio/pages/_rels/pages.xml.rels", PAGES_RELS)
            z.writestr("visio/pages/page1.xml",
                       f'<?xml version="1.0" encoding="utf-8"?><PageContents xmlns="{NS}" xmlns:r="{RNS}" '
                       f'xml:space="preserve"><Shapes>{body}</Shapes></PageContents>')
        print("wrote", path, f"({len(self.shapes)} shapes, {pw:.1f} x {ph:.1f} in)")

    def _shape(self, sid, s, ox, oy):
        w = max(s.x1 - s.x0, .001)
        h = max(s.y1 - s.y0, .001)
        cells = {"PinX": (s.x0 + s.x1) / 2 - ox, "PinY": (s.y0 + s.y1) / 2 - oy, "Width": w, "Height": h,
                 "LocPinX": w / 2, "LocPinY": h / 2, "Angle": s.angle}
        f = [f'<Cell N="{k}" V="{_v(v)}"/>' for k, v in cells.items()]
        f[4] = f'<Cell N="LocPinX" V="{_v(w / 2)}" F="Width*0.5"/>'
        f[5] = f'<Cell N="LocPinY" V="{_v(h / 2)}" F="Height*0.5"/>'
        if s.line and s.kind != "text":
            f += [f'<Cell N="LineWeight" V="{_v(s.lw / 72)}" U="PT"/>', f'<Cell N="LineColor" V="{s.line}"/>',
                  f'<Cell N="LinePattern" V="{s.pattern}"/>']
        else:
            f.append('<Cell N="LinePattern" V="0"/>')
        if s.fill:
            f += ['<Cell N="FillPattern" V="1"/>', f'<Cell N="FillForegnd" V="{s.fill}"/>']
        else:
            f.append('<Cell N="FillPattern" V="0"/>')
        if s.rounding:
            f.append(f'<Cell N="Rounding" V="{_v(s.rounding)}" U="IN"/>')
        if s.end_arrow:
            f += ['<Cell N="EndArrow" V="4"/>', '<Cell N="EndArrowSize" V="1"/>']
        if s.begin_arrow:
            f += ['<Cell N="BeginArrow" V="4"/>', '<Cell N="BeginArrowSize" V="1"/>']
        for k in ("LeftMargin", "RightMargin", "TopMargin", "BottomMargin"):
            f.append(f'<Cell N="{k}" V="{_v(s.margin)}" U="PT"/>')
        f.append(f'<Cell N="VerticalAlign" V="{s.valign}"/>')
        sections, text = "", ""
        if s.paras:
            styles, marks = [], []
            parts = []
            for pi, para in enumerate(s.paras):
                for r in para:
                    st = r.style
                    key = (st.bold, st.italic, st.pos, st.font or s.font, st.size or s.size, st.color)
                    styles.append(key)              # Visio maps character rows to consecutive runs
                    parts.append(f'<cp IX="{len(styles) - 1}"/>{escape(r.text)}')
                if pi < len(s.paras) - 1:
                    parts.append("\n")
            rows = "".join(
                f'<Row IX="{i}"><Cell N="Font" V="{escape(font)}"/><Cell N="Color" V="{color}"/>'
                f'<Cell N="Style" V="{int(b) | (2 if it else 0)}"/><Cell N="Size" V="{_v(sz / 72)}" U="PT"/>'
                f'<Cell N="Pos" V="{pos}"/><Cell N="Case" V="0"/><Cell N="FontScale" V="1"/>'
                f'<Cell N="Letterspace" V="0"/><Cell N="Strikethru" V="0"/><Cell N="DblUnderline" V="0"/>'
                f'<Cell N="Overline" V="0"/><Cell N="ColorTrans" V="0"/></Row>' for i, (b, it, pos, font, sz, color) in enumerate(styles))
            sections += f'<Section N="Character">{rows}</Section>'
            sections += (f'<Section N="Paragraph"><Row IX="0"><Cell N="HorzAlign" V="{s.halign}"/>'
                         f'<Cell N="SpLine" V="{_v(s.spline)}"/><Cell N="IndFirst" V="0"/><Cell N="IndLeft" V="0"/>'
                         f'<Cell N="IndRight" V="0"/><Cell N="SpBefore" V="0"/><Cell N="SpAfter" V="0"/></Row>'
                         f'</Section>')
            text = f'<Text><pp IX="0"/>{"".join(parts)}</Text>'
        if s.kind == "rect" or (s.kind == "text" and s.fill):
            g = (f'<Section N="Geometry" IX="0"><Cell N="NoFill" V="{0 if s.fill else 1}"/>'
                 '<Row T="RelMoveTo" IX="1"><Cell N="X" V="0"/><Cell N="Y" V="0"/></Row>'
                 '<Row T="RelLineTo" IX="2"><Cell N="X" V="1"/><Cell N="Y" V="0"/></Row>'
                 '<Row T="RelLineTo" IX="3"><Cell N="X" V="1"/><Cell N="Y" V="1"/></Row>'
                 '<Row T="RelLineTo" IX="4"><Cell N="X" V="0"/><Cell N="Y" V="1"/></Row>'
                 '<Row T="RelLineTo" IX="5"><Cell N="X" V="0"/><Cell N="Y" V="0"/></Row></Section>')
        elif s.kind == "ellipse":
            g = (f'<Section N="Geometry" IX="0"><Cell N="NoFill" V="{0 if s.fill else 1}"/>'
                 f'<Row T="Ellipse" IX="1"><Cell N="X" V="{_v(w / 2)}"/><Cell N="Y" V="{_v(h / 2)}"/>'
                 f'<Cell N="A" V="{_v(w)}"/><Cell N="B" V="{_v(h / 2)}"/><Cell N="C" V="{_v(w / 2)}"/>'
                 f'<Cell N="D" V="{_v(h)}"/></Row></Section>')
        elif s.kind == "poly":
            rows = []
            for i, (x, y) in enumerate(s.points):
                t = "MoveTo" if i == 0 else "LineTo"
                rows.append(f'<Row T="{t}" IX="{i + 1}"><Cell N="X" V="{_v(x - s.x0)}"/>'
                            f'<Cell N="Y" V="{_v(y - s.y0)}"/></Row>')
            g = f'<Section N="Geometry" IX="0"><Cell N="NoFill" V="1"/>{"".join(rows)}</Section>'
        else:
            g = ""
        return (f'<Shape ID="{sid}" Type="Shape" LineStyle="0" FillStyle="0" TextStyle="0">{"".join(f)}'
                f'{sections}{g}{text}</Shape>')


def _text_width(para, size):
    w = 0.0
    for r in para:
        sz = (r.style.size or size) * (.7 if r.style.pos else 1)
        if r.style.font == "Consolas":
            w += .58 * len(r.text) * sz
            continue
        w += sum(.6 if c.isupper() or c in "mw" else .28 if c in "ilt.,;:|'′ ()[]" else .5 for c in r.text) * sz
    return w / 72


CONTENT_TYPES = f"""<?xml version="1.0" encoding="utf-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/visio/document.xml" ContentType="application/vnd.ms-visio.drawing.main+xml"/>
<Override PartName="/visio/pages/pages.xml" ContentType="application/vnd.ms-visio.pages+xml"/>
<Override PartName="/visio/pages/page1.xml" ContentType="application/vnd.ms-visio.page+xml"/>
<Override PartName="/visio/windows.xml" ContentType="application/vnd.ms-visio.windows+xml"/>
<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
<Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>
</Types>"""
ROOT_RELS = """<?xml version="1.0" encoding="utf-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/document" Target="visio/document.xml"/>
<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>
<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>
</Relationships>"""
DOC_RELS = """<?xml version="1.0" encoding="utf-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/pages" Target="pages/pages.xml"/>
<Relationship Id="rId2" Type="http://schemas.microsoft.com/visio/2010/relationships/windows" Target="windows.xml"/>
</Relationships>"""
PAGES_RELS = """<?xml version="1.0" encoding="utf-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/page" Target="page1.xml"/>
</Relationships>"""
APP = """<?xml version="1.0" encoding="utf-8"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Application>Microsoft Visio</Application></Properties>"""
CORE = """<?xml version="1.0" encoding="utf-8"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>Figure</dc:title></cp:coreProperties>"""
WINDOWS = f"""<?xml version="1.0" encoding="utf-8"?>
<Windows ClientWidth="1600" ClientHeight="900" xmlns="{NS}" xmlns:r="{RNS}" xml:space="preserve">
<Window ID="0" WindowType="Drawing" WindowState="1073741824" ClientWidth="1600" ClientHeight="900" Page="0" ViewScale="-1" ViewCenterX="0" ViewCenterY="0"><ShowRulers>1</ShowRulers><ShowGrid>0</ShowGrid><ShowPageBreaks>0</ShowPageBreaks><ShowGuides>1</ShowGuides><ShowConnectionPoints>1</ShowConnectionPoints><GlueSettings>9</GlueSettings><SnapSettings>295</SnapSettings><SnapExtensions>34</SnapExtensions><SnapAngles/><DynamicGridEnabled>0</DynamicGridEnabled><TabSplitterPos>0.5</TabSplitterPos></Window>
</Windows>"""


def _document(fonts, font, size):
    faces = "".join(f'<FaceName NameU="{escape(f)}"/>' for f in fonts)
    return f"""<?xml version="1.0" encoding="utf-8"?>
<VisioDocument xmlns="{NS}" xmlns:r="{RNS}" xml:space="preserve">
<DocumentSettings TopPage="0" DefaultTextStyle="0" DefaultLineStyle="0" DefaultFillStyle="0" DefaultGuideStyle="0">
<GlueSettings>9</GlueSettings><SnapSettings>295</SnapSettings><SnapExtensions>34</SnapExtensions><SnapAngles/>
<DynamicGridEnabled>0</DynamicGridEnabled><ProtectStyles>0</ProtectStyles><ProtectShapes>0</ProtectShapes>
<ProtectMasters>0</ProtectMasters><ProtectBkgnds>0</ProtectBkgnds></DocumentSettings>
<Colors><ColorEntry IX="0" RGB="#000000"/><ColorEntry IX="1" RGB="#FFFFFF"/></Colors>
<FaceNames>{faces}</FaceNames>
<StyleSheets><StyleSheet ID="0" NameU="No Style" IsCustomNameU="1" Name="No Style" IsCustomName="1">
<Cell N="EnableLineProps" V="1"/><Cell N="EnableFillProps" V="1"/><Cell N="EnableTextProps" V="1"/>
<Cell N="HideForApply" V="0"/><Cell N="LineWeight" V="0.0125"/><Cell N="LineColor" V="#000000"/>
<Cell N="LinePattern" V="1"/><Cell N="Rounding" V="0"/><Cell N="EndArrowSize" V="1"/><Cell N="BeginArrow" V="0"/>
<Cell N="EndArrow" V="0"/><Cell N="LineCap" V="0"/><Cell N="BeginArrowSize" V="1"/><Cell N="LineColorTrans" V="0"/>
<Cell N="FillForegnd" V="#FFFFFF"/><Cell N="FillBkgnd" V="#FFFFFF"/><Cell N="FillPattern" V="1"/>
<Cell N="ShdwForegnd" V="#000000"/><Cell N="ShdwPattern" V="0"/><Cell N="FillForegndTrans" V="0"/>
<Cell N="FillBkgndTrans" V="0"/><Cell N="ShdwForegndTrans" V="0"/>
<Cell N="LeftMargin" V="0.0277778" U="PT"/><Cell N="RightMargin" V="0.0277778" U="PT"/>
<Cell N="TopMargin" V="0.0277778" U="PT"/><Cell N="BottomMargin" V="0.0277778" U="PT"/>
<Cell N="VerticalAlign" V="1"/><Cell N="TextBkgnd" V="0"/><Cell N="DefaultTabStop" V="0.5"/>
<Cell N="TextDirection" V="0"/><Cell N="TextBkgndTrans" V="0"/>
<Section N="Character"><Row IX="0"><Cell N="Font" V="{escape(font)}"/><Cell N="Color" V="#000000"/>
<Cell N="Style" V="0"/><Cell N="Case" V="0"/><Cell N="Pos" V="0"/><Cell N="FontScale" V="1"/>
<Cell N="Size" V="{_v(size / 72)}" U="PT"/><Cell N="DblUnderline" V="0"/><Cell N="Overline" V="0"/>
<Cell N="Strikethru" V="0"/><Cell N="Letterspace" V="0"/><Cell N="ColorTrans" V="0"/></Row></Section>
<Section N="Paragraph"><Row IX="0"><Cell N="IndFirst" V="0"/><Cell N="IndLeft" V="0"/><Cell N="IndRight" V="0"/>
<Cell N="SpLine" V="-1.2"/><Cell N="SpBefore" V="0"/><Cell N="SpAfter" V="0"/><Cell N="HorzAlign" V="1"/>
<Cell N="Bullet" V="0"/><Cell N="BulletStr" V=""/></Row></Section>
</StyleSheet></StyleSheets>
</VisioDocument>"""


def _pages(w, h):
    return f"""<?xml version="1.0" encoding="utf-8"?>
<Pages xmlns="{NS}" xmlns:r="{RNS}" xml:space="preserve"><Page ID="0" NameU="Page-1" Name="Page-1" ViewScale="-1">
<PageSheet LineStyle="0" FillStyle="0" TextStyle="0"><Cell N="PageWidth" V="{_v(w)}" U="IN"/>
<Cell N="PageHeight" V="{_v(h)}" U="IN"/><Cell N="ShdwOffsetX" V="0.125"/><Cell N="ShdwOffsetY" V="-0.125"/>
<Cell N="PageScale" V="1" U="IN"/><Cell N="DrawingScale" V="1" U="IN"/><Cell N="DrawingSizeType" V="0"/>
<Cell N="DrawingScaleType" V="0"/><Cell N="InhibitSnap" V="0"/><Cell N="UIVisibility" V="0"/>
<Cell N="PrintPageOrientation" V="2"/></PageSheet><Rel r:id="rId1"/></Page></Pages>"""


# ======================================================================== matplotlib -> Visio
def from_matplotlib(fig, ax, font="Times New Roman"):
    import matplotlib.colors as mc
    from matplotlib.patches import FancyBboxPatch, Rectangle
    from matplotlib.text import Annotation

    doc = Doc(font=font)
    fw, fh = fig.get_size_inches()
    (xa, xb), (ya, yb) = ax.get_xlim(), ax.get_ylim()
    sx, sy = fw / (xb - xa), fh / (yb - ya)

    def P(x, y):
        return ((x - xa) * sx, (y - ya) * sy)

    def pattern(artist, dashes=None):
        seq = dashes if dashes is not None else getattr(artist, "_unscaled_dash_pattern", (0, None))[1]
        if not seq:
            return 1
        return 3 if seq[0] <= 1.5 else 2

    def hexc(c):
        return mc.to_hex(c, keep_alpha=False).upper()

    # boxes and frames
    boxes = []
    for p in sorted(ax.patches, key=lambda a: a.get_zorder()):
        if not isinstance(p, (Rectangle, FancyBboxPatch)):
            continue
        x, y, w, h = p.get_x(), p.get_y(), p.get_width(), p.get_height()
        filled = p.get_fill() and mc.to_rgba(p.get_facecolor())[3] > 0
        rounding = 0
        if isinstance(p, FancyBboxPatch):
            rounding = getattr(p.get_boxstyle(), "rounding_size", 0) or 0
        (x0, y0), (x1, y1) = P(x, y), P(x + w, y + h)
        s = doc.rect(x0, y0, x1, y1, fill=hexc(p.get_facecolor()) if filled else None,
                     line=hexc(p.get_edgecolor()), lw=p.get_linewidth(), pattern=pattern(p),
                     rounding=rounding * sx, margin=.02)
        if filled and p.get_zorder() >= 2:
            boxes.append((s, (x, y, x + w, y + h)))

    # arrows: an annotation continues the plotted line that ends where it starts
    lines = [[list(zip(l.get_xdata(), l.get_ydata())), l] for l in ax.lines]
    for a in [t for t in ax.texts if isinstance(t, Annotation) and not t.get_text()]:
        start, end = tuple(a.xyann), tuple(a.xy)
        props = a.arrowprops or {}
        dashed = props.get("linestyle") not in (None, "-", "solid")
        match = None
        for item in lines:
            pts, l = item
            if pts and abs(pts[-1][0] - start[0]) < 1e-6 and abs(pts[-1][1] - start[1]) < 1e-6 \
                    and (pattern(l) != 1) == dashed:
                match = item
                break
        if match:
            pts = match[0] + [end]
            lines.remove(match)
            l = match[1]
            lw, color, pat = l.get_linewidth(), hexc(l.get_color()), pattern(l)
        else:
            pts = [start, end]
            lw, color, pat = props.get("lw", 1), hexc(props.get("color", "black")), 2 if dashed else 1
        doc.poly([P(*q) for q in pts], end_arrow=True, lw=lw, line=color, pattern=pat)
    for pts, l in lines:
        if len(pts) >= 2:
            doc.poly([P(*q) for q in pts], end_arrow=False, lw=l.get_linewidth(), line=hexc(l.get_color()),
                     pattern=pattern(l))

    # text: centred text inside a filled box becomes the box's text, the rest stays free
    inside = {}
    for t in ax.texts:
        if isinstance(t, Annotation) and not t.get_text():
            continue
        x, y = t.get_position()
        base = Style(bold=t.get_weight() in ("bold", 700, "heavy"), italic=t.get_style() == "italic",
                     size=t.get_fontsize(), color=hexc(t.get_color()))
        paras = [text_runs(line, base) for line in t.get_text().split("\n")]
        host = None
        if t.get_ha() == "center" and t.get_rotation() == 0:
            best = None
            for s, (bx0, by0, bx1, by1) in boxes:
                if bx0 < x < bx1 and by0 < y < by1 and abs(x - (bx0 + bx1) / 2) < .02 * (bx1 - bx0) + 1e-6:
                    area = (bx1 - bx0) * (by1 - by0)
                    if best is None or area < best[0]:
                        best = (area, s)
            host = best and best[1]
        if host is not None:
            inside.setdefault(id(host), (host, []))[1].append((y, paras, t))
        else:
            doc.text(*P(x, y), paras, ha=t.get_ha(), va=t.get_va(), rotation=t.get_rotation(),
                     size=t.get_fontsize())
    for host, items in inside.values():
        items.sort(key=lambda it: -it[0])
        host.paras = [p for _, paras, _ in items for p in paras]
        host.size = items[0][2].get_fontsize()
        ls = items[0][2].get_linespacing() if len(items) == 1 else 1.15
        host.spline = -max(ls * .85, 1.0)
    return doc


# ======================================================================== SDLC figure (drawn by hand)
def sdlc():
    """Motivating figure: the development lifecycle, the upstream ecosystem, SCA tools and alert triage.
    Coordinates are pixels of the 945 x 485 reference image, y downwards."""
    S = 13.0 / 945
    d = Doc(font="Arial", size=7.5)
    GRAY, PANEL, HEAD, RED = "#E6E6E6", "#F3F3F3", "#D2D2D2", "#C00000"
    MONO = "Consolas"
    SYM = "Segoe UI Symbol"

    def X(px):
        return px * S

    def Y(py):
        return (485 - py) * S

    def box(x0, y0, x1, y1, paras=None, **kw):
        return d.rect(X(x0), Y(y1), X(x1), Y(y0), paras, **kw)

    def txt(x, y, paras, ha="left", va="top", size=None, **kw):
        if isinstance(paras, str):
            paras = [[R(line)] for line in paras.split("\n")]
        return d.text(X(x), Y(y), paras, ha=ha, va=va, size=size, **kw)

    def arrow(*pts, color="#000000", pattern=1, lw=1.0, head=True):
        return d.poly([(X(x), Y(y)) for x, y in pts], end_arrow=head, line=color, pattern=pattern, lw=lw)

    def icon(x, y, glyph, size=18, color="#333333"):
        return txt(x, y, [[R(glyph, font=SYM, color=color, size=size)]], ha="center", va="center", size=size)

    def number(x, y, n):
        box(x - 7, y - 7, x + 7, y + 7, [[R(str(n), bold=True, size=7)]], line="#000000", lw=.9, fill="#FFFFFF",
            margin=0).kind = "ellipse"

    # ---- panels
    for x0, y0, x1, y1, title, sub in [(5, 5, 938, 207, "Software development lifecycle", None),
                                       (5, 218, 263, 475, "Upstream ecosystem", "(independent of the development team)"),
                                       (275, 218, 678, 475, "Software Composition Analysis (SCA) tools", None),
                                       (688, 218, 938, 475, "Alert & developer triage", None)]:
        box(x0, y0, x1, y1, fill=PANEL, line="#7F7F7F", pattern=2, lw=.9, rounding=.12)
        txt(x0 + 9, y0 + 8, [[R(title, bold=True, size=8.5)]])
        if sub:
            txt(x0 + 9, y0 + 22, [[R(sub, italic=True, size=7, color="#404040")]])

    # ---- lifecycle stages
    stages = [(103, "Code", 1), (270, "Build & install", 2), (437, "Test & CI/CD", 3),
              (604, "Release & deploy", 4), (771, "Operate & maintain", 7)]
    for x0, name, n in stages:
        box(x0, 66, x0 + 137, 174, fill=GRAY, line="#000000", lw=.9)
        box(x0, 66, x0 + 137, 84, [[R(name, bold=True, size=8)]], fill=HEAD, line="#000000", lw=.9)
        number(x0 + 68.5, 185, n)
    for a, b in zip(stages, stages[1:]):
        arrow((a[0] + 137, 116), (b[0], 116))

    icon(48, 112, "\U0001F465", size=26)
    txt(48, 150, [[R("Development", bold=True)], [R("team", bold=True)]], ha="center")
    arrow((80, 116), (103, 116))
    arrow((840, 66), (840, 42), (172, 42), (172, 66))
    txt(510, 42, [[R("next iteration: new features, dependency updates", italic=True)]], ha="center",
        va="center").fill = PANEL

    # Code
    icon(122, 106, "\U0001F4C4", size=18)
    txt(140, 93, "Implement features\nand declare\ndependencies")
    box(109, 131, 233, 166, [[R("requirements.txt", font=MONO, size=7)], [R("boto3==1.14.49", font=MONO, size=7)]],
        fill="#FFFFFF", line="#7F7F7F", lw=.75, halign=0, margin=.04)
    # Build & install
    txt(338.5, 90, "pip resolves transitive deps", ha="center")
    box(277, 101, 401, 170, fill="#D9DEE5", line="#7F7F7F", lw=.75, rounding=.05)
    for i, line in enumerate(["boto3 1.14.49", "botocore 1.17.49", "s3transfer 0.3.3"]):
        txt(283, 106 + 11 * i, [[R("⬡ ", font=SYM, size=6.5), R(line, font=MONO, size=7)]])
    box(280, 145, 398, 157, [[R("⬡ ", font=SYM, size=6.5, color=RED),
                              R("urllib3 1.25.11", font=MONO, size=7, bold=True, color=RED)]],
        fill="#FFFFFF", line=RED, lw=1.2, halign=0, margin=.03)
    txt(289, 158, [[R("...", font=MONO, size=7)]])
    # Test & CI/CD
    icon(460, 107, "⚙", size=22)
    txt(480, 93, "Unit/integration\ntests, CI pipeline")
    box(446, 131, 474, 143, [[R("lint", size=7)]], fill="#FFFFFF", line="#000000", lw=.75, margin=0)
    box(482, 131, 510, 143, [[R("test", size=7)]], fill="#FFFFFF", line="#000000", lw=.75, margin=0)
    box(517, 129, 566, 145, [[R("SCA scan", size=7, bold=True)]], fill="#FFFFFF", line="#000000", lw=.9,
        pattern=2, margin=0)
    arrow((474, 137), (482, 137), head=False)
    arrow((510, 137), (517, 137), head=False)
    txt(505.5, 152, [[R("all checks pass", italic=True)]], ha="center")
    # Release & deploy
    icon(640, 105, "☁", size=26)
    icon(690, 105, "\U0001F5C4", size=20)
    txt(672.5, 132, "App v1.0 in production\n(environment unchanged)", ha="center")
    # Operate & maintain
    icon(791, 105, "\U0001F527", size=18)
    txt(812, 93, "Monitor, patch,\nupgrade\ndependencies")
    txt(839.5, 142, [[R("urllib3 1.25.11 → 1.26.5", italic=True)]], ha="center")

    # ---- cross-panel flows
    arrow((162, 336), (268, 336), (268, 198), (651, 198), (651, 176), color=RED, pattern=2, lw=1.0)
    txt(410, 198, [[R("shipped release becomes affected by a new CVE", bold=True, color=RED)]], ha="center",
        va="center").fill = "#FFFFFF"
    arrow((541, 145), (541, 258), pattern=3, lw=1.0)
    txt(546, 246, [[R("runs in CI / on schedule", italic=True)]], va="center")
    arrow((663, 292), (703, 292))
    arrow((930, 236), (930, 152), (908, 152))

    # ---- upstream ecosystem
    icon(38, 275, "\U0001F464", size=22)
    icon(52, 284, "\U0001F50D", size=11)
    icon(86, 272, "\U0001F4E6", size=14)
    txt(103, 264, [[R("urllib3", bold=True), R(" maintainer /")], [R("researcher finds a ReDoS")],
                   [R("in "), R("parse_url()", font=MONO, bold=True, color=RED)]])
    arrow((95, 300), (95, 325))
    number(84, 312, 5)
    txt(100, 312, [[R("Disclosure", bold=True)]], va="center")
    box(20, 325, 162, 420, fill="#FFFFFF", line="#000000", lw=1.0)
    box(20, 325, 162, 342, [[R("CVE-2021-33503", bold=True, color="#FFFFFF", size=8)]], fill="#3A3A3A",
        line="#000000", lw=1.0)
    txt(26, 348, [[R("Package:", bold=True), R(" urllib3 (PyPI)")], [R("CVSS 3.x:", bold=True), R(" 7.5 (High)")],
                  [R("Affected: >=1.25.4, <1.26.5", bold=True, color=RED)], [R("Fixed in:", bold=True), R(" 1.26.5")],
                  [R("+ GHSA / OSV / PyPA advisories", italic=True, color="#404040")]])
    d.shapes[-1].spline = -1.35
    icon(222, 372, "\U0001F6E2", size=24)
    txt(222, 400, [[R("Vulnerability")], [R("databases")], [R("NVD, GitHub, OSV", size=6.5, color="#404040")]],
        ha="center")
    arrow((162, 375), (203, 375))
    arrow((242, 375), (275, 375))
    txt(75, 450, [[R("disclosed after the app was released", italic=True)]], ha="center", va="center")

    # ---- SCA tools
    tools = [(290, 258, "\U0001F40D", "pip-audit", "CLI; audits requirements or\nthe installed environment\n"
              "(PyPA / OSV advisories)"),
             (482, 258, "\U0001F916", "Dependabot", "GitHub repository alerts and\nautomatic upgrade PRs\n"
              "(GitHub Advisory DB)"),
             (290, 332, "\U0001F6E1", "Snyk Open Source", "IDE, CI and continuous\nmonitoring of projects\n"
              "(Snyk vulnerability DB)"),
             (482, 332, "\U0001F4C4", "OWASP Dependency-Check", "Build plugin / CLI;\nCPE matching against\n"
              "NVD records")]
    for x0, y0, glyph, name, body in tools:
        box(x0, y0, x0 + 181, y0 + 67, fill=GRAY, line="#7F7F7F", lw=.75, rounding=.06)
        icon(x0 + 22, y0 + 33, glyph, size=22)
        txt(x0 + 46, y0 + 8, [[R(name, bold=True, size=8)]] + [[R(line)] for line in body.split("\n")])
    box(290, 408, 663, 442, [[R("Common principle:", bold=True), R(" inventory of (package, version) → look up "
                                                                   "advisories")],
                             [R("e.g., urllib3 1.25.11 in affected range [1.25.4, 1.26.5) → "),
                              R("match", bold=True, color=RED)]],
        fill="#FFFFFF", line="#7F7F7F", lw=.75, halign=0, margin=.06)
    number(476, 458, 6)
    txt(490, 458, [[R("Scan & match", bold=True)]], va="center")

    # ---- alert & triage
    box(703, 250, 928, 328, fill="#FFFFFF", line=RED, lw=1.5, rounding=.06)
    icon(720, 265, "⚠", size=16, color=RED)
    txt(733, 258, [[R("Security alert (High)", bold=True, color=RED, size=8.5)]])
    txt(712, 276, [[R("urllib3 1.25.11", font=MONO, bold=True, color=RED), R(" is vulnerable")],
                   [R("CVE-2021-33503 · via boto3 → botocore")], [R("Fix: upgrade to >=1.26.5")],
                   [R("component-level finding", italic=True, color="#404040")]])
    arrow((815, 328), (815, 352))
    icon(725, 392, "\U0001F464", size=26)
    txt(725, 418, [[R("Developer", bold=True)]], ha="center")
    box(760, 352, 925, 435, fill="#FFFFFF", line="#000000", lw=.9, pattern=2)
    icon(776, 368, "?", size=12, color="#FFFFFF")
    box(768, 360, 784, 376, [[R("?", bold=True, color="#FFFFFF", size=9)]], fill="#3A3A3A", line="#3A3A3A",
        margin=0).kind = "ellipse"
    d.shapes.pop(-2)
    txt(789, 358, [[R("Does our code actually call")],
                   [R("urllib3.util.url.parse_url()", font=MONO, bold=True, color=RED), R("?")]])
    txt(768, 386, [[R("Urgent patch, or a false alarm?")]])
    txt(768, 402, [[R("Not answered by the alert;", bold=True)], [R("manual triage required", bold=True)]])
    return d


# ======================================================================== main
def main():
    import matplotlib
    matplotlib.use("Agg")
    sdlc().save(OUT / "sdlc-motivation.vsdx")
    g = runpy.run_path(str(HERE / "research_framework_landscape.py"))
    from_matplotlib(g["figure"], g["ax"]).save(OUT / "research-framework-landscape.vsdx")
    g = runpy.run_path(str(HERE / "fvra_transform.py"))
    from_matplotlib(g["c"].figure, g["c"].ax).save(OUT / "fvra-transform.vsdx")


if __name__ == "__main__":
    main()

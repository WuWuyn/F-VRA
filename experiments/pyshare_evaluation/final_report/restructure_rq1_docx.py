"""Reorder the RQ1 part of ver_2 into 1.1 / 1.2 / 1.3, add the missing tables and figures, renumber captions."""
import copy
import re
import sys

import docx
from docx.oxml.ns import qn
from docx.shared import Emu

sys.stdout.reconfigure(encoding="utf-8")
SRC, OUT = sys.argv[1], sys.argv[2]
FIG = "C:/Users/lwh4i/Documents/repository/F-VRA/experiments/pyshare_evaluation/final_report/figures/results/"
d = docx.Document(SRC)
body = d.element.body
K = list(body)


def text(e):
    return "".join(t.text or "" for t in e.iter(qn("w:t")))


# sanity: the indices this script relies on
assert text(K[447]).startswith("RQ1: Function-Level"), text(K[447])
assert text(K[449]).startswith("1.1.") and text(K[451]).startswith("1.2.") and text(K[453]).startswith("1.3.")
assert text(K[509]).startswith("2. RQ2")
assert K[470].tag == qn("w:tbl") and K[461].tag == qn("w:tbl")


def replace(e, old, new):
    """Replace text inside one paragraph; keeps run formatting when the old text lies in one run."""
    ts = list(e.iter(qn("w:t")))
    for t in ts:
        if t.text and old in t.text:
            t.text = t.text.replace(old, new, 1)
            return
    full = "".join(t.text or "" for t in ts)
    assert old in full, (old, full[:120])
    ts[0].text = full.replace(old, new, 1)
    for t in ts[1:]:
        t.text = ""


def strip_bookmarks(e):
    for tag in ("w:bookmarkStart", "w:bookmarkEnd"):
        for b in list(e.iter(qn(tag))):
            b.getparent().remove(b)


def para(s, template=K[462]):
    p = copy.deepcopy(template)
    runs = [c for c in p if c.tag != qn("w:pPr")]
    rpr = copy.deepcopy(runs[0].find(qn("w:rPr")))
    for c in runs:
        p.remove(c)
    r = p.makeelement(qn("w:r"), {})
    if rpr is not None:
        r.append(rpr)
    t = r.makeelement(qn("w:t"), {})
    t.text = s
    t.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
    r.append(t)
    p.append(r)
    return p


def caption(kind, s):
    p = copy.deepcopy(K[460] if kind == "Table" else K[457])
    strip_bookmarks(p)
    children = list(p)
    end = max(i for i, c in enumerate(children) if c.find(qn("w:fldChar")) is not None
              and c.find(qn("w:fldChar")).get(qn("w:fldCharType")) == "end")
    for c in children[end + 1:]:
        p.remove(c)
    r = p.makeelement(qn("w:r"), {})
    t = r.makeelement(qn("w:t"), {})
    t.text = ". " + s
    t.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
    r.append(t)
    p.append(r)
    return p


TBL = K[470]
TOTAL = sum(int(g.get(qn("w:w"))) for g in TBL.find(qn("w:tblGrid")))


def table(header, rows, first=None):
    t = copy.deepcopy(TBL)
    for tr in t.findall(qn("w:tr")):
        t.remove(tr)
    grid = t.find(qn("w:tblGrid"))
    for g in list(grid):
        grid.remove(g)
    n = len(header)
    # width by content: the longest header word must fit on one line, cells may wrap only in column 1
    need = [max(round(max(len(w) for w in str(h).split()) * 1.25) + 3, max(len(str(r[j])) for r in rows) + 4, 7) for j, h in enumerate(header)]
    need[0] = max(round(max(len(w) for w in header[0].split()) * 1.25) + 4, min(max(len(r[0]) for r in rows) + 2, 26))
    widths = [round(TOTAL * x / sum(need)) for x in need]
    for w in widths:
        g = grid.makeelement(qn("w:gridCol"), {qn("w:w"): str(w)})
        grid.append(g)
    head_tr = TBL.findall(qn("w:tr"))[0]
    body_tr = TBL.findall(qn("w:tr"))[1]
    for row, tmpl_tr, bold in [(header, head_tr, True)] + [(r, body_tr, False) for r in rows]:
        tr = copy.deepcopy(tmpl_tr)
        cells = tr.findall(qn("w:tc"))
        for c in cells:
            tr.remove(c)
        for j, value in enumerate(row):
            c = copy.deepcopy(cells[0 if j == 0 else 1])
            c.find(qn("w:tcPr")).find(qn("w:tcW")).set(qn("w:w"), str(widths[j]))
            if j == 0:
                ppr = c.find(qn("w:p")).find(qn("w:pPr"))
                jc = ppr.find(qn("w:jc"))
                if jc is None:
                    jc = ppr.makeelement(qn("w:jc"), {})
                    ind = ppr.find(qn("w:ind"))
                    (ind.addnext if ind is not None else ppr.append)(jc)
                jc.set(qn("w:val"), "left")
            ts = list(c.iter(qn("w:t")))
            ts[0].text = value
            for extra in ts[1:]:
                extra.text = ""
            tr.append(c)
        t.append(tr)
    return t


def picture(path):
    p = d.add_paragraph()
    p.add_run().add_picture(path, width=Emu(5746750))
    e = p._p
    body.remove(e)
    ppr = K[467].find(qn("w:pPr"))
    if ppr is not None:
        e.insert(0, copy.deepcopy(ppr))
    return e


# ---------------------------------------------------------------- text fixes in existing paragraphs
replace(K[459], "Table 1 and Fig. 6 compare", "Table 9 and Fig. 26 compare")
replace(K[464], "Fig. 6 shows the same contrast", "Fig. 26 shows the same contrast")
replace(K[466], "(Section 1.4)", "(Section 1.3)")
replace(K[487], "Fig. 9(a)", "Fig. 27(a)")
replace(K[490], "Table 7 and Fig. 10 apply", "Table 11 and Fig. 28 apply")
replace(K[490], "Fig. 8 follows", "Fig. 29 follows")
replace(K[495], "in Table 4,", "in Table 16,")
replace(K[496], "Table 10 and Fig. 13 give the CPU time per application",
        "Table 12 and Fig. 31 give the elapsed (wall-clock) time per application")
replace(K[497], "CPU seconds per application", "Elapsed seconds per application.")
replace(K[499], "(Fig. 13)", "(Fig. 31)")
replace(K[499], "0.61 CPU hours", "0.61 hours")
replace(K[502], "CPU time per application", "Elapsed time per application.")
replace(K[503], "however many applications use it.. The share",
        "however many applications use it. Table 13 counts how often a release use is served from the store, that is, "
        "how often an application needs a release whose facts an earlier application already required. In the "
        "evaluation, a release is a wheel archive identified by its SHA-256 digest; in the simulation, it is a pair of "
        "distribution and version read from a lock file. F-VRA keys its store by the content of each import package, "
        "which can only merge more releases than either count, so both counts are lower bounds on reuse. The share")
replace(K[504], "(Fig. 14)", "(Fig. 32)")
replace(K[507], "Packages loaded and CPU seconds are medians", "Packages loaded and elapsed seconds are medians")
replace(K[507], "discussed in Section 1.4", "discussed in Section 1.3")
if text(K[507]).rstrip().endswith("to recall"):
    replace(K[507], "the main obstacle to recall", "the main obstacle to recall.")
replace(K[508], "1.4 CPU seconds", "1.4 seconds")
replace(K[508], "adds less than one point of F1.",
        "adds less than one point of F1. Reusing facts instead of precomputed package call graphs also keeps "
        "precision: adding the package graphs (S1) finds 11 more true paths but reports 27 more false ones.")
replace(K[472], "Table 4 and Fig. 7 break recall down", "Table 16 breaks recall down")
replace(K[472], "the table includes two variants, which adds precomputed package call graphs, and N, which resolves "
                "calls by their names only.",
        "the table includes two variants from Table 14: S1, which adds precomputed package call graphs, and N, which "
        "resolves calls by their names and links a dotted call it cannot resolve to the package functions whose "
        "qualified name ends in the same name.")
replace(K[477], "Section 2.3 measures what a wider scope recovers", "Section 1.2 measures what a wider scope recovers")
replace(K[478], "The previous section showed where recall falls; this section looks at the individual queries.",
        "Table 16 shows where recall falls; the following analysis looks at the individual queries.")
replace(K[478], "does not take.", "does not take. To locate this call, T1 was run again on the application with a "
                                  "limit of 400 seconds instead of 120, and the last function of the reference path "
                                  "that it reaches marks the break.")
replace(K[478], "Fig. 8 places", "Fig. 29 places")
replace(K[478], "Fig. 9(b) groups", "Fig. 27(b) groups")
replace(K[482], "(Fig. 9(b)).", "(Fig. 27(b)). We grouped the notes by keywords, such as \u201cmiddleware\u201d or "
                                "\u201cself.app\u201d, \u201cregistry\u201d or \u201csettings\u201d, and \u201cthread\u201d "
                                "or \u201ccallback\u201d, taking the first group whose keywords appear in a note; the "
                                "groups are therefore approximate.")
replace(K[483], "(Fig. 9(c))", "(Fig. 27(c))")

# Table 11 caption: give it the Caption style and drop the page break before it
cap11 = K[492]
ppr = cap11.find(qn("w:pPr"))
ps = ppr.makeelement(qn("w:pStyle"), {qn("w:val"): "Caption"})
ppr.insert(0, ps)
for br in list(cap11.iter(qn("w:br"))) + list(cap11.iter(qn("w:lastRenderedPageBreak"))):
    br.getparent().remove(br)

# ---------------------------------------------------------------- new material
lead = para("This section answers RQ1 in three parts. Section 1.1 compares F-VRA with the SCA tools, the import check "
            "and the call-graph tools, and shows what its call paths add to an SCA alert. Section 1.2 measures the cost "
            "of the analysis and what reusing package facts changes in cost and in precision. Section 1.3 examines "
            "where F-VRA loses a path and where it reports a false one.")

ext_lead = para("Fig. 30 shows how this order appears to a developer. The F-VRA extension lists the dependency "
                "alerts of the application and marks, for each of them, whether a call path to a vulnerable function "
                "was found.")

sum11 = para("In summary, F-VRA detects reachable vulnerable functions with 93.7% precision and 49.6% recall (F1 "
             "64.9), the highest F1 of all tools, and it completes every application. It finds every reachable query "
             "that PyCG or PyFlow finds, and each reported path names the file and line of every call. As a filter on "
             "SCA alerts, it raises precision from 37\u201339% to 94% for every SCA tool, but the alerts without a path "
             "still hold half of the reachable ones, so it is suited to ordering alerts rather than discarding them.")

cap_completion = caption("Table", "Completion of the call-graph analyses on the 358 applications.")

reuse_cap = caption("Table", "Reuse of package facts.")
reuse_tbl = table(["Corpus and scope", "Applications", "Release uses", "Distinct releases",
                   "Uses served from the store", "Releases used by \u2265 2 apps"],
                  [["Evaluation, analysed scope", "358", "1,858", "1,296", "30.2%", "249"],
                   ["Evaluation, whole environment", "358", "33,568", "7,845", "76.6%", "3,365"],
                   ["Locked environments, 350 apps (simulated)", "350", "\u2013", "\u2013", "73.0%", "\u2013"],
                   ["Locked environments, 899 apps (simulated)", "899", "72,739", "13,367", "81.6%", "5,773"]])
reuse_figcap = caption("Figure", "Reuse of package facts over 899 lock files: (a) share of release uses served from "
                                 "the store, (b) cumulative fact-extraction time with and without the store.")

graphs_lead = para("Reuse could also be obtained in another way: by storing a precomputed call graph for each package "
                   "instead of its facts. Section III-2 argued against this, because whether a call inside a package "
                   "happens depends on the values the application supplies. Table 14 and Fig. 33 test this choice "
                   "with linking configurations that differ only in how calls are resolved. The comparison of T1 with "
                   "S1 isolates the design choice: S1 uses the same facts and the same linker as T1, and in addition "
                   "adds the precomputed call edges of each package.")
cfg_cap = caption("Table", "Linking configurations of F-VRA.")
cfg_tbl = table(["Config.", "Value inference", "Package graphs", "Name fallback", "TP", "FP", "Precision", "Recall",
                 "F1"],
                [["S0", "", "\u2713", "", "111", "4", "96.5", "23.1", "37.3"],
                 ["N", "", "\u2713", "tail", "127", "4", "96.9", "26.5", "41.6"],
                 ["S2-5", "", "\u2713", "imported", "200", "42", "82.6", "41.7", "55.4"],
                 ["S4-5", "", "\u2713", "all", "235", "102", "69.7", "49.0", "57.5"],
                 ["S1", "\u2713", "\u2713", "", "249", "43", "85.3", "51.9", "64.5"],
                 ["S3-5", "\u2713", "\u2713", "imported", "266", "63", "80.9", "55.4", "65.8"],
                 ["T1 (F-VRA)", "\u2713", "", "", "238", "16", "93.7", "49.6", "64.9"],
                 ["T3-3", "\u2713", "", "imported", "258", "33", "88.7", "53.7", "66.9"]],
                first=round(TOTAL * 0.16))
cfg_cols = para("The columns describe how each configuration resolves a call. With value inference, a call is "
                "resolved through the values that reach its receiver, callback or parameters. With package graphs, "
                "the precomputed call edges of each package are added. A name fallback links a call that remains open "
                "to every function with the same name, either among the packages the calling module imports "
                "(\u201cimported\u201d) or among all packages (\u201call\u201d), provided that at most as many functions "
                "carry that name as the number after the dash in the configuration's name. N instead links a dotted "
                "call that it cannot resolve to the package functions whose qualified name ends in the same name.")
s1_para = para("Adding the package graphs to T1 changes its answers in one direction only. S1 finds every path that "
               "T1 finds, plus 11 true paths in 10 applications, and it also reports 27 false paths in 11 "
               "applications. Every one of these 38 additional paths uses at least one precomputed edge. Twenty of the "
               "27 false paths go through the same edge: a call inside the Elasticsearch transport that the package "
               "graph resolves to the aiohttp client, through the transport's aiohttp node. The edge is correct for "
               "the package, which makes this call when it is configured to use aiohttp. In these applications, "
               "however, the labels record no path from the application to aiohttp. A precomputed edge holds for "
               "every caller of the package, whereas whether the call happens depends on how the application uses "
               "the package. The two configurations reach almost the same F1 (64.9 and 64.5), but T1 does so with 27 "
               "fewer false positives, 63% fewer than S1, and it is right on 27 of the 38 queries on which the two "
               "disagree.")
cfg_figcap = caption("Figure", "True and false paths reported by each linking configuration.")

scope_lead = para("The 90 reachable paths that leave the analysed slice raise the question of whether F-VRA should "
                  "analyse the whole installed environment instead. Table 15 compares the two scopes for T1 and for "
                  "the two configurations closest to it. In the whole-environment run, the packages of the slice and "
                  "the packages that hold an entry point keep their exact installed versions, while the releases of "
                  "every other package that share a major and minor version (X.Y.*) are analysed as one build. The "
                  "release counts of the whole environment in Table 13 use the same builds.")
scope_cap = caption("Table", "Analysed slice against the whole installed environment.")
scope_tbl = table(["Config.", "Scope", "TP", "FP", "No answer", "F1", "Out-of-slice paths found", "Packages loaded",
                   "Seconds"],
                  [["T1", "slice", "238", "16", "0", "64.9", "4", "2", "0.25"],
                   ["T1", "whole environment", "244", "21", "17", "65.5", "12", "30", "2.27"],
                   ["S1", "slice", "249", "43", "0", "64.5", "5", "2", "0.27"],
                   ["S1", "whole environment", "252", "48", "38", "64.6", "11", "32", "3.16"],
                   ["T3-3", "slice", "258", "33", "0", "66.9", "6", "2", "0.24"],
                   ["T3-3", "whole environment", "261", "28", "40", "67.9", "11", "34", "2.59"]],
                  first=round(TOTAL * 0.12))

abl_lead = para("The breaks above show where paths are lost; an ablation shows which mechanisms keep the other paths "
                "connected. Table 17 and Fig. 34 remove one mechanism of T1 at a time, to measure how much each "
                "contributes.")
abl_cap = caption("Table", "Ablation of T1.")
abl_tbl = table(["Mechanism removed", "TP", "FP", "F1", "\u0394F1"],
                [["Value inference (link by names only)", "83", "1", "29.4", "+35.4"],
                 ["Callbacks and decorator wrappers", "187", "9", "55.3", "+9.5"],
                 ["Binding arguments to parameters", "191", "4", "56.6", "+8.3"],
                 ["Argument values across package boundaries", "214", "16", "60.3", "+4.6"],
                 ["Framework rules", "226", "16", "62.6", "+2.2"],
                 ["Declared parameter types", "236", "9", "65.1", "\u22120.3"],
                 ["Added: context sensitivity (C1)", "238", "16", "64.9", "0.0"]],
                first=round(TOTAL * 0.40))
abl_p1 = para("\u0394F1 is the F1 of T1 minus that of the variant, in points. Inferring the values that reach a call is "
              "what finds most paths: without it, T1 keeps a third of its true positives (83 of 238) and loses 35.4 "
              "points of F1. The next three mechanisms each add between 4.6 and 9.5 points. Following functions "
              "passed as arguments and through decorators adds 51 paths, and binding arguments to parameters adds 47; "
              "each also adds a few false positives. Letting argument values cross package boundaries adds 24 paths "
              "without any false positive. None of these 24 paths is found by a configuration that links calls by "
              "name alone, which supports the decision to resolve calls inside packages with the values the "
              "application provides. The framework rules add 12 paths, again without a false positive.")
abl_p2 = para("Two mechanisms make no difference. Declared parameter types add two paths and seven false positives, "
              "so F1 barely changes (\u22120.3 points). Making the analysis context-sensitive, with up to 16 contexts "
              "per function (C1), changes no answer at all. Merging the values that reach a parameter from all "
              "callers thus costs no accuracy on this dataset, and the cheaper context-insensitive analysis suffices.")
abl_figcap = caption("Figure", "F1 lost when one mechanism of T1 is removed.")

fp_cfg1 = para("The other configurations in Table 14 show which resolution mechanisms create false paths, and they can "
               "be read along two axes (Fig. 33). Along the first axis, value inference adds mostly true paths. "
               "Starting from S0, which links calls by name and uses the package graphs, S1 adds value inference and "
               "gains 138 true paths for 39 false ones, about one false path for every 3.5 true ones. Along the "
               "second axis, the name fallback trades precision for recall, and the trade grows with the packages the "
               "guess may draw from. From S0, the fallback among imported packages (S2-5) gains 89 true paths for 38 "
               "false ones; the fallback among all packages (S4-5) gains 124 true paths for 98 false ones, almost one "
               "false path for each true one. The tail rule of N is the most cautious variant: it adds 16 true paths "
               "and no false one, but it leaves N far below the configurations with value inference.")
fp_cfg2 = para("On top of value inference, the name fallback adds about one false path for each true one: from T1 to "
               "T3-3, 20 true and 17 false paths; from S1 to S3-5, 17 true and 20 false paths. T3-3 reaches the "
               "highest F1 of all configurations (66.9), two points above T1, but it doubles the false positives. We "
               "keep T1 as the main configuration because it has the lowest false-positive rate among the "
               "configurations with value inference (2.0% of the unreachable queries), so that a reported path can be "
               "trusted.")
sum13 = para("In summary, paths break mainly where the analysed scope ends and where a framework or the runtime makes "
             "a call on the application's behalf, notably ASGI middleware chains, registries and callbacks run by "
             "threads or event loops. Inferring the values that reach a call keeps most of the other paths connected, "
             "and context sensitivity adds nothing. False paths come mainly from branch conditions that F-VRA does not "
             "evaluate; precomputed package graphs and name-based guessing would add further false paths at a rate "
             "close to one per true path gained.")

# Fig. 31: the stored image still says CPU seconds; use the redrawn r7-cost.png (elapsed seconds)
blip = next(K[501].iter(qn("a:blip")))
part = d.part.related_parts[blip.get(qn("r:embed"))]
part._blob = open(FIG + "r7-cost.png", "rb").read()
from PIL import Image
w, h = Image.open(FIG + "r7-cost.png").size
ext = next(K[501].iter(qn("wp:extent")))
ext.set("cy", str(round(int(ext.get("cx")) * h / w)))
for e in K[501].iter(qn("a:ext")):
    e.set("cy", ext.get("cy"))

pic_r4 = picture(FIG + "r4-sca-triage.png")
cap_r4 = caption("Figure", "SCA alerts kept and filtered by F-VRA, for each SCA tool.")
pic_r11 = picture(FIG + "r11-config-composition.png")
pic_r5 = picture(FIG + "r5-ablation.png")

# ---------------------------------------------------------------- new order of the RQ1 block
order = [
    K[447], lead,
    K[449],
    K[459], K[460], K[461], K[462], K[463], K[464], K[467], K[468], K[465], K[466],
    K[469], cap_completion, K[470], K[471],
    K[487], K[485], K[486], K[488], K[489],
    K[490], K[492], K[493], pic_r4, cap_r4, K[479], K[480], K[494], K[495],
    ext_lead, K[456], K[457],
    sum11,
    K[451],
    K[496], K[497], K[498], K[499], K[500], K[501], K[502],
    K[503], reuse_cap, reuse_tbl, K[504], K[506], reuse_figcap,
    graphs_lead, cfg_cap, cfg_tbl, cfg_cols, s1_para, pic_r11, cfg_figcap,
    scope_lead, scope_cap, scope_tbl, K[507],
    K[508],
    K[453],
    K[472], K[473], K[474], K[475], K[476], K[477],
    K[478], K[481], K[482],
    abl_lead, abl_cap, abl_tbl, abl_p1, abl_p2, pic_r5, abl_figcap,
    K[483], fp_cfg1, fp_cfg2,
    sum13,
]
old = K[447:509]
used = {id(e) for e in order}
dropped = [i for i, e in zip(range(447, 509), old) if id(e) not in used]
print("dropped", dropped, [text(K[i])[:30] for i in dropped])
anchor = K[509]
for e in old:
    body.remove(e)
for e in order:
    anchor.addprevious(e)

# ---------------------------------------------------------------- renumber the cached SEQ values
count = {}
for p in body.iter(qn("w:p")):
    runs = list(p.iter(qn("w:r")))
    i = 0
    while i < len(runs):
        it = runs[i].find(qn("w:instrText"))
        m = re.match(r"\s*SEQ (\w+)", it.text or "") if it is not None else None
        if m:
            kind = m.group(1)
            count[kind] = count.get(kind, 0) + 1
            j = i + 1
            while runs[j].find(qn("w:fldChar")) is None or runs[j].find(qn("w:fldChar")).get(qn("w:fldCharType")) != "separate":
                j += 1
            j += 1
            first = True
            while not (runs[j].find(qn("w:fldChar")) is not None and runs[j].find(qn("w:fldChar")).get(qn("w:fldCharType")) == "end"):
                for t in runs[j].findall(qn("w:t")):
                    t.text = str(count[kind]) if first else ""
                    first = False
                j += 1
            i = j
        i += 1
print("captions", count)
d.save(OUT)

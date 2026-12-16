"""Draft of Chapters VI and VII (v15) as a separate Word file, in the styles of the report.

  <python with python-docx> build_chapters.py <Report7_FinalReport_version_2.docx> <output.docx>

The report is only read: its styles and page setup are kept, its content is removed from the copy.
"""
from pathlib import Path
import sys

import docx
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt

HERE = Path(__file__).resolve().parent
document = docx.Document(sys.argv[1])
body = document.element.body
for element in list(body):
    if element.tag != qn("w:sectPr"):
        body.remove(element)
for key, rel in list(document.part.rels.items()):  # the report's own pictures and embedded files are not needed
    if "comments" in rel.reltype or rel.reltype.endswith(("/image", "/hyperlink", "/diagramData", "/diagramLayout", "/diagramQuickStyle", "/diagramColors", "/chart", "/package", "/oleObject", "/diagramDrawing")):
        del document.part.rels[key]
document.core_properties.title = "Chapters VI and VII draft"
document.core_properties.author = ""
document.core_properties.last_modified_by = ""
document.core_properties.comments = ""


def heading(text, level):
    paragraph = document.add_paragraph(text, style=f"Heading {level}")
    paragraph.paragraph_format.keep_with_next = True


def text(content):
    paragraph = document.add_paragraph(style="Body Text")
    paragraph.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    paragraph.paragraph_format.space_after = Pt(6)
    paragraph.paragraph_format.line_spacing = 1.15
    paragraph.paragraph_format.widow_control = True
    for i, part in enumerate(content.split("**")):
        paragraph.add_run(part).bold = True if i % 2 else None


def caption(content, above):
    paragraph = document.add_paragraph(content, style="Caption")
    paragraph.alignment = WD_ALIGN_PARAGRAPH.LEFT
    paragraph.paragraph_format.keep_with_next = above
    paragraph.paragraph_format.first_line_indent = Pt(0)


def note(content):
    paragraph = document.add_paragraph(style="Normal")
    paragraph.alignment = WD_ALIGN_PARAGRAPH.LEFT
    paragraph.paragraph_format.space_before, paragraph.paragraph_format.space_after = Pt(3), Pt(10)
    paragraph.paragraph_format.line_spacing = 1
    paragraph.paragraph_format.first_line_indent = Pt(0)
    paragraph.add_run(content).font.size = Pt(10)


def border(element, **sides):
    box = OxmlElement("w:tcBorders")
    for side in ("top", "bottom"):
        if side in sides:
            line = OxmlElement(f"w:{side}")
            for key, value in (("val", "single"), ("sz", str(sides[side])), ("space", "0"), ("color", "404040")):
                line.set(qn(f"w:{key}"), value)
            box.append(line)
    element.get_or_add_tcPr().append(box)


def table(rows, widths, left=1, bold=(), rules=(), size=10):
    grid = document.add_table(rows=len(rows), cols=len(widths))
    grid.alignment, grid.autofit = WD_TABLE_ALIGNMENT.CENTER, False
    for i, row in enumerate(rows):
        line = grid.rows[i]
        prop = line._tr.get_or_add_trPr()
        prop.append(OxmlElement("w:cantSplit"))
        if i == 0:
            prop.append(OxmlElement("w:tblHeader"))
        for j, value in enumerate(row):
            cell = line.cells[j]
            cell.width = Inches(widths[j])
            paragraph = cell.paragraphs[0]
            paragraph.style = document.styles["Normal"]
            paragraph.alignment = WD_ALIGN_PARAGRAPH.LEFT if j < left else WD_ALIGN_PARAGRAPH.RIGHT
            paragraph.paragraph_format.space_before = paragraph.paragraph_format.space_after = Pt(2.5)
            paragraph.paragraph_format.first_line_indent = Pt(0)
            paragraph.paragraph_format.line_spacing = 1
            paragraph.paragraph_format.keep_with_next = True
            run = paragraph.add_run(str(value))
            run.font.size, run.bold = Pt(size), i == 0 or i in bold
            sides = {}
            if i == 0:
                sides = {"top": 8, "bottom": 4}
            elif i == len(rows) - 1:
                sides = {"bottom": 8}
            elif i in rules:
                sides = {"bottom": 4}
            if sides:
                border(cell._tc, **sides)


def figure(name, title, alt, width=6.2):
    paragraph = document.add_paragraph(style="Normal")
    paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
    paragraph.paragraph_format.keep_with_next = True
    paragraph.paragraph_format.first_line_indent = Pt(0)
    paragraph.paragraph_format.line_spacing = 1
    shape = paragraph.add_run().add_picture(str(HERE / f"figures/{name}.png"), width=Inches(width))
    shape._inline.docPr.set("descr", alt)
    caption(title, False)




import json as _json

SHARE = _json.loads((HERE / "data/sharing.json").read_text(encoding="utf-8"))
ALL, CUT = SHARE["all installed"], SHARE["slice"]


def hours(value):
    return f"{value:.2f}" if value < 10 else f"{value:.1f}"


def seconds(value):
    return f"{value:,.1f}" if value < 100 else f"{value:,.0f}"


def saved(part, whole):
    return f"{100 * (1 - part / whole):.0f}%"


# ---------------------------------------------------------------- Chapter VI
heading("VI. Experimental Results and Analysis", 1)
text("This chapter reports the results of the experiments designed in Section V.5. Section 1 presents the measurements: the "
     "detection of reachable vulnerable functions (RQ1), its use for refining SCA alerts, the cost of the analysis and the effect of "
     "sharing package analyses between applications, the localization of vulnerable functions and the effect of target choice (RQ2). "
     "Section 2 analyses why these results arise, with emphasis on the errors of F-VRA. F-VRA denotes its main configuration "
     "throughout. Confidence intervals (95%) are obtained by bootstrap resampling of applications for reachability and of packages "
     "for localization, because queries of the same application or package are not independent.")

heading("1. Presentation of Results", 2)
heading("1.1. Evaluation workload", 3)
text("The reachability experiments use 1,240 project–CVE queries from 350 Python applications, covering 286 CVEs in 100 affected "
     "packages (Table 10). Three queries have no determinate label, so 1,237 queries are scored, of which 341 are reachable and 896 "
     "unreachable. The workload is unbalanced in two respects. First, reachable cases are concentrated in direct dependencies: 35.1% of "
     "the determinate direct queries are reachable, against 4.9% of the transitive ones. Second, the number of queries per application "
     "is skewed, with a median of two and a maximum of 33, which is why intervals are computed by resampling applications.")
caption("Table 10. Composition of the reachability workload.", True)
table([["Dependency", "Queries", "Applications", "CVEs", "Reachable", "Unreachable", "Undetermined"],
       ["Direct", "933", "300", "276", "326", "604", "3"],
       ["Transitive", "307", "75", "88", "15", "292", "0"],
       ["All", "1,240", "350", "286", "341", "896", "3"]],
      [1.05, .75, 1.0, .65, .9, .95, 1.1], bold=(3,), rules=(2,))
note("An application or a CVE can occur in both rows, so the first two rows do not sum to the third in those columns.")

heading("1.2. Detection of reachable vulnerable functions (RQ1)", 3)
text("Table 11 reports the outcome of every approach on the 1,237 scored queries, separating wrong answers from queries for which a "
     "tool produced no answer because it failed or exceeded its resource limits. F-VRA detects 213 of the 341 reachable cases and "
     "reports a path for 16 of the 896 unreachable ones, which gives a precision of 93.0% [88.0, 96.9], a recall of 62.5% [53.6, 71.0] "
     "and an F1 of 74.7 [67.1, 81.0]. It answers 1,236 of the 1,237 queries; the remaining query belongs to the one application whose "
     "linking exceeded the time limit.")
caption("Table 11. Reachability results on 1,237 scored queries.", True)
table([["Approach", "Apps done", "TP", "FN", "NA+", "TN", "FP", "NA−", "Precision", "Recall", "F1 [95% CI]"],
       ["SCA alert, any scanner", "350", "338", "3", "0", "3", "893", "0", "27.5", "99.1", "43.0 [35.9, 49.5]"],
       ["Package imported", "350", "290", "51", "0", "506", "390", "0", "42.6", "85.0", "56.8 [50.3, 62.0]"],
       ["PyCG", "125", "34", "31", "276", "149", "0", "747", "100.0", "10.0", "18.1 [9.3, 27.8]"],
       ["PyFlow", "341", "93", "202", "46", "827", "0", "69", "100.0", "27.3", "42.9 [33.9, 52.2]"],
       ["Semgrep reachability", "–", "47", "173", "121", "595", "16", "285", "74.6", "13.8", "23.3 [15.8, 31.7]"],
       ["F-VRA, name matching", "350", "127", "214", "0", "895", "1", "0", "99.2", "37.2", "54.2 [47.0, 61.8]"],
       ["F-VRA", "349", "213", "127", "1", "880", "16", "0", "93.0", "62.5", "74.7 [67.1, 81.0]"]],
      [1.55, .45, .38, .38, .38, .38, .38, .38, .62, .52, 1.05], bold=(7,), rules=(2, 5), size=8.5)
note("NA+ and NA− are reachable and unreachable queries without an answer; in recall and F1 an unanswered reachable query counts as "
     "missed. Semgrep answers only CVEs for which a reachability rule exists. Precision and recall are percentages.")
text("Figure 18 shows the same outcomes as shares of the reachable and the unreachable queries and makes the two characteristic "
     "failure modes visible. Dependency-level signals almost never miss a reachable case but raise an alert for every unreachable "
     "one (SCA) or for 44% of them (import check). The call-graph baselines show the opposite profile: they report no false path, but "
     "PyFlow misses 59% of the reachable cases and leaves 13% unanswered, and PyCG leaves 81% of them unanswered. The name-matching "
     "variant of F-VRA, which links packages only through resolved names, is equally conservative and detects 37% of the reachable "
     "cases. F-VRA is the only approach that combines a low rate of false paths (1.8% of the unreachable queries) with a detection "
     "rate above 60%.")
figure("1-outcomes", "Figure 18. Outcome of each approach on reachable and unreachable queries.",
       "Two panels of 100% stacked horizontal bars giving the share of correct, wrong and unanswered queries for seven approaches.")
text("Table 12 compares each approach with F-VRA on the same queries. F-VRA is significantly better than every external baseline and "
     "than its own name-matching variant; the intervals of the F1 difference exclude zero in all five cases. The paired counts explain "
     "the margin: against PyFlow, 186 queries are answered correctly only by F-VRA and 13 only by PyFlow. Because unanswered queries "
     "penalise PyCG and PyFlow, the last two columns repeat the comparison on the applications each baseline completed. On the 341 "
     "applications completed by PyFlow, F-VRA still exceeds it by 26.1 points [18.2, 33.5]; on the 125 completed by PyCG, by 14.2 points "
     "[6.9, 24.3]. These 125 applications are easier than average, as F-VRA reaches an F1 of 82.9 on them, so the F1 of 68.7 of PyCG "
     "should not be compared with the overall F1 of F-VRA. In contrast, three other typed variants of F-VRA (S1, S3-5 and T3-3) cannot "
     "be distinguished from the main configuration, since all three intervals contain zero.")
caption("Table 12. Paired comparison with F-VRA.", True)
table([["Compared approach", "F1 gain of F-VRA [95% CI]", "Only F-VRA correct", "Only other correct", "McNemar p", "F1 on completed apps (other / F-VRA)"],
       ["Package imported", "17.9 [9.4, 26.9]", "414", "117", "<0.001", "–"],
       ["PyCG", "56.6 [45.2, 66.8]", "910", "0", "<0.001", "68.7 / 82.9 (125 apps)"],
       ["PyFlow", "31.9 [21.5, 42.1]", "186", "13", "<0.001", "47.9 / 74.0 (341 apps)"],
       ["Semgrep reachability", "51.5 [41.5, 61.3]", "478", "27", "<0.001", "–"],
       ["F-VRA, name matching", "20.6 [11.9, 28.0]", "94", "23", "<0.001", "–"],
       ["F-VRA variant S1", "1.5 [−1.5, 5.4]", "27", "9", "0.004", "–"],
       ["F-VRA variant S3-5", "1.2 [−2.8, 6.0]", "54", "22", "<0.001", "–"],
       ["F-VRA variant T3-3", "−1.0 [−3.8, 1.6]", "24", "15", "0.20", "–"]],
      [1.55, 1.3, .75, .75, .7, 1.35], rules=(5,), size=9)
note("Paired counts cover all 1,237 queries, both classes; an unanswered query is not correct. McNemar's test treats queries as "
     "independent and therefore understates p for queries clustered in applications.")
text("The approaches are also complementary only to a limited extent. Figure 19 assigns each reachable case to the set of tools that "
     "detect it. F-VRA detects every reachable case detected by PyFlow or PyCG, so these baselines add nothing to it; Semgrep adds 11 "
     "cases (3.2%) through its hand-written rules. More than a third of the reachable cases (117, 34.3%) are detected by no tool, which "
     "bounds what combining the current analyses could achieve.")
figure("1b-overlap", "Figure 19. Reachable cases by the set of tools that detect them.",
       "Donut chart of the 341 reachable queries by the combination of tools that detect them.", width=5.2)
note("PyCG is omitted because it detects only one case not detected by PyFlow, and that case is also detected by F-VRA.")
text("Table 13 breaks the results of F-VRA down by query group. Precision is high for direct dependencies (96.2%) but drops to 60.0% "
     "for transitive ones, where 8 of the 16 false paths occur, while the 15 reachable transitive cases are detected relatively often "
     "(80.0%). The three packages with the most queries affect the result in different ways: django lowers recall (46.8%), authlib "
     "accounts for a disproportionate share of the misses, and excluding aiohttp lowers F1 because many of its paths are detected. "
     "Excluding each package in turn keeps F1 between 72.8 and 77.1, and excluding all three gives 78.3, so no single package "
     "determines the overall result. Recall nevertheless varies strongly between packages: averaged with equal weight per package it is "
     "49.6%, F-VRA detects every reachable case of 19 of the 54 packages with reachable cases and none of 21.")
caption("Table 13. Results of F-VRA by query group.", True)
table([["Query group", "Reachable", "Unreachable", "TP", "FP", "Precision [95% CI]", "Recall [95% CI]", "F1 [95% CI]"],
       ["All queries", "341", "896", "213", "16", "93.0 [88, 97]", "62.5 [54, 71]", "74.7 [67, 81]"],
       ["Direct dependency", "326", "604", "201", "8", "96.2 [93, 99]", "61.7 [52, 71]", "75.1 [67, 82]"],
       ["Transitive dependency", "15", "292", "12", "8", "60.0 [33, 89]", "80.0 [61, 100]", "68.6 [44, 87]"],
       ["Package django", "62", "52", "29", "0", "100.0 [100, 100]", "46.8 [39, 58]", "63.7 [56, 74]"],
       ["All except authlib", "310", "743", "204", "15", "93.2 [88, 97]", "65.8 [57, 75]", "77.1 [70, 84]"],
       ["All except aiohttp", "298", "811", "179", "15", "92.3 [87, 97]", "60.1 [52, 68]", "72.8 [66, 79]"],
       ["All except django", "279", "844", "184", "16", "92.0 [86, 96]", "65.9 [55, 75]", "76.8 [69, 83]"],
       ["All except the three", "205", "606", "141", "14", "91.0 [84, 96]", "68.8 [60, 77]", "78.3 [71, 84]"]],
      [1.45, .65, .75, .4, .4, 1.0, .95, .85], bold=(1,), rules=(1, 4), size=8.5)

heading("1.3. Refinement of SCA alerts", 3)
text("Table 14 lists the alerts of the four SCA scanners. They are nearly identical: OSV-Scanner alone raises every alert of the "
     "union, and requiring all four scanners to agree changes precision only from 27.5% to 27.7%. About 73% of the alerts therefore "
     "concern a vulnerable function that the application does not reach, regardless of the scanner. The near-complete recall of the "
     "scanners follows from the construction of the workload, in which every query contains an affected release, and does not "
     "indicate detection ability.")
caption("Table 14. SCA alerts before and after filtering with F-VRA.", True)
table([["Alert source", "Alerts", "Reachable", "Unreachable", "Precision", "Recall", "F1"],
       ["OSV-Scanner", "1,234", "338", "893", "27.5", "99.1", "43.0"],
       ["pip-audit", "1,195", "336", "857", "28.2", "98.5", "43.8"],
       ["Semgrep Supply Chain, version match", "1,222", "329", "890", "27.0", "96.5", "42.2"],
       ["Snyk Open Source", "1,230", "337", "890", "27.5", "98.8", "43.0"],
       ["Any of the four scanners", "1,234", "338", "893", "27.5", "99.1", "43.0"],
       ["All four scanners", "1,182", "327", "853", "27.7", "95.9", "43.0"],
       ["Any scanner, then F-VRA path", "228", "212", "16", "93.0", "62.2", "74.5"]],
      [2.3, .65, .75, .85, .75, .65, .55], bold=(7,), rules=(6,), size=9)
note("Alert counts include the three queries without a determinate label, which are excluded from the rates.")
text("Figure 20 traces the 1,231 alerts on scored queries through F-VRA. The 228 alerts for which F-VRA finds a path are reachable in "
     "93.0% of cases, so an analyst who reviews this group first encounters a relevant alert more than three times as often as in the "
     "unfiltered list. F-VRA sets aside 877 of the 893 alerts on unreachable functions (98.2%). The refinement is not free: 126 reachable "
     "alerts, 37.3% of those that matter, fall into the group without a path, in which 12.6% of alerts remain reachable. The absence of "
     "a path is therefore a reason to defer an alert, not to close it.")
figure("2-alert-flow", "Figure 20. SCA alerts classified by the F-VRA result and the benchmark label.",
       "Flow diagram from 1,231 SCA alerts through the F-VRA result to the benchmark label.")
note("The group without a path includes one alert for which the analysis stopped at its time limit.")

heading("1.4. Cost and sharing of package analyses", 3)
text("F-VRA separates the work that depends only on a package release from the work that depends on an application. The syntax facts "
     "of each installed release are extracted once and stored under the hash of the release archive; an application is then linked on "
     "demand from its entry points, using these facts together with type inference, and its queries are answered on the linked graph. "
     "Because the facts of a release are identical in every application that installs it, they can be shared without reference to the "
     "calling application. Table 15 quantifies this sharing for the two analysis scopes and compares it with analysing each "
     "application on its own, which is what PyFlow and PyCG do.")
caption("Table 15. Analysis work and time with and without sharing package facts.", True)
table([["", "All installed packages", "Dependency slice"],
       ["Package references (application × release)", f"{ALL['references']:,}", f"{CUT['references']:,}"],
       ["Distinct releases analysed", f"{ALL['distinct']:,}", f"{CUT['distinct']:,}"],
       ["Releases used by two or more applications", f"{ALL['used_by_two_or_more']:,}", f"{CUT['used_by_two_or_more']:,}"],
       ["Package facts, each release once (h)", hours(ALL["hours_packages_once"]), hours(CUT["hours_packages_once"])],
       ["Package facts, once per application (h)", hours(ALL["hours_packages_per_app"]), hours(CUT["hours_packages_per_app"])],
       ["Application facts (h)", hours(ALL["hours_application_facts"]), hours(CUT["hours_application_facts"])],
       ["Linking and querying (h)", hours(ALL["hours_link"]), hours(CUT["hours_link"])],
       ["Total with sharing (h)", hours(ALL["hours_shared"]), hours(CUT["hours_shared"])],
       ["Total without sharing (h)", hours(ALL["hours_alone"]), hours(CUT["hours_alone"])],
       ["One application from scratch, median (s)", seconds(ALL["scratch_median"]), seconds(CUT["scratch_median"])],
       ["One application from scratch, 95th percentile (s)", seconds(ALL["scratch_p95"]), seconds(CUT["scratch_p95"])]],
      [3.4, 1.45, 1.45], bold=(8, 9), rules=(3, 7, 9), size=9)
note(f"350 applications. Times are process times summed over units, not the elapsed time of a parallel run; facts were timed again "
     f"for this table, because the earlier build step also produced package graphs that F-VRA does not read. For comparison, PyFlow "
     f"needs {hours(SHARE['pyflow']['hours'])} h in total (median {seconds(SHARE['pyflow']['median'])} s per application) and PyCG "
     f"{hours(SHARE['pycg']['hours'])} h (median {seconds(SHARE['pycg']['median'])} s), with no work shared between applications.")
text(f"With all installed packages, the 350 applications refer to {ALL['references']:,} package releases, but only {ALL['distinct']:,} "
     f"are distinct, and {ALL['used_by_two_or_more']:,} of them are used by at least two applications. Sharing therefore removes "
     f"{saved(ALL['distinct'], ALL['references'])} of the package analyses and reduces the time spent on package facts from "
     f"{hours(ALL['hours_packages_per_app'])} to {hours(ALL['hours_packages_once'])} hours. The saving in total time is smaller, "
     f"{saved(ALL['hours_shared'], ALL['hours_alone'])}, because extracting facts is inexpensive and the application-specific part, "
     f"linking and querying, cannot be shared: it takes {hours(ALL['hours_link'])} hours for the whole workload, or a median of 1.1 s per "
     f"application. Restricting the scope to the dependency slice reduces the work further, to {CUT['distinct']:,} distinct releases "
     f"and {CUT['hours_packages_once']:.2f} hours of package facts.")
text("Figure 21 shows how the two strategies scale. In the left panel, applications are processed in a random order. Without sharing, "
     "the cumulative cost grows with every application by the full cost of its dependencies; with sharing, an application adds only "
     "the facts of releases not seen before and its own linking, so the two curves diverge as the store fills. The right panel gives "
     "the time for one application when nothing has been analysed before, the least favourable case for F-VRA. A median application "
     f"then takes {seconds(CUT['scratch_median'])} s with the slice and {seconds(ALL['scratch_median'])} s with all installed packages, "
     f"and 95% finish within {seconds(CUT['scratch_p95'])} s and {seconds(ALL['scratch_p95'])} s respectively, against medians of "
     f"{seconds(SHARE['pyflow']['median'])} s for PyFlow and {seconds(SHARE['pycg']['median'])} s for PyCG. Over the whole workload "
     f"F-VRA needs {hours(ALL['hours_shared'])} hours of CPU time with all installed packages, PyFlow {hours(SHARE['pyflow']['hours'])} "
     f"and PyCG {hours(SHARE['pycg']['hours'])}. Most of this difference therefore comes from the decomposition itself, into "
     "inexpensive per-release facts and demand-driven linking, rather than from sharing; sharing adds a saving that grows with the "
     "number of applications that install the same releases.")
figure("5-sharing", "Figure 21. Cumulative analysis time with and without sharing (left) and time per application from scratch (right).",
       "Left: cumulative hours against number of applications for shared and unshared analysis. Right: cumulative distribution of "
       "time per application for F-VRA with two scopes, PyFlow and PyCG.")
note("Left panel for all installed packages, applications in a fixed random order. Right panel on a log scale; the step of PyCG at "
     "ten minutes is its CPU-time limit.")
text(f"Sharing does not change the package information an application receives. The facts of every release and application were "
     f"extracted again from their archives and compared with the stored ones: all {SHARE['facts_same']['package'][1]:,} shared package "
     f"fact files are identical to the freshly computed ones. Six of the {SHARE['facts_same']['app'][1]} application fact files differ; "
     f"these are specific to one application and never shared, and their effect on the results has not been examined. The two scopes "
     f"give the same answer for 1,239 of the 1,240 queries; the exception is one query for which the run with all installed packages "
     f"reached its time limit. The scopes differ for 66 applications (179 queries); the remaining environments had been installed as "
     f"the slice.")
text("The completion rates in Table 11 reflect a second difference between the designs. PyFlow and PyCG analyse an application "
     "together with its dependencies as a single program, so their cost grows with the size of the whole environment and a single "
     "problem in any file affects the whole application. PyCG completed only 125 of the 350 applications: 138 reached the CPU-time "
     "limit, 20 the memory limit and 67 stopped on an internal error. Of the errors, 42 were caused by functions with positional-only "
     "parameters with default values, 16 by a file that is not valid Python 3, 5 by a byte-order mark at the start of a file, 3 by an "
     "internal error and 1 by exceeding the recursion depth; all 67 recur when the analysis is repeated. PyFlow reached its limit on "
     "9 applications. F-VRA extracts facts per file and per release, so an unreadable file is skipped without affecting the rest; "
     "across the 350 applications only one such file occurred, and only one application exceeded the linking limit.")

heading("1.5. Localization of vulnerable functions (RQ2)", 3)
text("Localization is evaluated on the 1,672 advisory–package cases, from 394 packages, completed by all four configurations. These "
     "cases contain 3,120 reference functions, and the median package release offers 2,412 candidate functions (Table 16).")
caption("Table 16. Localization of vulnerable functions on 1,672 cases.", True)
table([["Configuration", "Hit@1", "Hit@5 [95% CI]", "Recall@5", "Full-Set Recall@5", "MRR@20"],
       ["Lexical retrieval", "20.9", "38.5 [34.6, 43.0]", "32.5", "28.1", "0.293"],
       ["Semantic retrieval", "17.6", "37.6 [33.9, 41.5]", "31.2", "26.5", "0.268"],
       ["F-VRA, patch hidden", "43.6", "63.0 [58.6, 67.3]", "53.5", "46.2", "0.520"],
       ["F-VRA, patch present", "54.4", "77.3 [74.2, 80.3]", "67.4", "58.9", "0.644"],
       ["Functions changed by the fix", "–", "90.7 [88.1, 92.8]*", "89.1*", "86.8*", "–"]],
      [1.95, .6, 1.4, .8, 1.0, .75], rules=(4,), size=9)
note("Values other than MRR@20 are percentages. * The last row is the complete, unordered set of functions modified by the fixing "
     "patch (median two per case, more than five in 25% of cases), not a top-five list.")
text("With the vulnerability description alone, F-VRA places a reference function among the top five candidates in 63.0% of cases, "
     "24.5 points [20.5, 28.2] above lexical retrieval. Patch evidence adds a further 14.4 points [11.3, 17.2]. Semantic retrieval does "
     "not improve on lexical retrieval (−0.8 points [−4.4, 2.7]). Figure 22 separates recovering one function from recovering all of "
     "them. The ordering of the configurations is the same in the three panels, but scores decline from Hit to Full-Set Recall, and "
     "the curves are nearly flat beyond ten candidates, so reading a longer list helps little. Cases with many reference functions "
     "explain most of the decline: for the 72 cases with six or more, F-VRA with the patch finds at least one in 80.6% of cases but "
     "cannot, by construction, list all of them within five positions.")
figure("6-rank-curves", "Figure 22. Localization quality as a function of the cut-off K.",
       "Three line charts of Hit, Recall and Full-Set Recall at K from 1 to 20 for four configurations.")
note("The vertical line marks K = 5, the cut-off used in Table 16.")
text("When the fix is available, the set of modified functions is a stronger source of targets than the ranking: it recovers 89.1% of "
     "the reference functions, against 67.4% for the top five candidates. Truncating the ranking to the size of the modified set does "
     "not close the gap (61.9% against 91.5% among cases in which the fix modifies at least one function). Because most reference "
     "functions were identified from fixing patches, this baseline is favoured by construction; the setting with the patch hidden is "
     "the one in which ranking contributes information not already contained in a fix.")

heading("1.6. Effect of target choice on reachability (RQ2)", 3)
text("The second part of RQ2 replaces the reference functions with automatically chosen targets while keeping the application graphs, "
     "entry points and analysis settings unchanged. A ranking is available for 1,203 of the 1,237 scored queries, on which F-VRA with "
     "the reference functions has an F1 of 76.0. Automatic targets reduce F1 by 3.0 to 12.9 points, depending on the source and the "
     "number of targets (Figure 23). A candidate that does not exist in the installed release yields no target; this happens for 24 "
     "to 72 queries per choice, which are counted as missed.")
figure("8-target-choice", "Figure 23. Changes in F-VRA results when targets are chosen automatically.",
       "Diverging bar chart of correct results lost, correct results added and false results added for seven target choices.")
note("1,203 queries from 346 applications. Each choice also removes up to eight false results; these are not drawn.")
text("The number of targets governs a trade-off. With only the first candidate, 47 to 52 correct results are lost. With five "
     "candidates, most of them are recovered, but 81 to 86 false results appear, because a single reachable candidate suffices for a "
     "positive result. The smallest loss among the rankings, 4.2 points [0.8, 7.1], is obtained with three candidates from the ranking "
     "without the patch; the functions modified by the fix lose 3.0 points [0.6, 5.2]. Better localization does not translate directly "
     "into better reachability: although the patch raises Hit@5 by 14.4 points, the two rankings give similar reachability results "
     "with five targets (−1.6 points [−3.8, 0.6]), and with three targets the ranking that saw the patch is slightly worse (−2.8 points "
     "[−5.1, −1.0]).")

heading("2. Analysis of Results", 2)
heading("2.1. Contribution of the components", 3)
text("Table 17 removes one component of F-VRA at a time and reports the result on the evaluation workload and, for comparison, on "
     "the separate development set. Type inference produces most of the result: without it, F-VRA detects 83 instead of 213 reachable "
     "cases and F1 falls by 35.5 points. Propagating values through parameters and following callbacks and decorators add 3.9 and "
     "5.2 points, but they are also the source of almost all false paths: removing either leaves at most one false path. "
     "Framework rules add 2.7 points. These four components help on both sets.")
caption("Table 17. Effect of removing one component of F-VRA.", True)
table([["Configuration", "TP", "FP", "Precision", "Recall", "F1", "F1 loss [95% CI]", "F1, development set"],
       ["F-VRA, complete", "213", "16", "93.0", "62.5", "74.7", "–", "49.2"],
       ["Without type inference (names only)", "83", "0", "100.0", "24.3", "39.2", "35.5 [26.1, 44.8]", "2.5"],
       ["Without values passed as parameters", "187", "0", "100.0", "54.8", "70.8", "3.9 [0.7, 7.0]", "31.2"],
       ["Without callbacks and decorators", "182", "1", "99.5", "53.4", "69.5", "5.2 [0.0, 11.6]", "44.9"],
       ["Without framework rules", "201", "16", "92.6", "58.9", "72.0", "2.7 [0.6, 5.3]", "48.7"],
       ["Without parameters across packages", "209", "8", "96.3", "61.3", "74.9", "−0.2 [−1.7, 1.4]", "49.8"],
       ["Without declared parameter types", "213", "9", "95.9", "62.5", "75.7", "−1.0 [−1.7, −0.3]", "47.8"]],
      [2.25, .4, .4, .65, .55, .45, 1.2, .8], bold=(1,), rules=(1, 5), size=8.5)
note("The development set uses older labels and gives lower absolute scores; it is shown only to check whether a component helps on both "
     "sets. The ablation was performed after the main results were known.")
text("Two design elements show no benefit. Propagating parameter values across package boundaries changes F1 by −0.2 points, and "
     "using declared parameter types lowers it by 1.0 point on the evaluation workload while raising it on the development set, so no "
     "conclusion can be drawn for the latter. Context-aware composition, evaluated as a separate configuration that distinguishes the "
     "analysis of a package by the calling application function, changes no result on the 1,237 queries. It removes 1.5% of the "
     "reachable functions from the graphs (251,871 instead of 255,738), but none of them is a vulnerable target, and it raises total "
     "linking time from 667 to 1,762 seconds. The gain of F-VRA is therefore attributable to recovering calls through inferred types, "
     "callbacks and framework conventions, not to context sensitivity.")

heading("2.2. Error analysis", 3)
text("F-VRA makes two kinds of error: 128 reachable cases without a path (127 answered as unreachable and one unanswered) and 16 "
     "unreachable cases with a path. Since the benchmark records a reference path for every reachable case, each miss can be located "
     "at the first edge of the reference path that F-VRA does not reproduce. Table 18 classifies both kinds of error by their mechanism.")
caption("Table 18. Taxonomy of F-VRA errors.", True)
table([["Error and mechanism", "Typical case", "Queries"],
       ["Missed reachable case", "", "128"],
       ["   Call made by a framework, in package code", "A framework invokes the next function, e.g. request dispatch", "48"],
       ["   Call made by a framework, in application code", "As above, at the boundary of the application", "24"],
       ["   Explicit call not resolved, in package code", "Receiver or callee cannot be typed", "28"],
       ["   Explicit call not resolved, in application code", "As above, in the application", "26"],
       ["   No usable entry point", "–", "2"],
       ["False path", "", "16"],
       ["   Route that exists only under a configuration option", "mcp authentication endpoints", "8"],
       ["   Subclass of a declared type never instantiated", "fastmcp OpenAPI tools, github AppAuth, authlib Flask client", "7"],
       ["   Unexplained", "aiohttp multipart reader", "1"]],
      [3.0, 2.65, .65], left=2, bold=(1, 7), rules=(6,), size=9)
text("Framework-mediated calls are the main source of misses. Of the 128 missed cases, 72 break at a call that the source code does not "
     "contain because a framework makes it, for example when a web server dispatches a request to a handler or a middleware calls the "
     "next layer, and 48 of these lie in package code. The remaining 54 break at a call that is visible in the source but whose target "
     "F-VRA cannot determine, and 2 at the entry point. The most frequent individual patterns are the client object that authlib creates "
     "at run time for each configured login provider (13 cases), handlers stored in a registry and called back later (9), management "
     "commands loaded by name (8), the self.app chain of Starlette middleware (7), wrappers passed as parameters (6), the QuerySet "
     "returned by a Django ModelAdmin (5) and handler classes that werkzeug passes to the standard library (5); the remaining 75 misses "
     "are spread over many smaller patterns.")
text("A concrete case illustrates the most frequent single pattern. An application registers a Google login with the Starlette client "
     "of authlib and calls oauth.google.authorize_access_token. The attribute google does not exist in the source; the registry class "
     "returns it from __getattr__, which builds a StarletteOAuth2App for the registered name at run time. Without a model of this "
     "factory, F-VRA cannot type the receiver, and the path to the vulnerable token-handling function is lost at the first call into "
     "authlib. By "
     "contrast, F-VRA does recover deep paths whose framework steps follow conventions it models. In a Django application, a view "
     "reads request.POST, which F-VRA resolves through the property to WSGIRequest._get_post and then, through the upload handlers "
     "configured in the settings, to MemoryFileUploadHandler.handle_raw_input, the vulnerable function. The witness found by F-VRA "
     "starts at a different view than the reference path but reaches the same target, which is sufficient for the query.")
text("Figure 24 shows that the number of framework steps, rather than the length of the path, determines whether a path is found. "
     "When every call on the reference path is explicit, F-VRA detects 39 of the 48 paths with seven or more functions (81%); when a "
     "framework performs at least one call, it detects 42 of 126 paths of the same lengths (33%). Over all lengths, recall is 86.1% "
     "[76.2, 94.7] without framework steps and falls to 54.2%, 39.6% and 27.0% with one, two and three or more of them. PyFlow, which "
     "has no framework model, shows the same pattern more strongly, from 51.8% to 0%.")
figure("4-path-structure", "Figure 24. Recall of F-VRA by reference path length and number of framework steps.",
       "Heat map of recall by path length and number of framework steps, with the number of cases in each cell.")
note("Each cell gives the recall and the number of detected cases; gray cells contain fewer than ten cases.")
text("The misses are not neutral with respect to risk. Recall is 50.0% for critical and high-severity CVEs and 70.3% for the others, a "
     "difference of 20.3 points [6.7, 32.3], and django and authlib account for 30 of the 66 missed critical or high-severity cases. "
     "A plausible explanation, consistent with the previous observation, is that many severe CVEs in the workload concern "
     "authentication and request handling, which applications reach through framework dispatch.")
text("The false paths have two causes. Seven arise because F-VRA, when a parameter is declared with a base class, also tries up to "
     "eight subclasses available in the environment, including classes that the application never instantiates, such as the OpenAPI "
     "tool class of fastmcp or the AppAuth authentication of the github client. Table 17 confirms the attribution: removing declared "
     "parameter types removes exactly these seven false paths and no correct one on the evaluation workload, whereas on the development "
     "set the same component adds correct paths. The false paths are therefore the price of an approximation whose benefit is not "
     "consistent across the two sets. Eight further cases "
     "concern an authentication endpoint of the mcp package that is created only when the application enables authentication. "
     "F-VRA does not evaluate configuration conditions, and the labelling rule of the benchmark also disregards them, so these cases "
     "are as much a question of the label as of the analysis and are the first candidates for review.")

heading("2.3. Loss of correct functions in the ranking", 3)
text("Localization first retrieves 100 candidates and then reorders them with a language model. Figure 25 shows that reordering has "
     "opposite effects in the two settings. Without the patch, it raises Hit@5 from 41.1% to 63.0%. With the patch, the retrieval order "
     "already places the modified functions first, and reordering lowers Hit@5 from 84.3% to 77.3%, a loss of 7.0 points [4.2, 9.7].")
figure("7-ranking-loss", "Figure 25. Effect of reranking and final position of the first correct function.",
       "Left: slope chart of Hit at 5 before and after reranking. Right: stacked bars of the final position of the first correct function.")
note("The pool contains the 100 candidates passed to the language model.")
text("The right panel identifies the limiting stage. Without the patch, 23% of cases have no reference function among the 100 "
     "candidates, so retrieval rather than ranking bounds performance. With the patch this share is 7%, and the larger loss arises from "
     "the reordering itself, which suggests that functions modified by an available fix should be kept at the head of the list.")

heading("2.4. Sensitivity to the benchmark labels", 3)
text("The labels of the workload were assigned within the analysed scope. A second labelling pass over the complete installed "
     "environment changed 126 of the 896 unreachable labels to reachable and two reachable labels to unreachable. Table 19 scores the "
     "unchanged results of each tool against both label sets. All recalls decrease, because the 126 new reachable cases were found by "
     "extending the review beyond the analysed packages and F-VRA detects only 8 of them. The precision of F-VRA increases, because 8 "
     "of its 16 false paths, the mcp cases discussed above, are reachable under the second labels. The ranking of the tools is "
     "unchanged.")
caption("Table 19. Results of the same tool outputs under two label sets.", True)
table([["Tool", "Labels", "TP", "FP", "FN", "Precision", "Recall", "F1"],
       ["F-VRA", "Analysed scope", "213", "16", "128", "93.0", "62.5", "74.7"],
       ["F-VRA", "Whole environment", "220", "9", "246", "96.1", "47.2", "63.3"],
       ["F-VRA, name matching", "Analysed scope", "127", "1", "214", "99.2", "37.2", "54.2"],
       ["F-VRA, name matching", "Whole environment", "125", "3", "341", "97.7", "26.8", "42.1"],
       ["PyFlow", "Analysed scope", "93", "0", "248", "100.0", "27.3", "42.9"],
       ["PyFlow", "Whole environment", "92", "1", "374", "98.9", "19.7", "32.9"],
       ["Semgrep reachability", "Analysed scope", "47", "16", "294", "74.6", "13.8", "23.3"],
       ["Semgrep reachability", "Whole environment", "57", "6", "409", "90.5", "12.2", "21.6"]],
      [1.6, 1.35, .45, .45, .45, .75, .6, .5], left=2, rules=(2, 4, 6), size=9)
note("FN includes unanswered reachable queries. The tools were run once; only the labels differ.")

# ---------------------------------------------------------------- Chapter VII
heading("VII. Discussion", 1)
heading("1. Discussion of Results", 2)
heading("1.1. Answers to the research questions", 3)
text("The first research question asked how accurately function-level reachability can be determined for known vulnerabilities in "
     "the dependencies of Python applications. On the evaluated workload, F-VRA detects 62.5% of the reachable cases with a precision "
     "of 93.0%, and its F1 exceeds that of every external baseline, also when the comparison is restricted to the applications that the "
     "baselines completed. Its errors are dominated by missed paths through calls made by frameworks rather than by spurious paths.")
text("The second research question asked how well vulnerable functions can be identified and how the choice of targets affects "
     "reachability. Without patch evidence, F-VRA ranks a vulnerable function among the top five candidates in 63.0% of cases, against "
     "38.5% for lexical retrieval; with a patch, the set of modified functions is a stronger source of targets than the ranking. "
     "Replacing the reference functions with automatically chosen targets reduces reachability F1 by 3.0 to 12.9 points, and both too "
     "few and too many targets are harmful.")

heading("1.2. Reachability evidence in alert triage", 3)
text("A dependency alert and a reachability result answer different questions: the first states that an installed release matches an "
     "advisory, the second whether an entry point of the application can call a vulnerable function in the analysed graph. The results "
     "show that the two are complementary. Used as a filter on SCA alerts, F-VRA raises the share of reachable alerts in the group to "
     "be reviewed first from 27.5% to 93.0%, but leaves 37.3% of the reachable alerts outside that group.")
text("For this use, F1 is not the most informative measure, because it weights false and missed results equally and conceals which of "
     "them occurs. Two quantities correspond more directly to the decisions of a security team: the precision of the prioritised "
     "group, which determines how much review effort is spent on irrelevant alerts, and the share of reachable alerts placed outside "
     "it, which determines the exposure deferred to later review. The results favour using reachability to order alerts rather than "
     "to close them. The lower recall for critical and high-severity CVEs strengthens this conclusion, since the cases most in need of "
     "attention are those most likely to pass through framework dispatch; severity and reachability should be combined rather than "
     "one replacing the other.")

heading("1.3. Uncertainty in vulnerable-function identification", 3)
text("Localization quality and reachability quality are related but not equivalent. A higher Hit@5 did not lead to better "
     "reachability results, because additional candidates often include related functions that the application does use, and a "
     "single such candidate turns a negative result into a positive one. A positive result obtained with automatic targets is "
     "therefore not evidence that a reference vulnerable function is reached. Since the labels were established for the reference "
     "functions only, some results counted as false in this comparison may concern functions that a reviewer would also accept.")
text("The strength of the patch baseline qualifies the localization results. Most reference functions were identified from fixing "
     "patches, so any configuration that sees the patch, and above all the set of modified functions, is favoured. The contribution of "
     "ranking is best judged without the patch, which is also the situation of a vulnerability disclosed before a fix. In practice, a "
     "reachability record should state whether its targets come from a reference set or from a ranking and identify the function "
     "actually reached, so that a reviewer can examine the target and the path separately.")

heading("1.4. Sharing, scope and the limits of whole-program analysis", 3)
text("The cost results support the central design decision of F-VRA, which is to separate what can be shared from what cannot. "
     "Syntax facts depend only on the source of a release and the version of the extractor; they are keyed by the hash of the release "
     "archive and are therefore reused only for byte-identical releases, which avoids reusing an analysis whose input has changed. "
     "Everything that depends on the application, namely the entry points, the types inferred from the application code, the "
     "resolution of calls across package boundaries and the resulting paths, is computed again for each application. The "
     "re-extraction check confirms that every shared package fact file is identical to a freshly computed one. Within this boundary, "
     f"sharing removes {saved(ALL['distinct'], ALL['references'])} of the package analyses on a workload of 350 unrelated applications. "
     f"Because facts are inexpensive, this translates into a {saved(ALL['hours_shared'], ALL['hours_alone'])} saving in total time; the "
     "larger gain over whole-program analysis comes from the decomposition itself, and the benefit of sharing grows with the number of "
     "applications that install the same popular releases, as in an organisation that scans many services built on a common stack.")
text("The comparison with PyFlow and PyCG also shows why a whole-program analysis is difficult to apply to real environments. Both "
     "tools must process the application and all of its dependencies as one program, so their cost depends on the size of the "
     "environment, a single unsupported file can stop the analysis of an entire application, and nothing is retained for the next "
     "application. PyCG completed only 36% of the applications, mostly because of time limits and of language features it does not "
     "support, and even on the applications it completed it detects fewer reachable cases than F-VRA. F-VRA avoids these failure modes "
     "by extracting facts per release and per file and by linking only the part of the environment that is reachable from the entry "
     "points, which keeps the application-specific work at about one second.")
text("Restricting the analysis to the dependency slice preserved all but one result while reducing the releases to be analysed by "
     f"{saved(CUT['distinct'], ALL['distinct'])}. The relabelling in Section 2.4, however, shows that some reference paths traverse "
     "packages outside the slice, and F-VRA detects few of them. The choice of scope is therefore a trade-off between cost and the "
     "paths that can be recovered, which this workload, installed mostly as slices, cannot resolve; it is left to an evaluation on "
     "fully installed environments. The ablation does not support context-aware composition as a source of improvement on this "
     "workload, since it changed no result; the gain comes from resolving calls through inferred types, callbacks and framework "
     "conventions, and better models of framework behaviour are the most direct route to higher recall.")

heading("2. Limitations of the Study", 2)
text("The reachability labels and the release-specific vulnerable-function mappings were produced by an agent and checked "
     "programmatically, without human review. Absolute scores should therefore be read as results against the current labels. Their "
     "sensitivity is substantial: labels assigned over the whole environment lower the recall of F-VRA from 62.5% to 47.2%, although the "
     "ranking of the tools is preserved. A human review of a sample, beginning with the eight mcp cases, is needed to estimate the "
     "reliability of the labels.")
text("The main configuration was chosen on a separate development set, but results for about 120 evaluation scopes had been inspected "
     "before it was fixed, and its F1 cannot be distinguished from that of three other typed variants. The ablation, error and severity "
     "analyses were performed after the results were known and serve as explanation rather than as confirmation.")
text("Queries without an answer are counted as missed, which penalises tools that fail or time out, notably PyCG; results on completed "
     "applications are reported to separate the two effects. Times are CPU-process times measured on a machine that also ran other "
     "workloads and indicate relative rather than absolute cost. The planned comparison of reuse configurations (Table 9), Decision "
     "Coverage and closure certificates (Section V.5.1) were not measured on this workload; the evidence on reuse is limited to the "
     "sharing of package facts and the identity of stored and recomputed facts.")
text("The workload covers 350 Python web and backend applications at a fixed historical cutoff, and three packages account for about a "
     "third of the queries. Results may differ for other domains, for packages with other framework conventions and for applications "
     "whose dependencies are installed in full. Finally, F-VRA infers calls statically and only within Python code. Dynamic dispatch, "
     "reflection and run-time configuration may hide valid paths or create infeasible ones, and calls into native extensions are not "
     "followed. A reported path indicates structural reachability, not that the vulnerability can be triggered or exploited, and the "
     "absence of a path does not establish that the function cannot be reached.")

document.save(sys.argv[2])

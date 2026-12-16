"""Draft of Chapter VI as a separate Word file, in the styles of the report.

  <python with python-docx> build_docx.py <Report7_FinalReport_version_2.docx> <output.docx>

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
document.core_properties.title = "Chapter VI draft"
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


def table(rows, widths, left=1, bold=(), rules=()):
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
            run.font.size, run.bold = Pt(10), i == 0 or i in bold
            sides = {}
            if i == 0:
                sides = {"top": 8, "bottom": 4}
            elif i == len(rows) - 1:
                sides = {"bottom": 8}
            elif i in rules:
                sides = {"bottom": 4}
            if sides:
                border(cell._tc, **sides)


def figure(name, title, alt):
    paragraph = document.add_paragraph(style="Normal")
    paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
    paragraph.paragraph_format.keep_with_next = True
    paragraph.paragraph_format.first_line_indent = Pt(0)
    paragraph.paragraph_format.line_spacing = 1
    shape = paragraph.add_run().add_picture(str(HERE / f"figures/{name}.png"), width=Inches(6.2))
    shape._inline.docPr.set("descr", alt)
    caption(title, False)


heading("VI. Experimental Results and Analysis", 1)
text("This chapter reports the measurements defined in Section V.5. Section 1 gives the results for reachability agreement (RQ1), "
     "the refinement of SCA alerts, vulnerable-function localization and target choice (RQ2), and computational cost. Section 2 explains "
     "them: which parts of F-VRA produce its gain, which paths it misses, where correct functions are lost in the ranking, and how far "
     "the findings depend on the reference labels.")

heading("1. Presentation of Results", 2)
heading("1.1. Evaluation population", 3)
text("The reachability evaluation uses 1,240 project–CVE queries from 350 applications and covers 286 CVEs in 100 packages. Three queries "
     "have no determinate label, so 1,237 are scored. Table 10 shows that most reachable cases come from packages the application declares "
     "itself: 35.1% of the determinate direct queries are reachable, against 4.9% of the transitive ones.")
caption("Table 10. Composition of the reachability evaluation set.", True)
table([["Dependency", "Queries", "Applications", "CVEs", "Reachable", "Unreachable", "Undetermined"],
       ["Direct", "933", "300", "276", "326", "604", "3"],
       ["Transitive", "307", "75", "88", "15", "292", "0"],
       ["All", "1,240", "350", "286", "341", "896", "3"]],
      [1.05, .75, 1.0, .65, .9, .95, 1.1], bold=(3,), rules=(2,))
note("An application or a CVE can appear in both rows, so the first two rows do not add up to the third in those columns.")
text("The labels were assigned by an agent from the source code and checked programmatically. The vulnerable functions of each installed release were mapped in the same way. No human reviewer has verified either. "
     "Every score in this chapter therefore measures agreement with these labels. The median application contributes two queries and the "
     "largest contributes 33. Queries of one application are not independent, so all 95% intervals for reachability are obtained by "
     "resampling applications. Each tool analyses the application together with the affected packages and the packages that depend on them.")

heading("1.2. Agreement with the reference labels (RQ1)", 3)
text("F-VRA reaches a precision of 93.0% and a recall of 62.5%. Figure 18 places it among the alternatives. An SCA alert or an import check "
     "finds most reachable cases but is wrong more often than right. PyCG, PyFlow and the name-matching variant of F-VRA are almost never "
     "wrong but find at most 37.2% of the reachable cases. F-VRA keeps its precision near that second group while finding more than twice "
     "as many reachable cases as PyFlow.")
figure("1-precision-recall", "Figure 18. Precision and recall of the compared approaches.",
       "Scatter plot of precision against recall for seven approaches with 95% intervals and curves of equal F1.")
note("Bars are 95% intervals. Gray curves join points of equal F1.")
text("Table 11 gives the counts behind the figure. A tool that stops or fails gives no answer, and an unanswered reachable query counts as "
     "missed. This matters most for PyCG, which completed 125 of the 350 applications: 138 reached a time limit, 67 failed inside PyCG and "
     "20 exceeded the memory limit. PyFlow completed 341 and F-VRA 349.")
caption("Table 11. Reachability findings on 1,237 scored queries.", True)
table([["Approach", "TP", "FP", "FN", "No answer", "F1 [95%]"],
       ["SCA alert, any of four scanners", "338", "893", "3", "0", "43.0 [35.9, 49.5]"],
       ["Affected package imported", "290", "390", "51", "0", "56.8 [50.3, 62.0]"],
       ["PyCG", "34", "0", "31", "1,023", "18.1 [9.3, 27.8]"],
       ["PyFlow", "93", "0", "202", "115", "42.9 [33.9, 52.2]"],
       ["Semgrep reachability", "47", "16", "173", "406", "23.3 [15.8, 31.7]"],
       ["F-VRA, name matching only", "127", "1", "214", "0", "54.2 [47.0, 61.8]"],
       ["F-VRA", "213", "16", "127", "1", "74.7 [67.1, 81.0]"]],
      [2.5, .55, .55, .55, .9, 1.5], bold=(7,), rules=(2, 5))
note("FN counts reachable queries answered as unreachable. There are 341 reachable queries; those not in TP or FN had no answer.")
text("The advantage does not come from failed runs. On the 341 applications PyFlow completed, F-VRA scores 74.0 and PyFlow 47.9, a difference "
     "of 26.1 points [18.2, 33.5]. On the 125 that PyCG completed, the scores are 82.9 and 68.7, a difference of 14.2 points [6.9, 24.3]. "
     "F-VRA finds every reachable case that PyFlow or PyCG finds. Semgrep finds 11 that F-VRA misses. The four reachability tools together still leave 117 "
     "of the 341 reachable cases unfound.")

heading("1.3. Refinement of SCA alerts", 3)
text("Four scanners raise an alert for 1,231 of the scored queries, and 338 of these alerts (27.5%) concern a reachable function. "
     "Figure 19 follows them through F-VRA. Among the 228 alerts for which F-VRA finds a path, 93.0% are reachable, so a "
     "developer who starts with this group meets relevant alerts more than three times as often. F-VRA sets aside 98.2% of the alerts on "
     "unreachable functions.")
figure("2-alert-flow", "Figure 19. SCA alerts after the F-VRA analysis, compared with the reference labels.",
       "Flow diagram from 1,231 SCA alerts through the F-VRA finding to the reference label.")
note("The 1,003 alerts without a path include one for which the analysis stopped at its time limit.")
text("The cost is visible in the same figure: 126 reachable alerts, 37.3% of those that matter, end up in the group without a path. In that "
     "group 12.6% of the alerts are reachable. Finding no path is therefore a reason to review an alert later, not a reason to close it. "
     "This is also why the chapter does not rely on F1 alone, since F1 hides which of the two errors occurs.")

heading("1.4. Ranking of vulnerable functions (RQ2)", 3)
text("Localization is measured on the 1,672 advisory–package cases, from 394 packages, that all four configurations completed. The cases "
     "hold 3,120 reference functions, and the median package version contains 2,412 functions to choose from. Intervals resample packages.")
caption("Table 12. Localization of vulnerable functions on 1,672 cases.", True)
table([["Configuration", "Hit@1", "Hit@5 [95%]", "Recall@5", "Full-Set Recall@5", "MRR@20"],
       ["Lexical retrieval", "20.9", "38.5 [34.6, 43.0]", "32.5", "28.1", "0.293"],
       ["Semantic retrieval", "17.6", "37.6 [33.9, 41.5]", "31.2", "26.5", "0.268"],
       ["F-VRA, patch hidden", "43.6", "63.0 [58.6, 67.3]", "53.5", "46.2", "0.520"],
       ["F-VRA, patch present", "54.4", "77.3 [74.2, 80.3]", "67.4", "58.9", "0.644"],
       ["Functions changed by the fix", "–", "90.7 [88.1, 92.8]*", "89.1*", "86.8*", "–"]],
      [1.95, .6, 1.4, .8, 1.0, .75], rules=(4,))
note("Values other than MRR@20 are percentages. * The last row is the whole unordered set of functions touched by the fixing patch "
     "(median 2 per case, more than five in 25% of cases), not a top-5 list.")
text("With the same vulnerability description and no patch, F-VRA places a correct function in the top five in 63.0% of cases, 24.5 points "
     "[20.5, 28.2] more than lexical retrieval. Showing the patch adds another 14.4 points [11.3, 17.2]. Semantic retrieval is not better "
     "than lexical retrieval: the difference at five is −0.8 points [−4.4, 2.7].")
text("Figure 20 separates finding one function from finding all of them. The order of the configurations is the same in the three panels, "
     "but the curves drop from left to right, and beyond ten candidates they are nearly flat. Reading a longer list therefore helps little. "
     "Cases with several vulnerable functions explain most of the drop: in the 72 cases with six or more, F-VRA with the patch finds at "
     "least one in 80.6% but can never list all of them in five places.")
figure("6-rank-curves", "Figure 20. Localization quality as the candidate list grows.",
       "Three line charts of Hit, Recall and Full-Set Recall at K from 1 to 20 for four configurations.")
note("The vertical line marks K = 5, the cut-off used in Table 12.")
text("The last row of Table 12 limits what these results show. When the fix is available, simply taking every function it changes recovers "
     "89.1% of the reference functions, against 67.4% for the first five ranked candidates. Cutting the ranking to the size of the changed "
     "set does not close the gap (61.9% against 91.5%, where the fix changes at least one function). The reference functions were themselves identified "
     "from fixing patches, which favours this baseline. The ranking with the patch hidden is the setting where localization adds information "
     "that a fix does not already give.")

heading("1.5. Effect of the target functions on reachability (RQ2)", 3)
text("The second part of RQ2 asks what happens to the reachability findings when the targets come from localization instead of the reference. "
     "The application graphs, entry points and analysis settings stay fixed, and only the target functions change. A ranking exists for 1,203 "
     "of the 1,237 scored queries. On these, F-VRA with the reference functions has an F1 of 76.0.")
figure("8-target-choice", "Figure 21. Changes in the F-VRA findings when the targets are chosen automatically.",
       "Diverging bar chart of correct findings lost, correct findings added and false findings added for seven ways of choosing targets.")
note("1,203 queries from 346 applications. A choice also removes between 4 and 8 false findings, or none for the functions changed by the fix; these are not drawn.")
text("One target is too few and five are too many. With only the first candidate, 47 to 52 correct findings disappear. With five, most of "
     "them return, but 81 to 86 false findings appear, because any one reachable candidate is enough to report a path. Three candidates from "
     "the ranking without the patch give the smallest loss among the rankings, 4.2 points of F1 [0.8, 7.1]. The functions changed by the fix lose "
     "3.0 points [0.6, 5.2].")
text("Better localization does not automatically give better reachability. The patch raises Hit@5 by 14.4 points, yet with five targets the "
     "two rankings lead to similar reachability results (difference −1.6 points of F1 [−3.8, 0.6]), and with three targets the ranking that saw the "
     "patch is slightly worse (−2.8 [−5.1, −1.0]). A likely reason is that extra candidates include related functions that the application does "
     "use. Reference labels were decided for the reference functions only, so a finding counted as false here may concern "
     "a function that a reviewer would also accept.")

heading("1.6. Computational cost", 3)
text("Starting from nothing, F-VRA needs a median of 19.0 seconds for one application, PyFlow 93.1 and PyCG 203.2 (Figure 22). The slowest 5% "
     "of applications take at least 158 seconds with F-VRA and 438 with PyFlow. Once the package graphs exist, linking an "
     "application and answering its queries takes a median of 1.1 seconds. The 724 package files needed by the 350 applications were "
     "analysed in 3.7 hours in total, and each is analysed once however many applications use it.")
figure("5-cost", "Figure 22. Share of applications finished or stopped within a given time.",
       "Cumulative distribution of time per application for F-VRA, PyFlow and PyCG on a log scale.")
note("F-VRA times include analysing every required package again for each application. The step of PyCG at ten minutes is its CPU time "
     "limit. Times were taken while the machine also ran other work.")

heading("2. Analysis of Results", 2)
heading("2.1. Which parts of F-VRA produce the gain", 3)
text("Figure 23 removes one part at a time. Type inference accounts for most of the result: without it, F1 falls by 35.6 points and recall "
     "from 62.5% to 24.3%. Passing values through parameters and the framework rules each add a smaller but measurable amount. The gain from "
     "following callbacks and decorators is of similar size, but its interval just includes zero.")
figure("3-ablation", "Figure 23. F1 points lost when one part of F-VRA is removed.",
       "Dot plot with 95% intervals of the F1 loss for six removed parts.")
note("Lines are 95% intervals; blue marks those above zero. The comparison was made after the main results were known.")
text("Two design ideas did not help on this set. Tracking parameter values across the package boundary changes F1 by −0.2 points "
     "[−1.8, 1.4], and using declared parameter types costs 0.9 points [0.3, 1.7]. Separating the analysis of a package by the application "
     "function that calls it, tested as an additional configuration, changed no finding at all while more than doubling linking time. The contribution "
     "supported by these data is the recovery of calls through inferred types, callbacks and frameworks, not context sensitivity.")

heading("2.2. Which reachable cases are missed", 3)
text("Path length alone does not explain the misses (Figure 24). When every call on the path is written in the code, F-VRA "
     "finds 39 of the 48 cases with seven or more functions (81%). When a framework makes at least one of the calls, for "
     "example by dispatching a request to a handler, it finds 42 of 126 at the same lengths (33%). Over all lengths the recall is 86.1% [76.2, 94.7] without "
     "framework steps and 40.0% [27.8, 52.2] with them. PyFlow shows the same pattern more strongly, 51.8% against 4.0%.")
figure("4-path-structure", "Figure 24. Recall of F-VRA by length of the reference path and number of framework steps.",
       "Heat map of recall by path length and number of framework steps, with the number of cases in each cell.")
note("Each cell gives the recall and the number of cases found. Gray cells have fewer than ten cases.")
text("The point where each missed path breaks confirms this. Of 128 cases without a finding, 72 break at a call made by a framework, 54 at a "
     "visible call that could not be resolved, and 2 at the entry point. The largest single cause, with 13 cases, is the object that the "
     "authlib package creates at run time for each configured login provider. Others are handlers stored in a registry, management commands "
     "loaded by name, and chains of middleware.")
text("The misses are not harmless. Recall is 50.0% for critical and high severity CVEs and 70.3% for the others, a difference of 20.3 points "
     "[6.7, 32.3]. Two packages, django and authlib, account for 30 of the 66 missed cases of critical or high severity. This "
     "supports using F-VRA to order alerts together with severity rather than in place of it.")

heading("2.3. False findings", 3)
text("F-VRA reports 16 paths that the reference does not accept. Seven share one cause: the analysis also considers classes that the application never creates. "
     "Eight concern a login page of the mcp package that exists only when the application turns authentication on. The labelling rule says "
     "to ignore such conditions, so these labels should be reviewed first. The last one, in aiohttp, remains unexplained.")

heading("2.4. Where correct functions are lost in the ranking", 3)
text("Localization first retrieves 100 candidates and then lets a language model reorder them. Figure 25 shows that the second step has opposite effects in "
     "the two settings. Without the patch, reordering raises Hit@5 from 41.1% to 63.0%. With the patch, the retrieval order is already good "
     "because it starts from the changed functions, and reordering lowers Hit@5 from 84.3% to 77.3%, a loss of 7.0 points [4.2, 9.7].")
figure("7-ranking-loss", "Figure 25. Effect of reranking and final position of the first correct function.",
       "Left: slope chart of Hit at 5 before and after reranking. Right: stacked bars of the final position of the first correct function.")
note("The pool holds the 100 candidates passed to the language model.")
text("The right panel shows what remains to be improved. Without the patch, 23% of cases have no correct function among the 100 candidates, so "
     "no reordering can help them and retrieval is the limit. With the patch this share is 7%, and the larger loss is in the order of the "
     "candidates. A simple change follows from this result: when a patch is available, the functions it changes should stay at the head of the list.")

heading("2.5. Dependence on the labels and validity", 3)
text("**Reference labels.** A second labelling pass considered the whole installed environment instead of the selected packages and changed 126 of the 896 "
     "unreachable labels to reachable. Scoring the same tool answers against those labels moves F-VRA to a precision of 96.1%, a recall of 47.2% and an F1 "
     "of 63.3. The order of F-VRA, its name-matching variant, PyFlow and Semgrep does not change. The comparison between tools is therefore more stable than the recall "
     "values themselves.")
text("**Selection of the configuration.** The main configuration was added during development and chosen on a separate development set. Results for about 120 evaluation "
     "scopes had been seen before it was fixed. Its F1 is also not clearly higher than that of some other typed variants. The ablation "
     "and severity analyses were made after the results were known and should be read as explanation, not as confirmation.")
text("**Localization reference.** Most reference functions were verified using the fixing patch. This favours every configuration that sees the patch and most of all "
     "the baseline that returns the changed functions. Predictions are matched to the reference by file and function name after removing folder "
     "prefixes such as src, which the two sources write differently.")
text("**Scope.** The tools analyse only the affected packages and those that depend on them. How the findings and the cost change when every installed "
     "package is included has not been measured with the same labels and is left for the comparison of the two scopes.")

heading("3. Summary of Findings", 2)
text("**RQ1.** F-VRA agrees with the reference on reachable functions with 93.0% precision and 62.5% recall, and its F1 is higher than that of every "
     "compared tool, including on the applications those tools completed. Most of the missed cases pass through calls made by a framework.")
text("**RQ2.** Without a patch, F-VRA places a vulnerable function in the top five in 63.0% of cases, against 38.5% for lexical retrieval. With a "
     "patch, the set of changed functions is a stronger source of targets than the ranking. Replacing the reference targets by "
     "automatic ones costs between 3.0 and 12.9 points of F1, and both too few and too many targets are harmful.")
text("**Practical use.** F-VRA raises the share of reachable alerts in the group to be handled first from 27.5% to 93.0%. It leaves 37.3% of the "
     "reachable alerts outside that group, so it should order alerts, not close them.")

document.save(sys.argv[2])

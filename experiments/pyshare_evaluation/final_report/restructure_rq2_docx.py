"""Reorder the RQ2 part of ver_3 into 2.1 / 2.2 and add the two new analyses (absent top-1, error types)."""
import copy
import re
import sys

import docx
from docx.oxml.ns import qn

sys.stdout.reconfigure(encoding="utf-8")
SRC, OUT = sys.argv[1], sys.argv[2]
d = docx.Document(SRC)
body = d.element.body
K = list(body)


def text(e):
    return "".join(t.text or "" for t in e.iter(qn("w:t")))


def find(prefix, start=0):
    return next(i for i in range(start, len(K)) if text(K[i]).startswith(prefix))


R = find("2. RQ2: Localization")
H21, H22 = find("2.1. Localization Accuracy", R), find("2.2. Impact of Localization", R)
END = find("VI. Discussion", R)
P = {k: find(v, R) for k, v in {
    "acc": "Table 13 and Fig. 15(a) report", "acc_cap": "Table 18. Localization accuracy",
    "acc_res": "Without the patch, F-VRA ranks", "stages": "The two stages of F-VRA",
    "fig_cap": "Figure 35. Localization outcome", "down": "RQ1 used the reference vulnerable",
    "down_cap": "Table 19. Reachability of T1", "tradeoff": "\"Not in installed code\" counts",
    "perq": "With three targets from the patch-hidden", "better": "Better localization does not",
    "summary": "F-VRA localizes a vulnerable function at rank 1"}.items()}
P["acc_tbl"], P["fig"], P["down_tbl"] = P["acc_cap"] + 1, P["fig_cap"] - 1, P["down_cap"] + 1
assert K[P["acc_tbl"]].tag == qn("w:tbl") and K[P["down_tbl"]].tag == qn("w:tbl")
assert list(K[P["fig"]].iter(qn("w:drawing")))
assert END - R == 17, END - R  # nothing in the block is left out

# templates from the RQ1 part of ver_3
BODY_T = K[find("The first group consists of the four SCA tools")]
TCAP = K[find("Table 9. Detection results")]
TBL = K[find("Table 10. Completion of the call-graph") + 1]
TOTAL = sum(int(g.get(qn("w:w"))) for g in TBL.find(qn("w:tblGrid")))


def replace(e, old, new):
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


def para(s):
    p = copy.deepcopy(BODY_T)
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


def caption(s):
    p = copy.deepcopy(TCAP)
    for tag in ("w:bookmarkStart", "w:bookmarkEnd"):
        for b in list(p.iter(qn(tag))):
            b.getparent().remove(b)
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


def table(header, rows):
    t = copy.deepcopy(TBL)
    for tr in t.findall(qn("w:tr")):
        t.remove(tr)
    grid = t.find(qn("w:tblGrid"))
    for g in list(grid):
        grid.remove(g)
    need = [max(round(max(len(w) for w in str(h).split()) * 1.25) + 3, max(len(str(r[j])) for r in rows) + 4, 7)
            for j, h in enumerate(header)]
    need[0] = max(round(max(len(w) for w in header[0].split()) * 1.25) + 4, min(max(len(r[0]) for r in rows) + 2, 26))
    widths = [round(TOTAL * x / sum(need)) for x in need]
    for w in widths:
        grid.append(grid.makeelement(qn("w:gridCol"), {qn("w:w"): str(w)}))
    head_tr, body_tr = TBL.findall(qn("w:tr"))[:2]
    for row, tmpl in [(header, head_tr)] + [(r, body_tr) for r in rows]:
        tr = copy.deepcopy(tmpl)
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


# ---------------------------------------------------------------- fixes in existing paragraphs
replace(K[P["acc"]], "Table 13 and Fig. 15(a) report", "Table 18 and Fig. 35(a) report")
replace(K[P["acc"]], "All four methods are scored on the same cases.",
        "All four methods are scored on the same cases, and every method queries with the CVE description only; "
        "no CWE text is used. Lexical retrieval is D_LEX, which weights terms as in VFDetector's tVSM; semantic "
        "retrieval is D_SEM.")
replace(K[P["acc_cap"]], "Localization accuracy", "Localization accuracy.")
for t in K[P["acc_tbl"]].iter(qn("w:t")):
    if t.text and "Lexical retrieval (BM25)" in t.text:
        t.text = t.text.replace("BM25", "tVSM")
replace(K[P["stages"]], "Fig. 15(a) shows where", "Fig. 35(a) shows where")
replace(K[P["down"]], "(Table 14, Fig. 15(b))", "(Table 20, Fig. 35(b))")
replace(K[P["down"]], "whose CVE has a ranking.",
        "whose CVE has a ranking. These runs allow 600 seconds per application; with the reference functions they "
        "give the same answers as the main run. A target must match the name of a function in the installed code "
        "exactly; a query none of whose targets does is counted as not detected.")
replace(K[P["tradeoff"]], "does not exist in the installed release at all,",
        "does not exist in the installed release at all (Table 19),")
replace(K[P["better"]], "how many non-vulnerable functions are among them.",
        "how many non-vulnerable functions are among them. Table 21 shows where the difference comes from: with the "
        "patch, the localized targets add 49 false paths against 38 without it, and 18 of them, against 11, go "
        "through a vulnerable function of another CVE.")
replace(K[P["summary"]], "determines how many false paths the pipeline reports.",
        "determines how many false paths the pipeline reports. An error in the first-ranked function mostly removes "
        "paths, whereas each additional target mostly adds false ones, often through vulnerable functions of other "
        "CVEs of the same package, and up to 38% of the true positives reach only non-reference targets.")

# ---------------------------------------------------------------- new material
lead = para("This section answers RQ2 in two parts. Section 2.1 measures how well F-VRA localizes the vulnerable "
            "functions of a CVE, with and without the fixing patch, and where localization fails. Section 2.2 "
            "replaces the reference functions of the reachability queries by the localized ones and examines which "
            "localization errors change a verdict, and in which direction.")
cases = para("The 1,672 cases are the 1,697 groups of D_VF less 25 that cannot be scored for every method. Three "
             "cannot be scored for any method: in two, the reference function belongs to a separate dependency rather "
             "than to the package's own repository (CVE-2023-27489 in kiwitcms, GHSA-63cx-g855-hvv4 in mitmproxy, "
             "whose function is in h2), and in one, the vulnerable revision cannot be identified from the fixing "
             "commit, so no source was retrieved (CVE-2026-42860 in edx-enterprise). The other 22 have no usable "
             "fixing patch: 12 have several candidate fixing commits and none is canonical, 9 have no fixing commit "
             "that could be found, and in 1 the fixing commit is a merge whose diff does not touch the file of the "
             "reference function (CVE-2022-23522 in mindsdb). The patch-present mode needs that patch, and the "
             "patch-hidden mode runs on the same cases so that the two modes are paired. The 25 removed groups hold "
             "78 of the 3,198 reference functions, and four packages have no other group, which is why the "
             "evaluation covers 394 of the 398 packages.")
absent_lead = para("Part of the localization error is not a ranking error. F-VRA localizes on the upstream repository "
                   "at the last vulnerable commit, whereas an application installs a released package. Table 19 "
                   "takes the 1,236 queries of the reachability comparison in Section 2.2, counts those whose "
                   "first-ranked function does not exist in the installed code, and places each absent name in one of "
                   "two groups: its import root is not installed at all, or its module is installed but does not "
                   "define the function. No absent name falls in a module that is installed but left out of the "
                   "release.")
absent_cap = caption("First-ranked functions that are absent from the installed code.")
absent_tbl = table(["Mode", "Queries", "Import root not installed", "Module installed, function absent",
                    "Distinct names", "Verdict changed"],
                   [["Patch present", "70", "49", "21", "16", "17"],
                    ["Patch hidden", "74", "34", "40", "19", "18"]])
absent_res = para("The two groups have different causes. When the import root is not installed, the function lies in "
                  "a part of the upstream repository that the released package does not ship: examples, benchmarks, "
                  "documentation configuration or build scripts, such as examples.token_auth.verify_token or "
                  "noxfile.format. This group dominates with the patch (49 of 70 queries). "
                  "When the module is installed but the function is not, the "
                  "upstream snapshot and the installed release define different functions; for example, "
                  "fastmcp.cli.apps_dev._fetch_app_bridge_bundle_sync (18 queries) and weasyprint.urls.URLFetcher.fetch "
                  "(11 queries) do not exist in the releases the applications install. This group dominates without "
                  "the patch (40 of 74). The absent names are few, 16 and 19, and the two most frequent account for "
                  "about 40% of the queries, because one CVE recurs across many applications. The first group could be "
                  "removed by restricting candidates to the files that the release ships; the second requires "
                  "localizing on the installed release itself. We did not separate renamed functions from functions "
                  "added or removed between releases.")
sum21 = para("In summary, localization is limited by different stages in the two modes. Without the patch, retrieval "
             "is the bottleneck: 23% of the cases have no vulnerable function in the candidate pool, while pairwise "
             "ranking more than doubles Hit@1 for the rest. With the patch, the pool is nearly complete and the ranking "
             "itself becomes the bottleneck, since it moves functions selected by the patch tracker down. In both "
             "modes, a localized function may not exist in the installed release, because localization runs on the "
             "upstream repository rather than on the code the application installs.")
err_lead = para("To see which localization errors change a verdict, Table 21 compares, query by query, the verdict "
                "obtained with the localized targets with the verdict obtained with the reference functions. A "
                "verdict is lost when the reference functions give a path and the localized targets do not. We "
                "distinguish three causes: none of the targets exists in the installed code (E1); the targets contain "
                "a reference function, but not the one the application reaches (E2a); or the targets contain no "
                "reference function (E2b). A verdict is gained when the localized targets give a path and the "
                "reference functions do not; since no reference function is then reached, the path always ends at a "
                "non-reference function (E3). Lost verdicts include queries labelled unreachable, on which the change "
                "removes a false positive. The last column counts the true positives whose path reaches only "
                "non-reference targets, whether the verdict changed or not.")
err_cap = caption("Localization errors that change the verdict of T1, by direction.")
err_tbl = table(["Targets of the query", "Lost: E1", "Lost: E2a", "Lost: E2b", "Gained (E3): FP", "Gained (E3): TP",
                 "TP via non-reference targets only"],
                [["Functions changed by the fix", "7", "0", "2", "33", "15", "18 / 236"],
                 ["Patch present, top 1", "17", "10", "30", "7", "1", "49 / 183"],
                 ["Patch present, top 3", "5", "4", "11", "49", "10", "49 / 224"],
                 ["Patch present, top 5", "5", "3", "6", "84", "27", "64 / 246"],
                 ["Patch hidden, top 1", "18", "7", "37", "7", "1", "68 / 178"],
                 ["Patch hidden, top 3", "4", "4", "9", "38", "17", "69 / 236"],
                 ["Patch hidden, top 5", "4", "4", "6", "77", "29", "69 / 250"]])
err_p1 = para("The direction of the errors depends on the number of targets. With one target, errors mostly remove "
              "paths: the verdict is lost on 57 to 62 queries, most often because the first-ranked function is not a "
              "vulnerable function at all (E2b, 30 to 37 queries) and less often because it is absent from the "
              "installed code (E1, 17 or 18). Absence matters less than Table 19 suggests: of the 74 queries whose "
              "single patch-hidden target is absent, only 18 change their verdict, because the other 56 have no path "
              "with the reference functions either. From three targets on, errors mostly add paths: E3 adds 38 to 84 "
              "false positives, while only 14 to 20 verdicts are lost.")
err_p2 = para("The false positives that E3 adds rarely come from a neighbour of the vulnerable function. With three "
              "targets, 32 of the 38 without the patch and 41 of the 49 with it go through a target in a different "
              "module from every reference function. A sizeable share are vulnerable functions of another CVE of the "
              "same package: 11 of 38 without the patch and 18 of 49 with it, for example "
              "aiohttp.http_parser.HeadersParser.parse_headers or django.core.signing.get_cookie_signer. The localizer "
              "thus picks functions that match the topic of the advisory and that applications often call, which "
              "makes them likely to be reached.")
err_p3 = para("A correct verdict is not always reached for the right reason. With localized targets, 22% to 38% of the "
              "true positives reach only non-reference targets: 68 of 178 for the patch-hidden top one and 69 of 236 "
              "for the top three. These queries are reachable according to the labels, but the reported path does not "
              "end at a function that the labels identify as vulnerable. Verdict-level precision and recall therefore "
              "overstate how often the pipeline finds the right path.")

order = [
    K[R], lead,
    K[H21],
    K[P["acc"]], cases, K[P["acc_cap"]], K[P["acc_tbl"]], K[P["acc_res"]], K[P["stages"]], K[P["fig"]], K[P["fig_cap"]],
    absent_lead, absent_cap, absent_tbl, absent_res,
    sum21,
    K[H22],
    K[P["down"]], K[P["down_cap"]], K[P["down_tbl"]], K[P["tradeoff"]], K[P["perq"]],
    err_lead, err_cap, err_tbl, err_p1, err_p2, err_p3,
    K[P["better"]],
    K[P["summary"]],
]
old = K[R:END]
assert {id(e) for e in old} <= {id(e) for e in order}
for e in old:
    body.remove(e)
anchor = K[END]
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

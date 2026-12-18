# V. Experimental Results — RQ2

## 2. RQ2: Localization and Its Effect on Reachability

This section answers RQ2 in two parts. Section 2.1 measures how well F-VRA localizes the vulnerable functions of a CVE, with and without the fixing patch, and where localization fails. Section 2.2 replaces the reference functions of the reachability queries by the localized ones and examines which localization errors change a verdict, and in which direction.

### 2.1. Localization Accuracy and Bottlenecks

Table 19 reports how well each method ranks the vulnerable functions of 1,672 CVE–package cases, which cover 394 packages and 3,120 reference functions. Hit@K is the share of cases with a reference function among the top K. Recall@K is the share of the reference functions of a case found in the top K, averaged over cases. All four methods are scored on the same cases, and every method queries with the CVE description only, without any CWE text. Lexical retrieval is D_LEX, which weights terms as in the tVSM of VFDetector, and semantic retrieval is D_SEM.

The 1,672 cases are the 1,697 groups of D_VF less 25 that cannot be scored for every method. Three cannot be scored for any method. In two of them, the reference function belongs to a separate dependency rather than to the package's own repository: CVE-2023-27489 in kiwitcms, and GHSA-63cx-g855-hvv4 in mitmproxy, whose function lies in h2. In the third, CVE-2026-42860 in edx-enterprise, the vulnerable revision cannot be identified from the fixing commit, so no source was retrieved. The other 22 cases have no usable fixing patch. Twelve have several candidate fixing commits and none is canonical, nine have no fixing commit that could be found, and in CVE-2022-23522 of mindsdb the fixing commit is a merge whose diff does not touch the file of the reference function. The patch-present mode needs that patch, and the patch-hidden mode runs on the same cases so that the two modes are paired. The 25 removed groups hold 78 of the 3,198 reference functions, and four packages have no other group, which is why the evaluation covers 394 of the 398 packages.

**Table 19. Localization accuracy.**

| Method | Cases | Hit@1 | Hit@5 | Hit@10 | Hit@20 | Recall@5 | Recall@20 | MRR@20 |
|---|---|---|---|---|---|---|---|---|
| Lexical retrieval (tVSM) | 1,672 | 20.9 | 38.5 | 48.1 | 57.5 | 32.5 | 50.8 | 0.293 |
| Semantic retrieval (embedding) | 1,672 | 17.6 | 37.6 | 46.3 | 55.6 | 31.2 | 48.3 | 0.268 |
| F-VRA, patch hidden | 1,672 | 43.6 | 63.0 | 67.7 | 71.0 | 53.5 | 62.1 | 0.520 |
| F-VRA, patch present | 1,672 | 54.4 | 77.3 | 83.4 | 86.8 | 67.4 | 79.7 | 0.644 |

Without the patch, F-VRA ranks a vulnerable function first in 43.6% of the cases, twice as often as lexical or semantic retrieval alone. The gap is largest near the top of the ranking and narrows as K grows: over lexical retrieval it is 22.7 points at Hit@1, 24.5 at Hit@5 and 13.5 at Hit@20. The patch adds a further 10.8 points at Hit@1 and 14.3 at Hit@5, and with the patch F-VRA places a vulnerable function among the top 20 in 86.8% of the cases. Lexical and semantic retrieval perform alike. Lexical retrieval is 3.3 points better at rank 1, and the two are within one point at Hit@5. Recall@K is lower than Hit@K for every method, because a case has 1.9 reference functions on average and the methods often find one of them but not all.

The two stages of F-VRA contribute differently in the two modes. Without the patch, pairwise LLM ranking raises Hit@1 from 19.8% in the order of the candidate pool to 43.6%. With the patch, it lowers Hit@1 from 62.7% to 54.4%, because the functions selected by the patch tracker are already well ordered and the pairwise comparisons move some of them down. Fig. 35a shows where the best-ranked reference function of each case ends, and thus at which stage localization fails.

![Figure 35. Localization outcome and its effect on reachability.](figures/rq2/figure-35.png)

**Figure 35. Localization outcome and its effect on reachability.**

Each bar of Fig. 35a divides the cases by the rank of their best-ranked reference function. With the patch, 54.4% of the cases have a reference function at rank 1, a further 22.9% at ranks 2 to 5 and 9.5% at ranks 6 to 20. Only 6.6% of the cases keep their reference functions in the candidate pool below rank 20, and another 6.6% have none in the pool at all, so most failures occur within the ranking. Without the patch, the bar is shorter at every rank, and 23.1% of the cases have no vulnerable function in the candidate pool. For these cases no ranking can help, so retrieval, not ranking, limits accuracy. Fig. 35b, which shows the reachability scores obtained with the localized functions, is discussed in Section 2.2.

Part of the localization error is not a ranking error. F-VRA localizes on the upstream repository at the last vulnerable commit, whereas an application installs a released package. Table 20 takes the 1,236 queries of the reachability comparison in Section 2.2, counts those whose first-ranked function does not exist in the installed code, and places each absent name in one of two groups: either its import root is not installed at all, or its module is installed but does not define the function. No absent name falls in a module that is installed but left out of the release.

**Table 20. First-ranked functions that are absent from the installed code.**

| Mode | Queries | Import root not installed | Module installed, function absent | Distinct names | Verdict changed |
|---|---|---|---|---|---|
| Patch present | 70 | 49 | 21 | 16 | 17 |
| Patch hidden | 74 | 34 | 40 | 19 | 18 |

The two groups have different causes. When the import root is not installed, the function lies in a part of the upstream repository that the released package does not ship, such as examples, benchmarks, documentation configuration or build scripts; examples.token_auth.verify_token and noxfile.format are two such names. This group dominates with the patch, where it holds 49 of the 70 queries. When the module is installed but the function is not, the upstream snapshot and the installed release define different functions. For example, fastmcp.cli.apps_dev._fetch_app_bridge_bundle_sync, which accounts for 18 queries, and weasyprint.urls.URLFetcher.fetch, which accounts for 11, do not exist in the releases the applications install. This group dominates without the patch, where it holds 40 of the 74 queries. The absent names are few, 16 with the patch and 19 without it, and the two most frequent account for about 40% of the queries, because one CVE recurs across many applications. The first group could be removed by restricting candidates to the files that the release ships, while the second requires localizing on the installed release itself. We did not separate renamed functions from functions added or removed between releases.

In summary, localization is limited by different stages in the two modes. Without the patch, retrieval is the bottleneck: 23% of the cases have no vulnerable function in the candidate pool, while pairwise ranking more than doubles Hit@1 for the rest. With the patch, the pool is nearly complete and the ranking itself becomes the bottleneck, since it moves functions selected by the patch tracker down. In both modes, a localized function may not exist in the installed release, because localization runs on the upstream repository rather than on the code the application installs.

### 2.2. Impact of Localization Errors on Reachability Verdicts

RQ1 used the reference vulnerable functions as targets. To measure what localization changes for reachability, we replaced these targets by functions chosen without labels and ran T1 again with all other inputs unchanged. Table 21 and Fig. 35b report the results. The comparison covers the 1,236 queries whose CVE has a ranking, 457 of them reachable. These runs allow 600 seconds per application, and with the reference functions they give the same answers as the main run. A target must match the name of a function in the installed code exactly, and a query none of whose targets does is counted as not detected.

**Table 21. Reachability of T1 with each choice of targets.**

| Targets of the query | Not in installed code | TP | FP | Precision | Recall | F1 | ΔF1 |
|---|---|---|---|---|---|---|---|
| Reference functions | 0 | 229 | 16 | 93.5 | 50.1 | 65.2 | – |
| Functions changed by the fix | 32 | 236 | 48 | 83.1 | 51.6 | 63.7 | −1.5 |
| Patch present, top 1 | 70 | 183 | 13 | 93.4 | 40.0 | 56.0 | −9.2 |
| Patch present, top 3 | 28 | 224 | 60 | 78.9 | 49.0 | 60.5 | −4.8 |
| Patch present, top 5 | 26 | 246 | 96 | 71.9 | 53.8 | 61.6 | −3.7 |
| Patch hidden, top 1 | 74 | 178 | 13 | 93.2 | 38.9 | 54.9 | −10.3 |
| Patch hidden, top 3 | 28 | 236 | 47 | 83.4 | 51.6 | 63.8 | −1.5 |
| Patch hidden, top 5 | 25 | 250 | 87 | 74.2 | 54.7 | 63.0 | −2.3 |

"Not in installed code" counts the queries for which none of the targets exists in the installed release, and ΔF1 is the difference in F1 from the reference functions, in points. The number of targets drives a trade-off between precision and recall. A single localized target keeps precision at 93% but loses about ten points of recall. For 70 to 74 queries the first-ranked function does not exist in the installed release at all, as Table 20 showed, and for others it is not the function on the application's path. Three to five targets recover the recall of the reference functions and slightly exceed it, but each additional target is another chance to reach a function that the application does call yet that is not vulnerable, and precision falls to 72–83%.

Fig. 35b shows the same trade-off as F1. Against the reference functions, marked by the dashed line at 65.2, the single targets of both modes fall about ten points short, while three and five targets come within 1.5 to 4.8 points. The patch-hidden top three and the functions changed by the fix lie closest to the reference, both at 1.5 points below it.

With three targets from the patch-hidden mode, the F1 of the pipeline is thus only 1.5 points below that of the reference functions. Per query, however, the change is larger than F1 suggests. For the patch-hidden top three, 48 queries are decided correctly only with the reference functions and 24 only with the localized targets. Of the 48, 38 are false paths that the localized targets add and 10 are reachable queries they lose. The pipeline can thus run without manually identified vulnerable functions at a small cost in F1, but at a clear cost in precision. The functions changed by the fix show the same pattern: they keep recall but add 32 false positives.

To see which localization errors change a verdict, Table 22 compares, query by query, the verdict obtained with the localized targets with the verdict obtained with the reference functions. A verdict is lost when the reference functions give a path and the localized targets do not. We distinguish three causes. In E1, none of the targets exists in the installed code. In E2a, the targets contain a reference function, but not the one the application reaches. In E2b, the targets contain no reference function. A verdict is gained when the localized targets give a path and the reference functions do not; since no reference function is then reached, the path always ends at a non-reference function, and we call this case E3. Lost verdicts include queries labelled unreachable, on which the change removes a false positive. The last column counts the true positives whose path reaches only non-reference targets, whether the verdict changed or not.

**Table 22. Localization errors that change the verdict of T1, by direction.**

| Targets of the query | Lost: E1 | Lost: E2a | Lost: E2b | Gained (E3): FP | Gained (E3): TP | TP via non-reference targets only |
|---|---|---|---|---|---|---|
| Functions changed by the fix | 7 | 0 | 2 | 33 | 15 | 18 / 236 |
| Patch present, top 1 | 17 | 10 | 30 | 7 | 1 | 49 / 183 |
| Patch present, top 3 | 5 | 4 | 11 | 49 | 10 | 49 / 224 |
| Patch present, top 5 | 5 | 3 | 6 | 84 | 27 | 64 / 246 |
| Patch hidden, top 1 | 18 | 7 | 37 | 7 | 1 | 68 / 178 |
| Patch hidden, top 3 | 4 | 4 | 9 | 38 | 17 | 69 / 236 |
| Patch hidden, top 5 | 4 | 4 | 6 | 77 | 29 | 69 / 250 |

The direction of the errors depends on the number of targets. With one target, errors mostly remove paths. The verdict is lost on 57 to 62 queries, most often because the first-ranked function is not a vulnerable function at all, which is the case E2b in 30 to 37 queries, and less often because it is absent from the installed code, the case E1 in 17 or 18 queries. Absence matters less than Table 20 suggests: of the 74 queries whose single patch-hidden target is absent, only 18 change their verdict, because the other 56 have no path with the reference functions either. From three targets on, errors mostly add paths. E3 adds 38 to 84 false positives, while only 14 to 20 verdicts are lost.

The false positives that E3 adds rarely come from a neighbour of the vulnerable function. With three targets, 32 of the 38 false positives without the patch and 41 of the 49 with it go through a target in a different module from every reference function. A sizeable share are vulnerable functions of another CVE of the same package, 11 of the 38 without the patch and 18 of the 49 with it; aiohttp.http_parser.HeadersParser.parse_headers and django.core.signing.get_cookie_signer are two examples. The localizer thus picks functions that match the topic of the advisory and that applications often call, which makes them likely to be reached.

A correct verdict is not always reached for the right reason. With localized targets, 22% to 38% of the true positives reach only non-reference targets, for example 68 of 178 for the patch-hidden top one and 69 of 236 for the top three. These queries are reachable according to the labels, but the reported path does not end at a function that the labels identify as vulnerable. Verdict-level precision and recall therefore overstate how often the pipeline finds the right path.

Better localization does not translate directly into better reachability. The patch-present mode localizes better, yet with three targets it gives an F1 of 60.5 against 63.8 for the patch-hidden mode, mainly because it reports 60 false positives instead of 47. With five targets the two modes are close, at 61.6 and 63.0. What matters for reachability is not only whether a vulnerable function is among the targets, but also how many non-vulnerable functions are among them. Table 22 shows where the difference comes from: with the patch, the localized targets add 49 false paths against 38 without it, and 18 of them, against 11, go through a vulnerable function of another CVE.

In summary, F-VRA localizes a vulnerable function at rank 1 in 54% of the cases with the patch and 44% without it, about twice the rate of lexical or semantic retrieval. Used as targets, three to five localized functions give a reachability F1 within five points of the reference functions, but at a precision of 72–83% instead of 94%. The number of targets, not localization accuracy alone, determines how many false paths the pipeline reports. An error in the first-ranked function mostly removes paths, whereas each additional target mostly adds false ones, often through vulnerable functions of other CVEs of the same package, and up to 38% of the true positives reach only non-reference targets.

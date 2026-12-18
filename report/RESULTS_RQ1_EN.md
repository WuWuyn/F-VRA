# V. Experimental Results — RQ1

All results are computed on the v16 reachability dataset: 1,270 labelled queries from 358 applications, of which 480 are reachable and 790 unreachable. Unless stated otherwise, F-VRA and the call-graph baselines analyse the same scope: the application, the vulnerable package and the installed packages that depend on it. A query on which a tool gives no answer, because it timed out, failed, ran out of memory, had no rule or did not scan the environment, is counted as not detected. Precision, recall and F1 are given in percent.

We compare the tools at three levels. First, we report the aggregate scores of each tool. Second, we compare the queries the tools detect, to see whether one tool finds what another misses. Third, we break the scores down by properties of the query and of the application, to explain where the differences come from. Each comparison is stated as a difference in counts or in points of F1 on the same queries.

## RQ1: Function-Level Reachability Effectiveness

This section answers RQ1 in three parts. Section 1.1 compares F-VRA with the SCA tools, the import check and the call-graph tools, and shows what its call paths add to an SCA alert. Section 1.2 measures the cost of the analysis and what reusing package facts changes in cost and in precision. Section 1.3 examines where F-VRA loses a path and where it reports a false one.

### 1.1. Comparison with SCA and Call-Graph Baselines

Table 9 and Fig. 26 compare F-VRA with the four SCA tools, the import check, the reachability rules of Semgrep and three call-graph tools: PyCG, PyFlow and JARVIS. The tools fall into three groups that differ in how they trade precision for recall.

**Table 9. Detection results on 1,270 queries.**

| Tool | TP | FP | FN | No answer (reach. / unreach.) | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| OSV-Scanner | 476 | 788 | 4 | 4 / 2 | 37.7 | 99.2 | 54.6 |
| pip-audit | 471 | 753 | 9 | 4 / 2 | 38.5 | 98.1 | 55.3 |
| Semgrep SC (dependency) | 467 | 785 | 13 | 4 / 2 | 37.3 | 97.3 | 53.9 |
| Snyk | 474 | 786 | 6 | 4 / 2 | 37.6 | 98.8 | 54.5 |
| Import check | 355 | 372 | 125 | 0 / 0 | 48.8 | 74.0 | 58.8 |
| Semgrep SC (reachability rules) | 60 | 7 | 420 | 141 / 272 | 89.6 | 12.5 | 21.9 |
| PyCG | 34 | 0 | 446 | 389 / 691 | 100.0 | 7.1 | 13.2 |
| PyFlow | 91 | 0 | 389 | 101 / 102 | 100.0 | 19.0 | 31.9 |
| JARVIS | 90 | 4 | 390 | 77 / 81 | 95.7 | 18.8 | 31.4 |
| F-VRA (T1) | 238 | 16 | 242 | 0 / 0 | 93.7 | 49.6 | 64.9 |

The first group consists of the four SCA tools, which match the installed version against the affected range of each advisory. They behave almost identically. Each alerts on at least 97% of the reachable queries, but only 37–39% of their alerts concern a reachable vulnerable function. An analyst who receives the 1,264 alerts of OSV-Scanner must therefore examine 788 alerts whose vulnerable function the application cannot call. The few reachable queries the SCA tools miss come from four queries whose environment was not scanned and from differences between advisory databases, which cost pip-audit five further reachable queries, Semgrep nine and Snyk two. The import check, which flags a query when the application imports the vulnerable package, belongs to the same group. It removes about half of the false alerts, 372 instead of 753–788, but it also loses a quarter of the reachable queries, and its precision stays below 50%.

The second group consists of the tools that search for a call path: PyCG, PyFlow, JARVIS and the reachability rules of Semgrep. They report almost no false path, but they find few. PyCG finds 7.1% of the reachable queries, and PyFlow and JARVIS about 19% each. JARVIS is the only call-graph tool with false paths, four in three applications. Semgrep's rules reach a precision of 89.6%, yet 413 queries have no rule at all, so they cover only a small part of the CVEs in the dataset.

F-VRA lies between the two groups. It keeps the precision of the path-based tools at 93.7% while finding 238 reachable queries, 2.6 times as many as PyFlow or JARVIS. About one of its reported paths in sixteen is false, against more than one alert in two for the SCA tools. Its F1 is the highest of all tools: 9.6 points above the best SCA tool, 6.1 above the import check, 33.0 above PyFlow, 33.5 above JARVIS and 51.7 above PyCG. Fig. 26 shows the same contrast as the composition of the answers. The SCA tools report almost every unreachable query, the call-graph tools leave a large share of the queries without an answer, and F-VRA answers every query and answers almost all unreachable queries correctly.

![Figure 26. Answers of each tool on reachable and unreachable queries.](figures/rq1/figure-26.png)

**Figure 26. Answers of each tool on reachable and unreachable queries.**

The call-graph tools do not complement F-VRA. Every one of the 91 reachable queries found by PyFlow and of the 34 found by PyCG is also found by F-VRA, and so are 89 of the 90 found by JARVIS. PyFlow and JARVIS overlap only partly, sharing 63 reachable queries, but what either finds alone is a path that F-VRA also finds. F-VRA finds 121 reachable queries that none of the three call-graph tools finds. Semgrep's rules are the only path-based tool with a sizeable set of detections of their own: 23 of their 60 true positives are not found by F-VRA. All path-based tools together find 262 of the 480 reachable queries, so 218 reachable queries are found by none of them. The import check behaves differently. It flags 160 reachable queries that F-VRA misses, but it cannot tell them apart from its 372 false alerts. Conversely, F-VRA finds 43 reachable queries that the import check misses, 22 of them in transitive dependencies, which an application reaches without importing the vulnerable package.

Of the 358 applications, 178 have at least one reachable query. F-VRA finds every reachable query of 69 of them, some of 26 and none of 83. PyFlow finds all of them in 35 applications and none in 127. False positives are concentrated: 348 applications receive no false path, and six of the 16 false paths come from a single application, discussed in Section 1.3. The scores do not depend on a few large applications either. The ten applications with the most reachable queries hold 143 of them. Without these applications, F-VRA reaches a precision of 92.1%, a recall of 44.8% and an F1 of 60.3, close to its overall scores.

Part of the low recall of the call-graph tools comes from runs that do not finish. The question is whether F-VRA's advantage is due to these failures or to the way calls are resolved.

**Table 10. Completion of the call-graph analyses on the 358 applications.**

| Tool | Completed | Timeout | Error | Memory limit | Queries without answer |
|---|---|---|---|---|---|
| PyCG | 119 | 141 | 80 | 18 | 1,080 |
| PyFlow | 335 | 23 | 0 | 0 | 203 |
| JARVIS | 337 | 19 | 1 | 1 | 158 |
| F-VRA (T1) | 358 | 0 | 0 | 0 | 0 |

PyCG completes only one application in three. Most of its errors are internal: 53 of the 80 are an IndexError, and 16 others are syntax or indentation errors in a single file, which stop the whole analysis. PyFlow completes 335 applications and JARVIS 337. Both lose the rest mainly to timeouts, which leave 203 and 158 queries without an answer. F-VRA completes every application. It skips a file that it cannot parse instead of stopping, and it finishes the largest application in 37 seconds.

**Table 11. Detection on the applications each baseline completed.**

| Applications completed by | Queries (reach.) | Tool | TP | FP | Recall | F1 |
|---|---|---|---|---|---|---|
| PyCG (119) | 190 (91) | PyCG | 34 | 0 | 37.4 | 54.4 |
| | | F-VRA | 48 | 0 | 52.7 | 69.1 |
| PyFlow (335) | 1,067 (379) | PyFlow | 91 | 0 | 24.0 | 38.7 |
| | | F-VRA | 197 | 5 | 52.0 | 67.8 |
| JARVIS (337) | 1,112 (403) | JARVIS | 90 | 4 | 22.3 | 36.2 |
| | | F-VRA | 209 | 7 | 51.9 | 67.5 |

Table 11 removes the failures by scoring each baseline only on the applications it completed, with F-VRA on the same queries. The F1 of every baseline rises, PyCG's from 13.2 to 54.4, PyFlow's from 31.9 to 38.7 and JARVIS's from 31.4 to 36.2, but F-VRA still finds more paths in every subset. On the applications PyCG completes, F-VRA finds 14 more reachable queries without any false positive. On the applications PyFlow or JARVIS completes, it finds more than twice as many, 197 against 91 and 209 against 90, at the cost of five and three more false positives, and its recall is 28 and 30 points higher. The gap therefore does not come from failed runs. It comes from calls that the baselines cannot resolve even when they finish, which Section 1.3 examines.

A reported path is useful only if an analyst can check it. Fig. 27a shows how the steps of the 238 true witness paths of T1 were resolved.

![Figure 27. Witness steps, implicit-call mechanisms and false positives of T1.](figures/rq1/figure-27.png)

**Figure 27. Witness steps, implicit-call mechanisms and false positives of T1.**

The witness paths are short and match the labels. Their median length is four calls, one less than the reference paths, and 218 of them, or 92%, end at the same vulnerable function as the reference path. In 172 witnesses, 72% of the total, at least one step was resolved through an inferred value rather than by name. Most often this is a receiver whose class F-VRA derived from the value assigned to it, which accounts for 841 steps; constructors account for 98 steps, callbacks for 71 and properties for 25. Only 188 of the 1,225 steps are plain calls by name. Each step names the file and line of the call, so an analyst can verify the path by reading a few lines per step, and the kind of each step shows which steps rest on inferred values.

A Django query shows what such a path looks like. The application defines a view BadgeWearAddView, and the CVE affects the upload handler MemoryFileUploadHandler.handle_raw_input. The witness has six steps after the entry point. The view reads request.POST, a property of Django's request class, which F-VRA resolves because its framework rule gives the request parameter of a view that class. The property calls _load_post_and_files on the request, which calls parse_file_upload, which calls the parse and _parse methods of a MultiPartParser, which finally calls handle_raw_input on the upload handler. Every step is resolved through a property or a receiver, and neither PyFlow nor JARVIS finds this path.

In practice, F-VRA would run after an SCA tool and decide which of its alerts to examine first. Table 12 applies F-VRA to the alerts of each SCA tool and keeps the alerts for which it reports a path.

**Table 12. SCA alerts before and after filtering by F-VRA.**

| SCA tool | Alerts | Reachable alerts | Precision before | Alerts kept | Alerts removed | Precision after | Reachable alerts removed |
|---|---|---|---|---|---|---|---|
| OSV-Scanner | 1,264 | 476 | 37.7 | 253 | 80.0% | 93.7 | 239 (50.2%) |
| pip-audit | 1,224 | 471 | 38.5 | 248 | 79.7% | 95.2 | 235 (49.9%) |
| Semgrep SC | 1,252 | 467 | 37.3 | 246 | 80.4% | 93.5 | 237 (50.7%) |
| Snyk | 1,260 | 474 | 37.6 | 252 | 80.0% | 93.7 | 238 (50.2%) |

The effect is the same for all four SCA tools. F-VRA keeps one alert in five, between 246 and 253 alerts per tool, and between 93.5% and 95.2% of the kept alerts are reachable, against 37–39% before filtering. The four tools differ by at most 40 alerts and nine reachable alerts, so the choice of SCA tool hardly matters once F-VRA filters its output. Fig. 28 shows the same result as the composition of the alerts of each tool.

![Figure 28. SCA alerts kept and filtered by F-VRA, for each SCA tool.](figures/rq1/figure-28.png)

**Figure 28. SCA alerts kept and filtered by F-VRA, for each SCA tool.**

Fig. 28 shows what the filter removes. The white part of each bar, the unreachable alerts without a path, is by far the largest: F-VRA removes 98% of the unreachable alerts of every SCA tool, between 741 and 772 alerts per tool, and keeps between 12 and 16 of them. The hatched part shows the cost of this filter. Between 235 and 239 reachable alerts per tool are removed together with the unreachable ones, about as many as are kept. The filter thus removes almost all false alerts, but only half of the true ones survive it.

Fig. 29 follows all 1,270 queries through three stages: whether any SCA tool alerts on them, how they are labelled and what F-VRA decides. It also breaks the decisions of F-VRA down further, separating the true paths that PyFlow also finds and, for the reachable queries that F-VRA misses, where the path breaks.

![Figure 29. Flow of all queries from SCA alert to the decision of F-VRA.](figures/rq1/figure-29.png)

**Figure 29. Flow of all queries from SCA alert to the decision of F-VRA.**

Almost every query passes the first stage: the SCA tools together alert on 1,264 queries, and the six without an alert are queries whose environment was not scanned. Of the 1,264 alerts, F-VRA reports a path for 253, of which 237 are reachable, and it finds one further reachable query among the six that no SCA tool alerts on. Of its 238 true paths, 91 are also found by PyFlow and 147 are not. The 1,016 queries without a path are mostly correct: 774 are unreachable. The other 242 are the reachable queries that F-VRA misses. The largest share of them, 86 queries, have a path that leaves the analysed scope, and most of the others break at a call inside a package, either an implicit one in 56 queries or an explicit one in 35. Section 1.3 examines these breaks.

Because half of the reachable alerts lose their path, F-VRA is suited to ordering alerts rather than discarding them. Consider an analyst who reviews the alerts of any SCA tool one by one. In a random order, the first 253 alerts contain on average 95 reachable ones, and in severity order 102. If the 253 alerts with a path come first, they contain 237, half of all reachable alerts. To find half of the reachable alerts, the analyst reviews 257 alerts in this order, against 601 in severity order and 633 in a random order. Discarding the alerts without a path, however, would lose half of the reachable alerts. The loss is 59–61% for critical and high-severity alerts and 42–44% for moderate and low ones, in line with the lower recall for the more severe CVEs in Table 17, and among critical alerts the precision after filtering is only 73%.

Fig. 30 shows how this order appears to a developer. The F-VRA extension lists the dependency alerts of the application and marks, for each of them, whether a call path to a vulnerable function was found.

![Figure 30. F-VRA extension displaying all dependency vulnerability findings and their function-level reachability results.](figures/rq1/figure-30.png)

**Figure 30. F-VRA extension displaying all dependency vulnerability findings and their function-level reachability results.**

In summary, F-VRA detects reachable vulnerable functions with a precision of 93.7% and a recall of 49.6%. Its F1 of 64.9 is the highest of all tools, and it completes every application. It finds every reachable query that PyCG or PyFlow finds and all but one that JARVIS finds, and each reported path names the file and line of every call. As a filter on SCA alerts, it raises precision from 37–39% to about 94% for every SCA tool, but the alerts without a path still hold half of the reachable ones, so it is suited to ordering alerts rather than discarding them.

### 1.2. Computational Cost and Package-Fact Reuse

Table 13 and Fig. 31 give the elapsed wall-clock time per application. For F-VRA, we distinguish two settings. With facts stored, the facts of every package are already in the store and only linking runs. From scratch, F-VRA also extracts the facts of the application and of every package in its scope. For the baselines, we report all runs and the completed runs only.

**Table 13. Elapsed seconds per application.**

| Tool and setting | Median | p90 | p95 | Max | Total (h) |
|---|---|---|---|---|---|
| F-VRA, facts stored | 0.25 | 1.8 | 2.7 | 37.4 | 0.11 |
| F-VRA, from scratch | 1.43 | 9.8 | 36.0 | 146.0 | 0.61 |
| JARVIS, all runs | 4.95 | 27.1 | 604.9 | 620.3 | 4.27 |
| JARVIS, completed runs | 4.50 | 20.0 | 26.7 | 275.8 | 0.89 |
| PyFlow, all runs | 106.5 | 403.1 | 608.1 | 718.6 | 16.8 |
| PyFlow, completed runs | 90.2 | 293.4 | 356.1 | 600.7 | 12.8 |
| PyCG, all runs | 199.1 | 620.2 | 669.3 | 1,717.4 | 32.3 |
| PyCG, completed runs | 58.1 | 455.8 | 567.0 | 1,186.4 | 4.7 |

Even from scratch, F-VRA analyses a median application in 1.4 seconds. JARVIS is the fastest baseline and needs 5.0 seconds, about three and a half times as long; PyFlow needs about 75 times and PyCG about 140 times as long. The difference holds across the distribution shown in Fig. 31: nine applications in ten take less than 10 seconds with F-VRA from scratch, against 27 seconds with JARVIS and 403 seconds with PyFlow. Over all 358 applications, F-VRA needs 0.61 hours, against 4.3 hours for JARVIS, 16.8 hours for PyFlow and 32.3 hours for PyCG. Most of the time of JARVIS goes into the 19 applications on which it reaches the time limit. Restricting the baselines to their completed runs favours them, since it leaves out the applications on which they ran out of time, and F-VRA remains faster even then.

Most of F-VRA's time goes into extracting package facts, which takes 0.45 of the 0.61 hours, while linking all applications takes 0.11 hours. Linking time follows the amount of code that is reached. Across applications, it correlates more strongly with the number of functions reached, with a Spearman's ρ of 0.88, than with the number of packages loaded, with a ρ of 0.64. A median application reaches 233 functions, and the largest reaches 10,406 and needs 37 seconds.

![Figure 31. Elapsed time per application.](figures/rq1/figure-31.png)

**Figure 31. Elapsed time per application.**

Package facts do not depend on the application, so the facts of a package release are extracted once, however many applications use it. Table 14 counts how often a release use is served from the store, that is, how often an application needs a release whose facts an earlier application already required. In the evaluation, a release is a wheel archive identified by its SHA-256 digest; in the simulation, it is a pair of distribution and version read from a lock file. F-VRA keys its store by the content of each import package, which can only merge more releases than either count, so both counts are lower bounds on reuse. The share of reuse depends on how much of each environment is analysed. In the analysed scope, which holds only the vulnerable package and its dependents, applications rarely share a release, and 30% of the uses are served from the store; extraction then takes 0.35 hours instead of 0.45. Over the whole installed environments of the same applications, three uses in four are served from the store, because applications share many common packages. Of the 7,845 distinct releases, 3,365 are used by at least two applications.

**Table 14. Reuse of package facts.**

| Corpus and scope | Applications | Release uses | Distinct releases | Uses served from the store | Releases used by ≥ 2 apps |
|---|---|---|---|---|---|
| Evaluation, analysed scope | 358 | 1,858 | 1,296 | 30.2% | 249 |
| Evaluation, whole environment | 358 | 33,568 | 7,845 | 76.6% | 3,365 |
| Locked environments, 350 apps, simulated | 350 | – | – | 73.0% | – |
| Locked environments, 899 apps, simulated | 899 | 72,739 | 13,367 | 81.6% | 5,773 |

The simulation over 899 real lock files in Fig. 32 shows how reuse grows with the number of applications. Applications are added in random order, and the share of uses served from the store rises quickly at first and then levels off: it reaches 73% after 350 applications and 82% after 899. The estimated extraction time falls by 62% and 74% respectively compared with analysing each application alone. Linking cannot be shared in the same way, since it depends on the application, but at a median of 0.25 seconds it is not the dominant cost.

![Figure 32. Reuse of package facts over 899 lock files: (a) share of release uses served from the store, (b) cumulative fact-extraction time with and without the store.](figures/rq1/figure-32.png)

**Figure 32. Reuse of package facts over 899 lock files: (a) share of release uses served from the store, (b) cumulative fact-extraction time with and without the store.**

Reuse could also be obtained in another way: by storing a precomputed call graph for each package instead of its facts. Section III-2 argued against this, because whether a call inside a package happens depends on the values the application supplies. Table 15 and Fig. 33 test this choice with linking configurations that differ only in how calls are resolved. The comparison of T1 with S1 isolates the design choice: S1 uses the same facts and the same linker as T1 and in addition adds the precomputed call edges of each package.

**Table 15. Linking configurations of F-VRA.**

| Config. | Value inference | Package graphs | Name fallback | TP | FP | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| S0 |  | ✓ |  | 111 | 4 | 96.5 | 23.1 | 37.3 |
| N |  | ✓ | tail | 127 | 4 | 96.9 | 26.5 | 41.6 |
| S2-5 |  | ✓ | imported | 200 | 42 | 82.6 | 41.7 | 55.4 |
| S4-5 |  | ✓ | all | 235 | 102 | 69.7 | 49.0 | 57.5 |
| S1 | ✓ | ✓ |  | 249 | 43 | 85.3 | 51.9 | 64.5 |
| S3-5 | ✓ | ✓ | imported | 266 | 63 | 80.9 | 55.4 | 65.8 |
| T1 (F-VRA) | ✓ |  |  | 238 | 16 | 93.7 | 49.6 | 64.9 |
| T3-3 | ✓ |  | imported | 258 | 33 | 88.7 | 53.7 | 66.9 |

The columns describe how each configuration resolves a call. With value inference, a call is resolved through the values that reach its receiver, callback or parameters. With package graphs, the precomputed call edges of each package are added. A name fallback links a call that remains open to every function with the same name, either among the packages the calling module imports or among all packages, provided that no more functions carry that name than the number after the dash in the configuration's name. N instead links a dotted call that it cannot resolve to the package functions whose qualified name ends in the same name.

Adding the package graphs to T1 changes its answers in one direction only. S1 finds every path that T1 finds, plus 11 true paths in 10 applications, and it also reports 27 false paths in 11 applications. Every one of these 38 additional paths uses at least one precomputed edge. Twenty of the 27 false paths go through the same edge: a call inside the Elasticsearch transport that the package graph resolves to the aiohttp client through the transport's aiohttp node. The edge is correct for the package, which makes this call when it is configured to use aiohttp. In these applications, however, the labels record no path from the application to aiohttp. A precomputed edge holds for every caller of the package, whereas whether the call happens depends on how the application uses the package. The two configurations reach almost the same F1, 64.9 and 64.5, but T1 does so with 27 fewer false positives, 63% fewer than S1, and it is right on 27 of the 38 queries on which the two disagree.

![Figure 33. True and false paths reported by each linking configuration.](figures/rq1/figure-33.png)

**Figure 33. True and false paths reported by each linking configuration.**

The 90 reachable paths that leave the analysed slice raise the question of whether F-VRA should analyse the whole installed environment instead. Table 16 compares the two scopes for T1 and for the two configurations closest to it. In the whole-environment run, the packages of the slice and the packages that hold an entry point keep their exact installed versions, while the releases of every other package that share a major and minor version are analysed as one build. The release counts of the whole environment in Table 14 use the same builds.

**Table 16. Analysed slice against the whole installed environment.**

| Config. | Scope | TP | FP | No answer | F1 | Out-of-slice paths found | Packages loaded | Seconds |
|---|---|---|---|---|---|---|---|---|
| T1 | slice | 238 | 16 | 0 | 64.9 | 4 | 2 | 0.25 |
| T1 | whole environment | 244 | 21 | 17 | 65.5 | 12 | 30 | 2.27 |
| S1 | slice | 249 | 43 | 0 | 64.5 | 5 | 2 | 0.27 |
| S1 | whole environment | 252 | 48 | 38 | 64.6 | 11 | 32 | 3.16 |
| T3-3 | slice | 258 | 33 | 0 | 66.9 | 6 | 2 | 0.24 |
| T3-3 | whole environment | 261 | 28 | 40 | 67.9 | 11 | 34 | 2.59 |

Packages loaded and elapsed seconds are medians per application. For T1, the whole environment loads 15 times as many packages and takes nine times as long per application, but it changes F1 by only 0.6 points. It finds 8 more of the 90 paths that leave the slice and 6 more true paths in total, but it also adds 5 false paths, and 17 queries lose their answer because 3 applications hit the 4 GB memory limit. The other two configurations show the same pattern. Most of the 90 out-of-slice paths remain out of reach even with the whole environment, because they also cross the implicit calls discussed in Section 1.3. Restricting the scope is therefore a sound default, and the scope is not the main obstacle to recall.

In summary, F-VRA analyses a median application in 1.4 seconds from scratch and 0.25 seconds when package facts are stored. This is faster than all three call-graph tools, by a factor of about three and a half against JARVIS and by two orders of magnitude against PyFlow and PyCG, and its linking time follows the amount of code reached. Package facts are reused across applications: three in four package uses in whole environments are served from the store, and the share grows with the number of applications. Analysing the whole environment instead of the vulnerable slice costs nine times more and adds less than one point of F1. Reusing facts instead of precomputed package call graphs also keeps precision, since adding the package graphs in S1 finds 11 more true paths but reports 27 more false ones.

### 1.3. Causes of Missed and False Paths

Table 17 breaks recall down by properties of the reference path. Besides F-VRA and the baselines, the table includes two variants from Table 15: S1, which adds precomputed package call graphs, and N, which resolves calls by their names and links a dotted call it cannot resolve to the package functions whose qualified name ends in the same name.

**Table 17. Recall by property of the reference path.**

| Property | Value | n | F-VRA | S1 | N | PyFlow | JARVIS | PyCG | Import check |
|---|---|---|---|---|---|---|---|---|---|
| Dependency | direct | 434 | 48.8 | 51.2 | 28.8 | 19.8 | 20.0 | 7.8 | 80.2 |
|  | transitive | 46 | 56.5 | 58.7 | 4.3 | 10.9 | 6.5 | 0.0 | 15.2 |
| Calls on path | 0–1 | 71 | 97.2 | 97.2 | 90.1 | 80.3 | 80.3 | 40.8 | 98.6 |
|  | 2–3 | 45 | 73.3 | 73.3 | 48.9 | 35.6 | 22.2 | 6.7 | 95.6 |
|  | 4–6 | 98 | 58.2 | 62.2 | 30.6 | 10.2 | 14.3 | 2.0 | 89.8 |
|  | 7–9 | 55 | 45.5 | 49.1 | 16.4 | 10.9 | 3.6 | 0.0 | 85.5 |
|  | ≥10 | 211 | 25.6 | 28.0 | 0.9 | 0.9 | 3.3 | 0.0 | 50.7 |
| Implicit calls on path | 0 | 172 | 83.7 | 86.0 | 61.0 | 48.8 | 45.9 | 19.8 | 94.2 |
|  | 1 | 76 | 46.1 | 48.7 | 18.4 | 6.6 | 10.5 | 0.0 | 85.5 |
|  | 2–3 | 94 | 31.9 | 35.1 | 7.4 | 2.1 | 3.2 | 0.0 | 75.5 |
|  | ≥4 | 138 | 21.0 | 22.5 | 0.7 | 0.0 | 0.0 | 0.0 | 41.3 |
| Path within analysed scope | yes | 390 | 60.0 | 62.6 | 32.3 | 23.3 | 23.1 | 8.7 | 80.5 |
|  | no | 90 | 4.4 | 5.6 | 1.1 | 0.0 | 0.0 | 0.0 | 45.6 |
| Severity | critical | 27 | 40.7 | 51.9 | 22.2 | 3.7 | 25.9 | 3.7 | 63.0 |
|  | high | 159 | 39.0 | 42.8 | 12.6 | 8.8 | 9.4 | 1.9 | 72.3 |
|  | moderate | 237 | 55.7 | 56.5 | 34.2 | 27.0 | 24.1 | 11.4 | 75.1 |
|  | low | 57 | 57.9 | 57.9 | 35.1 | 21.1 | 19.3 | 5.3 | 78.9 |

The reachable paths in the dataset are long. Of the 480 reference paths, 211 contain ten calls or more, and 308 contain at least one implicit call, that is, a call made by a framework or by the runtime rather than written in the source, such as a middleware layer invoking the next one or a server invoking a registered handler. Every tool finds short paths: for paths of at most one call, recall ranges from 80% for PyFlow and JARVIS to 97% for F-VRA. The tools differ in how fast recall falls as paths grow. Between paths without an implicit call and paths with four or more, F-VRA falls from 84% to 21%, whereas PyFlow falls from 49% to 0%, JARVIS from 46% to 0% and the name-only variant N from 61% to 0.7%. For paths of ten calls or more, F-VRA still finds one in four, against about one in thirty for JARVIS and fewer than one in a hundred for PyFlow and N. The advantage of F-VRA is thus largest exactly where paths cross implicit calls, because it follows the objects that the application passes to the framework, while the call-graph tools lose the path at the first call they cannot resolve.

The same mechanism explains why transitive dependencies are not harder for F-VRA than direct ones. When values flow across package boundaries, a path through an intermediate package is resolved in the same way as a path inside the application, and F-VRA finds 26 of the 46 transitive paths. N, which cannot follow such values, finds two of them, JARVIS three and PyFlow five. The import check shows the opposite pattern: it finds 80% of the direct paths but only 15% of the transitive ones, because an application seldom imports the packages it reaches indirectly.

Two properties limit recall independently of the analysis. First, 90 reachable paths pass through an installed package outside the analysed scope. No tool restricted to that scope can follow them, and F-VRA finds four of them through another path; Section 1.2 measures what a wider scope recovers. Second, recall is 39–41% for critical and high-severity CVEs and 56–58% for moderate and low ones. We did not examine the cause of this difference and report it without interpretation.

Table 17 shows where recall falls, and the following analysis looks at the individual queries. For each reachable query that T1 misses, we followed the reference path from the entry point and recorded the first call that T1 does not take. To locate this call, T1 was run again on the application with a limit of 400 seconds instead of 120, and the last function of the reference path that it reaches marks the break. The right-hand column of Fig. 29 places these misses in the flow of all 1,270 queries, and Fig. 27b groups the implicit calls by mechanism.

A third of the misses are a matter of scope rather than of the analysis: the reference path passes through an installed package that the analysed slice leaves out. Of the remaining 156 misses, 82 break at an implicit call and 74 at an explicit one. Package code accounts for 91 of the breaks and application code for 65, since packages are where frameworks place their dispatch logic.

The labeller's notes on the missing call point to a few recurring mechanisms, shown in Fig. 27b. We grouped the notes by keywords such as “middleware” or “self.app”, “registry” or “settings”, and “thread” or “callback”, taking the first group whose keywords appear in a note, so the groups are approximate. The most frequent mechanism, in 23 queries, is the middleware chain of ASGI frameworks, in which each layer stores the next one in self.app and calls it. For example, in an application that adds CORSMiddleware to a Starlette application, Starlette builds the middleware stack at startup and makes ExceptionMiddleware the self.app of the CORS layer; T1 does not follow this assignment and loses the path at CORSMiddleware.__call__. Other mechanisms are handlers or classes looked up in a registry or a settings table, which break 20 implicit and 16 explicit calls, callbacks run by threads, schedulers or event loops, which break 14, and the __await__ and __aenter__ protocols of asynchronous objects, which break 10. For 52 of the explicit calls that break, the note names no recurring mechanism. These are the cases that the framework rules of F-VRA do not yet cover, and they indicate where further rules would add most recall.

The breaks above show where paths are lost, and an ablation shows which mechanisms keep the other paths connected. Table 18 and Fig. 34 remove one mechanism of T1 at a time, to measure how much each contributes.

**Table 18. Ablation of T1.**

| Mechanism removed | TP | FP | F1 | ΔF1 |
|---|---|---|---|---|
| Value inference, link by names only | 83 | 1 | 29.4 | +35.4 |
| Callbacks and decorator wrappers | 187 | 9 | 55.3 | +9.5 |
| Binding arguments to parameters | 191 | 4 | 56.6 | +8.3 |
| Argument values across package boundaries | 214 | 16 | 60.3 | +4.6 |
| Framework rules | 226 | 16 | 62.6 | +2.2 |
| Declared parameter types | 236 | 9 | 65.1 | −0.3 |

ΔF1 is the F1 of T1 minus that of the variant, in points. Inferring the values that reach a call is what finds most paths: without it, T1 keeps only 83 of its 238 true positives and loses 35.4 points of F1. The next three mechanisms each add between 4.6 and 9.5 points. Following functions passed as arguments and through decorators adds 51 paths, and binding arguments to parameters adds 47; each also adds a few false positives. Letting argument values cross package boundaries adds 24 paths without any false positive. None of these 24 paths is found by a configuration that links calls by name alone, which supports the decision to resolve calls inside packages with the values the application provides. The framework rules add 12 paths, again without a false positive.

One mechanism makes no difference. Declared parameter types add two paths and seven false positives, so removing them changes F1 by only 0.3 points. Fig. 34 orders the mechanisms by the F1 they contribute and shows that value inference alone accounts for more F1 than all the other mechanisms together.

![Figure 34. F1 lost when one mechanism of T1 is removed.](figures/rq1/figure-34.png)

**Figure 34. F1 lost when one mechanism of T1 is removed.**

False positives. T1 reports 16 false paths in 10 applications, shown in Fig. 27c. Half of them are near misses: queries whose labeller found a path that stops at a condition the application never meets. Since F-VRA ignores branch conditions, such paths are its expected failure mode. Near misses are 61 of the 790 unreachable queries, and T1 reports a path for 13% of them, against 1.1% of the other 729 unreachable queries. Two Gradio queries illustrate the pattern. F-VRA follows the launch of the Gradio interface into App.create_app and then into attach_oauth, which adds mocked OAuth routes. In both applications this call sits below a condition on whether the application uses OAuth, and the module it imports fails to load because a dependency is not installed, so the routes are never added. The other false paths are concentrated: six of them come from one application and concern urllib3. Its labeller found that no installed package calls requests below an entry point, whereas F-VRA reaches urllib3 through requests. These six paths share one decision about one application rather than being six independent errors. The four false paths of JARVIS fall on other queries than those of T1, and one of them is also a near miss.

The other configurations in Table 15 show which resolution mechanisms create false paths, and Fig. 33 reads them along two axes. Along the first axis, value inference adds mostly true paths. Starting from S0, which links calls by name and uses the package graphs, S1 adds value inference and gains 138 true paths for 39 false ones, about one false path for every 3.5 true ones. Along the second axis, the name fallback trades precision for recall, and the trade grows with the packages the guess may draw from. From S0, the fallback among imported packages in S2-5 gains 89 true paths for 38 false ones, and the fallback among all packages in S4-5 gains 124 true paths for 98 false ones, almost one false path for each true one. The tail rule of N is the most cautious variant: it adds 16 true paths and no false one, but it leaves N far below the configurations with value inference.

On top of value inference, the name fallback adds about one false path for each true one: from T1 to T3-3 it adds 20 true and 17 false paths, and from S1 to S3-5 17 true and 20 false paths. T3-3 reaches the highest F1 of all configurations, 66.9, two points above T1, but it doubles the false positives. We keep T1 as the main configuration because, among the configurations with value inference, it has the lowest false-positive rate, 2.0% of the unreachable queries, so that a reported path can be trusted.

In summary, paths break mainly where the analysed scope ends and where a framework or the runtime makes a call on the application's behalf, notably in ASGI middleware chains, registries and callbacks run by threads or event loops. Inferring the values that reach a call keeps most of the other paths connected. False paths come mainly from branch conditions that F-VRA does not evaluate, while precomputed package graphs and name-based guessing would add further false paths at a rate close to one per true path gained.

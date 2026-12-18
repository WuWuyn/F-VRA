# VI. Results

All results are computed on the v16 reachability dataset: 1,270 labelled queries from 358 applications, of which 480 are reachable and 790 unreachable. Unless stated otherwise, F-VRA and the call-graph baselines analyse the same scope: the application, the vulnerable package and the installed packages that depend on it. A query on which a tool gives no answer, because it timed out, failed, ran out of memory, had no rule or did not scan the environment, is counted as not detected. Precision, recall and F1 are given in percent.

We compare the tools at three levels. First, we report the aggregate scores of each tool. Second, we compare the queries the tools detect, to see whether one tool finds what another misses. Third, we break the scores down by properties of the query and of the application, to explain where the differences come from. Each comparison is stated as a difference in counts or in points of F1 on the same queries.

## 1. RQ1: Effectiveness

### 1.1 Overall Detection

Table 1 and Fig. 6 compare F-VRA with the four SCA tools, the import check, the reachability rules of Semgrep, PyCG and PyFlow. The tools fall into three groups that differ in how they trade precision for recall.

**Table 1.** Detection results on 1,270 queries (480 reachable).

| Tool | TP | FP | FN | No answer (reach. / unreach.) | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| OSV-Scanner | 476 | 788 | 4 | 4 / 2 | 37.7 | 99.2 | 54.6 |
| pip-audit | 471 | 753 | 9 | 4 / 2 | 38.5 | 98.1 | 55.3 |
| Semgrep SC (dependency) | 467 | 785 | 13 | 4 / 2 | 37.3 | 97.3 | 53.9 |
| Snyk | 474 | 786 | 6 | 4 / 2 | 37.6 | 98.8 | 54.5 |
| Import check | 355 | 372 | 125 | 0 / 0 | 48.8 | 74.0 | 58.8 |
| Semgrep SC (reachability rules) | 60 | 7 | 420 | 141 / 272 | 89.6 | 12.5 | 21.9 |
| PyCG | 34 | 0 | 446 | 389 / 691 | 100.0 | 7.1 | 13.2 |
| PyFlow | 91 | 0 | 389 | 101 / 102 | 100.0 | 19.0 | 31.9 |
| **F-VRA (T1)** | **238** | **16** | **242** | 0 / 0 | **93.7** | **49.6** | **64.9** |

The first group consists of the four SCA tools, which match the installed version against the affected range of each advisory. They behave almost identically. Each alerts on at least 97% of the reachable queries, but only 37–39% of their alerts concern a reachable vulnerable function. In practice, an analyst who receives the 1,264 alerts of OSV-Scanner must examine 788 alerts whose vulnerable function the application cannot call. The few reachable queries the SCA tools miss come from four queries whose environment was not scanned and from differences between advisory databases: pip-audit misses five further reachable queries, Semgrep nine and Snyk two. Checking whether the application imports the vulnerable package belongs to the same group. It removes about half of the false alerts (372 instead of 753–788), but it also loses a quarter of the reachable queries, and its precision stays below 50%.

The second group consists of the tools that search for a call path: PyCG, PyFlow and the reachability rules of Semgrep. They report almost no false path, but they find few. PyCG finds 7.1% and PyFlow 19.0% of the reachable queries. Semgrep's rules are precise (89.6%), yet 413 queries have no rule at all, so they cover only a small part of the CVEs in the dataset.

F-VRA lies between the two groups. It keeps the precision of the path-based tools (93.7%) while finding 238 reachable queries, 2.6 times as many as PyFlow. About one of its reported paths in sixteen is false, against more than one alert in two for the SCA tools. Its F1 is the highest of all tools: 9.6 points above the best SCA tool, 6.1 above the import check, 33.0 above PyFlow and 51.7 above PyCG. Fig. 6 shows the same contrast as the composition of the answers. The SCA tools report almost every unreachable query; PyCG and PyFlow leave a large share of the queries without an answer; F-VRA answers every query and answers almost all unreachable queries correctly.

**Do the tools find the same queries?** The tools that report paths do not complement F-VRA. Every one of the 91 reachable queries found by PyFlow and of the 34 found by PyCG is also found by F-VRA, which finds 146 reachable queries that neither of them finds. Semgrep's rules are the only path-based tool with detections of their own: 23 of their 60 true positives are not found by F-VRA. Together, F-VRA, PyCG, PyFlow and Semgrep's rules find 261 of the 480 reachable queries, so 219 reachable queries are found by no tool that reports a path. The import check behaves differently. It flags 160 reachable queries that F-VRA misses, but it cannot tell them apart from its 372 false alerts. Conversely, F-VRA finds 43 reachable queries that the import check misses, 22 of them in transitive dependencies, which an application reaches without importing the vulnerable package.

**Is detection spread across applications?** Of the 358 applications, 178 have at least one reachable query. F-VRA finds every reachable query of 69 of them, some of 26, and none of 83. PyFlow finds all of them in 35 applications and none in 127. False positives are concentrated: 348 applications receive no false path, and six of the 16 false paths come from a single application (Section 1.4). The scores do not depend on a few large applications either. The ten applications with the most reachable queries hold 143 of them; without these applications, F-VRA reaches a precision of 92.1% and a recall of 44.8% (F1 60.3), close to its overall scores.

### 1.2 Failures of the Call-Graph Tools

Part of the low recall of PyCG and PyFlow comes from runs that do not finish (Table 2). The question is whether F-VRA's advantage is due to these failures or to the way calls are resolved.

**Table 2.** Outcome of the analysis per application.

| Tool | Completed | Timeout | Error | Memory limit | Queries without answer |
|---|---:|---:|---:|---:|---:|
| PyCG | 119 | 141 | 80 | 18 | 1,080 |
| PyFlow | 335 | 23 | 0 | 0 | 203 |
| F-VRA (T1) | 358 | 0 | 0 | 0 | 0 |

PyCG completes only one application in three. Most of its errors are internal: 53 of the 80 are an `IndexError`, and 16 others are syntax or indentation errors in a single file, which stop the whole analysis. PyFlow completes 335 applications but times out on 23, which leaves 203 queries without an answer. F-VRA completes every application. It skips a file that it cannot parse instead of stopping, and it finishes the largest application in 37 seconds (Section 2.1).

**Table 3.** Detection on the applications each baseline completed.

| Applications completed by | Queries (reach.) | Tool | TP | FP | Recall | F1 |
|---|---:|---|---:|---:|---:|---:|
| PyCG (119) | 190 (91) | PyCG | 34 | 0 | 37.4 | 54.4 |
| | | F-VRA | 48 | 0 | 52.7 | 69.1 |
| PyFlow (335) | 1,067 (379) | PyFlow | 91 | 0 | 24.0 | 38.7 |
| | | F-VRA | 197 | 5 | 52.0 | 67.8 |

Table 3 removes the failures by scoring each baseline only on the applications it completed, with F-VRA on the same queries. The scores of the baselines rise, PyCG's F1 from 13.2 to 54.4 and PyFlow's from 31.9 to 38.7, but F-VRA still finds more paths in both subsets. On the applications PyCG completes, F-VRA finds 14 more reachable queries without any false positive. On the applications PyFlow completes, it finds more than twice as many (197 against 91) at the cost of five false positives, and its recall is 28 points higher. The gap therefore does not come from failed runs. It comes from calls that the baselines cannot resolve even when they finish, which the next sections examine.

### 1.3 What Makes a Path Hard to Find

Table 4 and Fig. 7 break recall down by properties of the reference path. Besides F-VRA (T1), the table includes two variants from Section 1.7: S1, which adds precomputed package call graphs, and N, which follows only the calls the package graphs resolve by name and, when a name cannot be resolved, takes the functions of the named package whose names end in the same way.

**Table 4.** Recall by property of the reference path.

| Property | Value | n | F-VRA (T1) | S1 | N | PyFlow | PyCG | Import check |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Dependency | direct | 434 | 48.8 | 51.2 | 28.8 | 19.8 | 7.8 | 80.2 |
| | transitive | 46 | 56.5 | 58.7 | 4.3 | 10.9 | 0.0 | 15.2 |
| Calls on reference path | 0–1 | 71 | 97.2 | 97.2 | 90.1 | 80.3 | 40.8 | 98.6 |
| | 2–3 | 45 | 73.3 | 73.3 | 48.9 | 35.6 | 6.7 | 95.6 |
| | 4–6 | 98 | 58.2 | 62.2 | 30.6 | 10.2 | 2.0 | 89.8 |
| | 7–9 | 55 | 45.5 | 49.1 | 16.4 | 10.9 | 0.0 | 85.5 |
| | ≥10 | 211 | 25.6 | 28.0 | 0.9 | 0.9 | 0.0 | 50.7 |
| Implicit calls on reference path | 0 | 172 | 83.7 | 86.0 | 61.0 | 48.8 | 19.8 | 94.2 |
| | 1 | 76 | 46.1 | 48.7 | 18.4 | 6.6 | 0.0 | 85.5 |
| | 2–3 | 94 | 31.9 | 35.1 | 7.4 | 2.1 | 0.0 | 75.5 |
| | ≥4 | 138 | 21.0 | 22.5 | 0.7 | 0.0 | 0.0 | 41.3 |
| Reference path within analysed scope | yes | 390 | 60.0 | 62.6 | 32.3 | 23.3 | 8.7 | 80.5 |
| | no | 90 | 4.4 | 5.6 | 1.1 | 0.0 | 0.0 | 45.6 |
| CVE severity | critical | 27 | 40.7 | 51.9 | 22.2 | 3.7 | 3.7 | 63.0 |
| | high | 159 | 39.0 | 42.8 | 12.6 | 8.8 | 1.9 | 72.3 |
| | moderate | 237 | 55.7 | 56.5 | 34.2 | 27.0 | 11.4 | 75.1 |
| | low | 57 | 57.9 | 57.9 | 35.1 | 21.1 | 5.3 | 78.9 |

The reachable paths in the dataset are long. Of the 480 reference paths, 211 contain ten calls or more, and 308 contain at least one implicit call, that is, a call made by a framework or by the runtime rather than written in the source, such as a middleware layer invoking the next one or a server invoking a registered handler. Every tool finds short paths: for paths of at most one call, recall ranges from 80% for PyFlow to 97% for F-VRA. The tools differ in how fast recall falls as paths grow. Between paths without an implicit call and paths with four or more, F-VRA falls from 84% to 21%, whereas PyFlow falls from 49% to 0% and the name-only variant N from 61% to 0.7%. For paths of ten calls or more, F-VRA still finds one in four, against fewer than one in a hundred for PyFlow and N. The advantage of F-VRA is thus largest exactly where paths cross implicit calls, because it follows the objects that the application passes to the framework, while a name-based analysis loses the path at the first call it cannot name.

The same mechanism explains why transitive dependencies are not harder for F-VRA than direct ones. When values flow across package boundaries, a path through an intermediate package is resolved in the same way as a path inside the application, and F-VRA finds 26 of the 46 transitive paths (56.5%). N, which cannot follow such values, finds two of them, and PyFlow five. The import check shows the opposite pattern: it finds 80% of the direct paths but only 15% of the transitive ones, because an application seldom imports the packages it reaches indirectly.

Two properties limit recall independently of the analysis. First, 90 reachable paths pass through an installed package outside the analysed scope. No tool restricted to that scope can follow them, and F-VRA finds four of them through another path; Section 2.3 measures what a wider scope recovers. Second, recall is lower for critical and high-severity CVEs (39–41%) than for moderate and low ones (56–58%). We did not examine the cause of this difference and report it without interpretation.

**By package and by application framework.** Three packages, authlib, aiohttp and Django, account for 34% of the queries. Table 5 checks whether the results depend on them, and how they vary with the web framework of the application.

**Table 5.** Detection by vulnerable package and by application framework.

| Group | Value | Queries | Reach. | F-VRA P | F-VRA R | F-VRA F1 | PyFlow R | Import check F1 | SCA precision |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Package | authlib | 187 | 43 | 90.0 | 20.9 | 34.0 | 0.0 | 56.9 | 23.0 |
| | aiohttp | 130 | 52 | 97.1 | 65.4 | 78.2 | 11.5 | 57.9 | 40.0 |
| | django | 114 | 62 | 100.0 | 46.8 | 63.7 | 12.9 | 70.5 | 54.4 |
| | pyjwt | 92 | 20 | 87.5 | 70.0 | 77.8 | 0.0 | 81.8 | 21.7 |
| | python-multipart | 59 | 33 | 100.0 | 48.5 | 65.3 | 0.0 | 0.0 | 55.9 |
| | fastmcp | 54 | 0 | 0.0 | – | – | – | 0.0 | 0.0 |
| | other (93 packages) | 634 | 270 | 94.4 | 50.4 | 65.7 | 28.5 | 62.1 | 42.4 |
| Framework | FastAPI | 413 | 173 | 88.9 | 46.2 | 60.8 | 16.2 | 61.9 | 41.3 |
| | Django | 329 | 134 | 96.4 | 39.6 | 56.1 | 18.7 | 60.9 | 40.7 |
| | MCP server | 295 | 49 | 86.4 | 38.8 | 53.5 | 2.0 | 19.5 | 16.6 |
| | Flask | 151 | 82 | 100.0 | 81.7 | 89.9 | 35.4 | 69.3 | 55.0 |
| | other | 82 | 42 | 95.0 | 45.2 | 61.3 | 19.0 | 63.3 | 51.2 |

Outside the six packages with the most queries, F-VRA reaches an F1 of 65.7, almost the same as overall, so the main result is not driven by a few packages. The packages differ mainly in recall. F-VRA finds two thirds of the reachable aiohttp queries but only one in five for authlib. The authlib misses have a common cause. Applications create their OAuth clients by name, for example `oauth.register("github")`, and later call `oauth.github`, an attribute that authlib's registry creates on demand through `__getattr__`. Fourteen of the 22 authlib misses inside the analysed scope break at such an attribute, in four applications. For python-multipart, most reachable paths go through the middleware stack of Starlette: at least 26 of its 33 reference paths contain nine or more implicit calls. F-VRA still finds half of them, whereas PyFlow finds none and the import check reports none of the 59 queries. The 54 fastmcp queries contain no reachable query; every SCA tool alerts on all of them, the import check flags 51, and F-VRA reports four false paths.

Across frameworks, recall follows the number of implicit calls on the paths. F-VRA performs best on Flask applications (F1 89.9), where 59% of the reachable paths contain no implicit call, and worst on MCP servers (53.5), whose reachable paths contain a median of nine implicit calls. MCP servers are also where the SCA tools are least useful: only 16.6% of their alerts are reachable. F-VRA has a higher F1 than the import check on Flask applications and MCP servers, and an F1 one to five points lower on FastAPI, Django and the other frameworks. In those three groups, however, the import check reaches its F1 with a precision of 48–55%, against 89–96% for F-VRA.

Two properties of the dataset do not change these results. Queries whose environment could not be installed completely have a recall of 51.5%, against 47.7% for the others. Queries whose vulnerable function the labeller moved to another function (112) have a higher recall (64.3%) than those whose function was confirmed (47.4%).

### 1.4 Missed Paths and False Positives

The previous section showed where recall falls; this section looks at the individual queries. For each reachable query that T1 misses, we followed the reference path from the entry point and recorded the first call that T1 does not take (Table 6). To locate this call, T1 was run again on the application with a limit of 400 seconds instead of 120, and the last function of the reference path that it reaches marks the break. The right-hand column of Fig. 8 places these misses in the flow of all 1,270 queries, and Fig. 9(b) groups the implicit calls by mechanism.

**Table 6.** Where T1 loses the 242 reachable queries it misses.

| Where the path is lost | Queries | Share |
|---|---:|---:|
| Reference path leaves the analysed scope | 86 | 35.5% |
| Path breaks in package code at an implicit call | 56 | 23.1% |
| Path breaks in application code at an explicit call | 39 | 16.1% |
| Path breaks in package code at an explicit call | 35 | 14.5% |
| Path breaks in application code at an implicit call | 26 | 10.7% |

A third of the misses are a matter of scope rather than of the analysis: the reference path passes through an installed package that the analysed slice leaves out. Of the remaining 156 misses, 82 break at an implicit call and 74 at an explicit one. Package code accounts for more of the breaks (91) than application code (65), which is where frameworks place their dispatch logic.

The labeller's notes on the missing call point to a few recurring mechanisms (Fig. 9(b)). We grouped the notes by keywords, such as "middleware" or "self.app", "registry" or "settings", and "thread" or "callback", taking the first group whose keywords appear in a note; the groups are therefore approximate. The most frequent is the middleware chain of ASGI frameworks (23 queries), in which each layer stores the next one in `self.app` and calls it. For example, in an application that adds `CORSMiddleware` to a Starlette application, Starlette builds the middleware stack at startup and makes `ExceptionMiddleware` the `self.app` of the CORS layer; T1 does not follow this assignment and loses the path at `CORSMiddleware.__call__`. Other mechanisms are handlers or classes looked up in a registry or a settings table (20 implicit and 16 explicit calls), callbacks run by threads, schedulers or event loops (14), and the `__await__` and `__aenter__` protocols of asynchronous objects (10). For 52 of the explicit calls that break, the note names no recurring mechanism. These are the cases that the framework rules of F-VRA do not yet cover, and they indicate where further rules would add most recall.

**False positives.** T1 reports 16 false paths in 10 applications (Fig. 9(c)). Half of them (8) are near misses: queries whose labeller found a path that stops at a condition the application never meets. Since F-VRA ignores branch conditions, such paths are its expected failure mode. Near misses are 61 of the 790 unreachable queries, and T1 reports a path for 13% of them, against 1.1% of the other 729 unreachable queries. Two Gradio queries illustrate the pattern. F-VRA follows the launch of the Gradio interface into `App.create_app` and then into `attach_oauth`, which adds mocked OAuth routes. In both applications this call sits below a condition on whether the application uses OAuth, and the module it imports fails to load because a dependency is not installed, so the routes are never added. The other false paths are concentrated: six of them come from one application and concern urllib3. Its labeller found that no installed package calls `requests` below an entry point, whereas F-VRA reaches urllib3 through `requests`. These six paths share one decision about one application rather than being six independent errors.

### 1.5 Evidence

A reported path is useful only if an analyst can check it. Fig. 9(a) shows how the steps of the 238 true witness paths of T1 were resolved.

The witness paths are short and match the labels. Their median length is four calls, one less than the reference paths, and 218 of them (92%) end at the same vulnerable function as the reference path. In 172 witnesses (72%), at least one step was resolved through an inferred value rather than by name: most often a receiver, whose class F-VRA derived from the value assigned to it (841 steps in total), and less often a constructor (98), a callback (71) or a property (25). Only 188 of the 1,225 steps (15%) are plain calls by name. Each step names the file and line of the call, so an analyst can verify the path by reading a few lines per step, and the kind of each step shows which steps rest on inferred values.

A Django query shows what such a path looks like. The application defines a view `BadgeWearAddView`, and the CVE affects the upload handler `MemoryFileUploadHandler.handle_raw_input`. The witness has six steps after the entry point. The view reads `request.POST`, a property of Django's request class, which F-VRA resolves because its framework rule gives the `request` parameter of a view that class. The property calls `_load_post_and_files` on the request, which calls `parse_file_upload`, which calls the `parse` and `_parse` methods of a `MultiPartParser`, which finally calls `handle_raw_input` on the upload handler. Every step is resolved through a property or a receiver, and PyFlow does not find this path.

### 1.6 F-VRA as a Filter for SCA Alerts

In practice, F-VRA would run after an SCA tool and decide which of its alerts to examine first. Table 7 and Fig. 10 apply F-VRA to the alerts of each SCA tool and keep the alerts for which it reports a path. Fig. 8 follows the same queries from the alert, through the label, to the decision of F-VRA.

**Table 7.** SCA alerts before and after filtering by F-VRA.

| SCA tool / severity | Alerts | Reachable alerts | Precision before | Alerts kept | Alerts removed | Precision after | Reachable alerts removed |
|---|---:|---:|---:|---:|---:|---:|---:|
| OSV-Scanner | 1,264 | 476 | 37.7 | 253 | 80.0% | 93.7 | 239 (50.2%) |
| pip-audit | 1,224 | 471 | 38.5 | 248 | 79.7% | 95.2 | 235 (49.9%) |
| Semgrep SC | 1,252 | 467 | 37.3 | 246 | 80.4% | 93.5 | 237 (50.7%) |
| Snyk | 1,260 | 474 | 37.6 | 252 | 80.0% | 93.7 | 238 (50.2%) |
| Any tool, critical | 70 | 27 | 38.6 | 15 | 78.6% | 73.3 | 16 (59.3%) |
| Any tool, high | 387 | 158 | 40.8 | 68 | 82.4% | 91.2 | 96 (60.8%) |
| Any tool, moderate | 632 | 234 | 37.0 | 135 | 78.6% | 97.0 | 103 (44.0%) |
| Any tool, low | 175 | 57 | 32.6 | 35 | 80.0% | 94.3 | 24 (42.1%) |

The effect is the same for all four SCA tools. F-VRA keeps one alert in five, and between 93.5% and 95.2% of the kept alerts are reachable, against 37–39% before filtering. Of the 1,264 alerts of any SCA tool, F-VRA reports a path for 253, of which 237 are reachable. The 1,011 alerts without a path still contain 239 reachable ones.

This makes F-VRA suited to ordering alerts rather than discarding them. Consider an analyst who reviews the alerts of any SCA tool one by one. In a random order, the first 253 alerts contain on average 95 reachable ones; ordered by severity, 102. If the 253 alerts with a path come first, they contain 237, half of all reachable alerts. To find half of the reachable alerts, the analyst reviews 257 alerts in this order, against 601 in severity order and 633 in a random order. Discarding the alerts without a path, however, would lose half of the reachable alerts. The loss is larger for critical and high-severity alerts (59–61%) than for moderate and low ones (42–44%), in line with the lower recall for these CVEs in Table 4, and among critical alerts the precision after filtering is only 73%.

### 1.7 Design Choice: Application-Context Linking against Package Graphs

Section IV-3 argued that F-VRA should not store precomputed call graphs for each package, because whether a call inside a package happens depends on the values the application supplies. Table 8 and Fig. 11 test this choice with linking configurations that differ only in how calls are resolved. The comparison of T1 with S1 isolates the design choice: S1 uses the same facts and the same linker as T1, and in addition adds the precomputed call edges of each package.

**Table 8.** Linking configurations of F-VRA.

| Config. | Value inference | Package graphs | Name fallback | TP | FP | Precision | Recall | F1 |
|---|:-:|:-:|:-:|---:|---:|---:|---:|---:|
| S0 | | ✓ | | 111 | 4 | 96.5 | 23.1 | 37.3 |
| N | | ✓ | tail | 127 | 4 | 96.9 | 26.5 | 41.6 |
| S2-5 | | ✓ | imported | 200 | 42 | 82.6 | 41.7 | 55.4 |
| S4-5 | | ✓ | all | 235 | 102 | 69.7 | 49.0 | 57.5 |
| S1 | ✓ | ✓ | | 249 | 43 | 85.3 | 51.9 | 64.5 |
| S3-5 | ✓ | ✓ | imported | 266 | 63 | 80.9 | 55.4 | 65.8 |
| **T1 (F-VRA)** | ✓ | | | 238 | 16 | 93.7 | 49.6 | 64.9 |
| T3-3 | ✓ | | imported | 258 | 33 | 88.7 | 53.7 | 66.9 |

The columns describe how each configuration resolves a call. With value inference, a call is resolved through the values that reach its receiver, callback or parameters. With package graphs, the precomputed call edges of each package are added. A name fallback links a call that remains open to every function with the same name, either among the packages the calling module imports ("imported") or among all packages ("all"), provided that at most as many functions carry that name as the number after the dash in the configuration's name. N instead links a dotted call into a package that it cannot resolve to the package functions whose qualified name ends in the same name.

Adding the package graphs to T1 changes its answers in one direction only. S1 finds every path that T1 finds, plus 11 true paths in 10 applications, and it also reports 27 false paths in 11 applications. Every one of these 38 additional paths uses at least one precomputed edge. Twenty of the 27 false paths go through the same edge: a call inside the Elasticsearch transport that the package graph resolves to the aiohttp client, through the transport's aiohttp node. The edge is correct for the package, which makes this call when it is configured to use aiohttp. In these applications, however, the labels record no path from the application to aiohttp. A precomputed edge holds for every caller of the package, whereas whether the call happens depends on how the application uses the package. The two configurations reach almost the same F1 (64.9 and 64.5), but T1 does so with 27 fewer false positives, 63% fewer than S1, and it is right on 27 of the 38 queries on which the two disagree.

### 1.8 Other Configurations

Fig. 11 shows what each configuration reports as true and false paths, and the configurations can be read along two axes. Along the first axis, value inference adds mostly true paths. Starting from S0, which links calls by name and uses the package graphs, S1 adds value inference and gains 138 true paths for 39 false ones, about one false path for every 3.5 true ones. Along the second axis, the name fallback trades precision for recall, and the trade grows with the packages the guess may draw from. From S0, the fallback among imported packages (S2-5) gains 89 true paths for 38 false ones; the fallback among all packages (S4-5) gains 124 true paths for 98 false ones, almost one false path for each true one. The tail rule of N is the most cautious variant: it adds 16 true paths and no false one, but it leaves N far below the configurations with value inference.

On top of value inference, the name fallback adds about one false path for each true one: from T1 to T3-3, 20 true and 17 false paths; from S1 to S3-5, 17 true and 20 false paths. T3-3 reaches the highest F1 of all configurations (66.9), two points above T1, but it doubles the false positives. We keep T1 as the main configuration because it has the lowest false-positive rate among the configurations with value inference (2.0% of the unreachable queries), so that a reported path can be trusted.

### 1.9 Ablation

Table 9 and Fig. 12 remove one mechanism of T1 at a time, to measure how much each contributes.

**Table 9.** Ablation of T1.

| Mechanism removed | TP | FP | F1 | ΔF1 |
|---|---:|---:|---:|---:|
| Value inference (link by names only) | 83 | 1 | 29.4 | +35.4 |
| Callbacks and decorator wrappers | 187 | 9 | 55.3 | +9.5 |
| Binding arguments to parameters | 191 | 4 | 56.6 | +8.3 |
| Argument values across package boundaries | 214 | 16 | 60.3 | +4.6 |
| Framework rules | 226 | 16 | 62.6 | +2.2 |
| Declared parameter types | 236 | 9 | 65.1 | −0.3 |
| *Added:* context sensitivity (C1) | 238 | 16 | 64.9 | 0.0 |

ΔF1 is the F1 of T1 minus that of the variant, in points. Inferring the values that reach a call is what finds most paths: without it, T1 keeps a third of its true positives (83 of 238) and loses 35.4 points of F1. The next three mechanisms each add between 4.6 and 9.5 points. Following functions passed as arguments and through decorators adds 51 paths, and binding arguments to parameters adds 47; each also adds a few false positives. Letting argument values cross package boundaries adds 24 paths without any false positive. None of these 24 paths is found by a configuration that links calls by name alone, which supports the decision to resolve calls inside packages with the values the application provides. The framework rules add 12 paths, again without a false positive.

Two mechanisms make no difference. Declared parameter types add two paths and seven false positives, so F1 barely changes (−0.3 points). Making the analysis context-sensitive, with up to 16 contexts per function (C1), changes no answer at all. Merging the values that reach a parameter from all callers thus costs no accuracy on this dataset, and the cheaper context-insensitive analysis suffices.

> **Finding 1.** F-VRA detects reachable vulnerable functions with 93.7% precision and 49.6% recall (F1 64.9), the highest F1 of all tools, and it completes every application. It finds every reachable query that PyCG or PyFlow finds, and its advantage is largest on long paths through implicit calls and on transitive dependencies. As a filter on SCA alerts, it raises precision from 38% to 94% for every SCA tool, but it filters out half of the reachable alerts, so it is suited to ordering alerts rather than discarding them. Resolving package calls with the application's values instead of precomputed package graphs avoids 27 false positives at the cost of 11 paths. The main limits are the analysed scope and implicit calls made by frameworks, notably ASGI middleware chains and registries.

## 2. RQ2: Cost and Reuse

### 2.1 Analysis Time

Table 10 and Fig. 13 give the elapsed (wall-clock) time per application. For F-VRA, we distinguish two settings. With facts stored, the facts of every package are already in the store, and the time covers loading the application and linking. From scratch, the time also includes extracting the facts of the application and of every package in its scope, each package counted once per application that uses it. For PyCG and PyFlow, the time covers a whole run, including the preparation of the source tree, and we report all runs and the completed runs only.

**Table 10.** Elapsed seconds per application.

| Tool and setting | Median | p90 | p95 | Max | Total (h) |
|---|---:|---:|---:|---:|---:|
| F-VRA, facts stored | 0.25 | 1.8 | 2.7 | 37.4 | 0.11 |
| F-VRA, from scratch | 1.43 | 9.8 | 36.0 | 146.0 | 0.61 |
| PyFlow (all runs) | 106.5 | 403.1 | 608.1 | 718.6 | 16.8 |
| PyFlow (completed runs) | 90.2 | 293.4 | 356.1 | 600.7 | 12.8 |
| PyCG (all runs) | 199.1 | 620.2 | 669.3 | 1,717.4 | 32.3 |
| PyCG (completed runs) | 58.1 | 455.8 | 567.0 | 1,186.4 | 4.7 |

Even from scratch, F-VRA analyses a median application in 1.4 seconds, about 75 times less than PyFlow and 140 times less than PyCG. The difference holds across the distribution (Fig. 13): nine applications in ten take less than 10 seconds with F-VRA from scratch, against 403 seconds with PyFlow. Over all 358 applications, F-VRA needs 0.61 hours, against 16.8 hours for PyFlow and 32.3 hours for PyCG. Restricting the baselines to their completed runs favours them, since it leaves out the applications on which they ran out of time, and F-VRA remains far faster even then.

Most of F-VRA's time goes into extracting package facts, which takes 0.45 of the 0.61 hours; linking all applications takes 0.11 hours. Linking time follows the amount of code that is reached. Across applications, it correlates more strongly with the number of functions reached (Spearman's ρ = 0.88) than with the number of packages loaded (ρ = 0.64). A median application reaches 233 functions; the largest reaches 10,406 and needs 37 seconds.

### 2.2 Reuse of Package Facts

Package facts do not depend on the application, so the facts of a package release are extracted once, however many applications use it. Table 11 counts how often a release use is served from the store, that is, how often an application needs a release whose facts an earlier application already required. In the evaluation, a release is a wheel archive identified by its SHA-256 digest; in the simulation, it is a pair of distribution and version read from a lock file. F-VRA keys its store by the content of each import package, which can only merge more releases than either count, so both counts are lower bounds on reuse.

**Table 11.** Reuse of package facts.

| Corpus and scope | Applications | Release uses | Distinct releases | Uses served from the store | Releases used by ≥ 2 apps |
|---|---:|---:|---:|---:|---:|
| Evaluation, analysed scope | 358 | 1,858 | 1,296 | 30.2% | 249 |
| Evaluation, whole environment | 358 | 33,568 | 7,845 | 76.6% | 3,365 |
| Locked environments, 350 apps (simulated) | 350 | – | – | 73.0% | – |
| Locked environments, 899 apps (simulated) | 899 | 72,739 | 13,367 | 81.6% | 5,773 |

The share of reuse depends on how much of each environment is analysed. In the analysed scope, which holds only the vulnerable package and its dependents, applications rarely share a release, and 30% of the uses are served from the store; extraction then takes 0.35 hours instead of 0.45. Over the whole installed environments of the same applications, three uses in four are served from the store, because applications share many common packages. Of the 7,845 distinct releases, 3,365 are used by at least two applications.

The simulation over 899 real lock files shows how reuse grows with the number of applications (Fig. 14). Applications are added in random order, and the share of uses served from the store rises quickly at first and then levels off: it reaches 73% after 350 applications and 82% after 899. The estimated extraction time falls by 62% and 74% respectively compared with analysing each application alone. Linking cannot be shared in the same way, since it depends on the application, but at a median of 0.25 seconds it is not the dominant cost.

### 2.3 Analysed Scope

The 90 reachable paths that leave the analysed slice raise the question of whether F-VRA should analyse the whole installed environment instead. Table 12 compares the two scopes for T1 and for the two configurations closest to it. In the whole-environment run, the packages of the slice and the packages that hold an entry point keep their exact installed versions, while the releases of every other package that share a major and minor version (X.Y.\*) are analysed as one build. The release counts of the whole environment in Table 11 use the same builds.

**Table 12.** Analysed slice against the whole installed environment.

| Config. | Scope | TP | FP | No answer | F1 | Out-of-slice paths found | Packages loaded | Seconds |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| T1 | slice | 238 | 16 | 0 | 64.9 | 4 | 2 | 0.25 |
| T1 | whole environment | 244 | 21 | 17 | 65.5 | 12 | 30 | 2.27 |
| S1 | slice | 249 | 43 | 0 | 64.5 | 5 | 2 | 0.27 |
| S1 | whole environment | 252 | 48 | 38 | 64.6 | 11 | 32 | 3.16 |
| T3-3 | slice | 258 | 33 | 0 | 66.9 | 6 | 2 | 0.24 |
| T3-3 | whole environment | 261 | 28 | 40 | 67.9 | 11 | 34 | 2.59 |

Packages loaded and elapsed seconds are medians per application. For T1, the whole environment loads 15 times as many packages and takes nine times as long per application, but it changes F1 by only 0.6 points. It finds 8 more of the 90 paths that leave the slice and 6 more true paths in total, but it also adds 5 false paths, and 17 queries lose their answer because 3 applications hit the 4 GB memory limit. The other two configurations show the same pattern. Most of the 90 out-of-slice paths remain out of reach even with the whole environment, because they also cross the implicit calls discussed in Section 1.4. Restricting the scope is therefore a sound default, and the scope is not the main obstacle to recall.

> **Finding 2.** F-VRA analyses a median application in 1.4 seconds from scratch and 0.25 seconds when package facts are stored, two orders of magnitude less than PyFlow and PyCG, and its linking time follows the amount of code reached. Package facts are reused across applications: three in four package uses in whole environments are served from the store, and the share grows with the number of applications. Analysing the whole environment instead of the vulnerable slice costs nine times more and adds less than one point of F1.

## 3. RQ3: Localization and Its Effect on Reachability

### 3.1 Localization Accuracy

Table 13 and Fig. 15(a) report how well each method ranks the vulnerable functions of 1,672 CVE–package cases, with 394 packages and 3,120 reference functions. Hit@K is the share of cases with a reference function among the top K; Recall@K is the share of the reference functions of a case found in the top K, averaged over cases. All four methods are scored on the same cases, and every method queries with the CVE description only; no CWE text is used. Lexical retrieval is D_LEX, which weights terms as in VFDetector's tVSM; semantic retrieval is D_SEM.

The 1,672 cases are the 1,697 groups of D_VF less 25 that cannot be scored for every method. Three cannot be scored for any method: in two, the reference function belongs to a separate dependency rather than to the package's own repository (CVE-2023-27489 in kiwitcms, GHSA-63cx-g855-hvv4 in mitmproxy, whose function is in h2), and in one, the vulnerable revision cannot be identified from the fixing commit, so no source was retrieved (CVE-2026-42860 in edx-enterprise). The other 22 have no usable fixing patch: 12 have several candidate fixing commits and none is canonical, 9 have no fixing commit that could be found, and in 1 the fixing commit is a merge whose diff does not touch the file of the reference function, so the patch was judged unavailable on review (CVE-2022-23522 in mindsdb). The patch-present mode needs that patch, and the patch-hidden mode runs on the same cases so that the two modes are paired. The two retrieval baselines also ranked these 22 cases, but they are scored only on the shared 1,672 so that all four methods are compared on the same cases. The 25 removed groups hold 78 of the 3,198 reference functions, and four packages, nbconvert, papermerge, lemur and edx-enterprise, have no other group, which is why the evaluation covers 394 of the 398 packages.

**Table 13.** Localization accuracy.

| Method | Cases | Hit@1 | Hit@5 | Hit@10 | Hit@20 | Recall@5 | Recall@20 | MRR@20 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Lexical retrieval (tVSM) | 1,672 | 20.9 | 38.5 | 48.1 | 57.5 | 32.5 | 50.8 | 0.293 |
| Semantic retrieval (embedding) | 1,672 | 17.6 | 37.6 | 46.3 | 55.6 | 31.2 | 48.3 | 0.268 |
| F-VRA, patch hidden | 1,672 | 43.6 | 63.0 | 67.7 | 71.0 | 53.5 | 62.1 | 0.520 |
| F-VRA, patch present | 1,672 | **54.4** | **77.3** | **83.4** | **86.8** | **67.4** | **79.7** | **0.644** |

Without the patch, F-VRA ranks a vulnerable function first in 43.6% of the cases, twice as often as lexical or semantic retrieval alone. The gap is largest near the top of the ranking and narrows as K grows: over lexical retrieval it is 22.7 points at Hit@1, 24.5 at Hit@5 and 13.5 at Hit@20. The patch adds a further 10.8 points at Hit@1 and 14.4 at Hit@5, and with the patch F-VRA places a vulnerable function among the top 20 in 86.8% of the cases. Lexical and semantic retrieval perform alike: lexical retrieval is 3.3 points better at rank 1, and the two are within one point at Hit@5. Recall@K is lower than Hit@K for every method, because a case has 1.9 reference functions on average and the methods often find one of them but not all.

The two stages of F-VRA contribute differently in the two modes. Without the patch, pairwise LLM ranking raises Hit@1 from 19.8% in the order of the candidate pool to 43.6%. With the patch, it lowers Hit@1 from 62.7% to 54.4%: the functions selected by the patch tracker are already well ordered, and the pairwise comparisons move some of them down. Fig. 15(a) shows where the ranking fails in each mode. Without the patch, 23% of the cases have no vulnerable function in the candidate pool at all, so retrieval, not ranking, limits accuracy. With the patch, only 7% of the cases are missing from the pool, and most failures occur within the ranking.

### 3.2 Effect on Reachability

RQ1 used the reference vulnerable functions as targets. To measure what localization changes for reachability, we replaced these targets by functions chosen without labels and ran T1 again with all other inputs unchanged (Table 14, Fig. 15(b)). These runs allow 600 seconds per application; with the reference functions they give the same answers as the main run. The comparison covers the 1,236 queries, 457 of them reachable, whose CVE has a ranking. A target must match the name of a function in the installed code exactly; a query none of whose targets does is counted as not detected.

**Table 14.** Reachability of T1 with each choice of targets.

| Targets of the query | Not in installed code | TP | FP | Precision | Recall | F1 | ΔF1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Reference functions | 0 | 229 | 16 | 93.5 | 50.1 | 65.2 | – |
| Functions changed by the fix | 32 | 236 | 48 | 83.1 | 51.6 | 63.7 | −1.5 |
| Patch present, top 1 | 70 | 183 | 13 | 93.4 | 40.0 | 56.0 | −9.2 |
| Patch present, top 3 | 28 | 224 | 60 | 78.9 | 49.0 | 60.5 | −4.8 |
| Patch present, top 5 | 26 | 246 | 96 | 71.9 | 53.8 | 61.6 | −3.7 |
| Patch hidden, top 1 | 74 | 178 | 13 | 93.2 | 38.9 | 54.9 | −10.3 |
| Patch hidden, top 3 | 28 | 236 | 47 | 83.4 | 51.6 | 63.8 | −1.5 |
| Patch hidden, top 5 | 25 | 250 | 87 | 74.2 | 54.7 | 63.0 | −2.3 |

"Not in installed code" counts the queries for which none of the targets exists in the installed release, and ΔF1 is the difference in F1 from the reference functions, in points. The number of targets drives a trade-off between precision and recall. A single localized target keeps precision at 93% but loses about ten points of recall. For 70–74 queries the first-ranked function does not exist in the installed release at all, and for others it is not the function on the application's path. Three to five targets recover the recall of the reference functions and slightly exceed it, but each additional target is another chance to reach a function that the application does call yet that is not vulnerable. Precision falls to 72–83%.

With three targets from the patch-hidden mode, the F1 of the pipeline is only 1.5 points below that of the reference functions. Per query, however, the change is larger than F1 suggests. For the patch-hidden top three, 48 queries are decided correctly only with the reference functions and 24 only with the localized targets; 38 of the 48 are false paths that the localized targets add, and 10 are reachable queries they lose. The pipeline can thus run without manually identified vulnerable functions at a small cost in F1, but at a clear cost in precision. The functions changed by the fix show the same pattern: they keep recall but add 32 false positives.

Better localization does not translate directly into better reachability. The patch-present mode localizes better, yet with three targets it gives a lower F1 than the patch-hidden mode (60.5 against 63.8), mainly through more false positives (60 against 47). With five targets the two modes are close (61.6 against 63.0). What matters for reachability is not only whether a vulnerable function is among the targets, but also how many non-vulnerable functions are among them.

> **Finding 3.** F-VRA localizes a vulnerable function at rank 1 in 54% of the cases with the patch and 44% without it, about twice the rate of lexical or semantic retrieval. Used as targets, three to five localized functions give a reachability F1 within four points of the reference functions, but at a precision of 72–83% instead of 94%. The number of targets, not localization accuracy alone, determines how many false paths the pipeline reports.

---

## Ghi chú cho bạn (không đưa vào bài)

**Thay đổi trong lần viết lại này** (bản trước lưu ở `C:\Users\lwh4i\AppData\Local\Temp\claude\s\167202484277\scratchpad\RESULTS_EN.before-rewrite.md`):
- Viết theo `RESULTS_FRAMEWORK_VI.md`. Mỗi mục có phần mô tả, phần so sánh và phần giải thích bằng số đếm, kèm một ca minh họa khi có.
- Chú thích bảng và hình rút còn một dòng. Định nghĩa các cột chuyển vào phần văn ngay trước hoặc sau bảng.
- Thứ tự RQ1 mới:
  - 1.1 Kết quả tổng.
  - 1.2 Baseline chạy hỏng.
  - 1.3 Đường đi khó ở đâu. Thêm Table 5 theo package và theo framework.
  - 1.4 Bỏ sót và FP.
  - 1.5 Bằng chứng.
  - 1.6 Lọc cảnh báo SCA.
  - 1.7 T1 so với S1.
  - 1.8 Các cấu hình khác.
  - 1.9 Ablation.
- Bảng trong Results đánh số từ Table 1 đến Table 14. Bảng tóm tắt RQ trong Discussion đổi thành Table 15.
- Hình đánh số theo thứ tự được nhắc tới: Fig. 6 r2, Fig. 7 r3, Fig. 8 r9-sankey, Fig. 9 r12-donuts, Fig. 10 r4, Fig. 11 r11, Fig. 12 r5, Fig. 13 r7, Fig. 14 reuse, Fig. 15 r8.

**Số liệu mới** (`results_extra_v16.py` → `results/extra.json`):
- Recall và precision theo package, theo framework và theo nhóm CWE. Framework lấy từ giá trị đầu tiên của cột `frameworks` trong `repositories.csv`. Phần theo nhóm CWE chưa dùng trong bài.
- Phần giao tập TP giữa các công cụ.
- Phân bố kết quả theo ứng dụng, và kết quả khi bỏ 10 ứng dụng có nhiều query tới được nhất.
- Kết quả theo `environment_incomplete` và theo `vf_mapping`.
- Hệ số Spearman giữa thời gian linking và số hàm tới được hoặc số package được nạp.
- Lời gọi ngầm theo framework: ở Flask, 59% đường tới được không có lời gọi ngầm; ở MCP server, trung vị là 9 lời gọi ngầm.
- Ca authlib: 14 trên 22 lần bỏ sót trong phạm vi đi qua `OAuth.__getattr__` hoặc `create_client`, ở 4 ứng dụng. Con số này đếm theo từ khóa trong ghi chú của người gán nhãn.
- Ca python-multipart: "ít nhất 26 trên 33" đường có từ 9 lời gọi ngầm trở lên. Con số này chỉ đếm từ 4 giá trị phổ biến nhất của `implicit_calls`, nên là cận dưới.

**Cần bạn xem:**
- Câu "frameworks place their dispatch logic in package code" ở 1.4 là diễn giải, chưa kiểm bằng số.
- Câu về cạnh Elasticsearch → aiohttp dựa vào tên lớp `AiohttpHttpNode` trên đường đi. Tôi chưa kiểm cấu hình transport của từng ứng dụng.
- Fig. 16 (công sức duyệt cảnh báo) vẫn nằm ở Discussion. Số liệu của hình đã được viết vào Results 1.6.
- Nhãn do agent gán và chưa có người duyệt. `environment_incomplete` cũng cần nhắc ở Threats; Discussion đã có nội dung này.
- Thời gian là wall-clock (`perf_counter`; với PyCG/PyFlow là `total_seconds`, gồm cả bước dựng mã nguồn), đo khi máy đang chạy việc khác. Đã sửa ngày 17/12, trước đó bài ghi nhầm là CPU time. Xem `RESULTS_PROVENANCE_VI.md` mục 5.

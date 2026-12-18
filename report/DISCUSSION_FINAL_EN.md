# VI. Discussion

The results support the central design choice of F-VRA: package code is stored as facts, and its calls are resolved with the values that each application supplies. This gives the precision of a call-graph analysis at a small fraction of its cost. The main limit is recall, since half of the reachable queries remain undetected. We discuss how the results should be used, why the design works, what it still misses and what changes when the vulnerable functions are localized automatically.

## 1. Prioritizing Rather Than Suppressing SCA Alerts

On our dataset only 37–39% of the SCA alerts concern a vulnerable function that the application can reach, in line with earlier observations on Maven [4]. Fig. 36 compares three ways to review the 1,264 alerts of an SCA tool: in a random order, in order of severity, and with the alerts for which F-VRA reports a path first.

![Figure 36. Reachable SCA alerts found against alerts reviewed, for three review orders.](figures/discussion_final/figure-36.png)

**Figure 36. Reachable SCA alerts found against alerts reviewed, for three review orders.**

Severity order is almost no better than a random order: after 253 alerts it has found 21% of the reachable alerts, against 20%, because the share of reachable alerts lies between 33% and 41% at every severity level. Reviewing the alerts with a path first finds 50% after the same 253 alerts, and half of the reachable alerts after 257 alerts instead of about 600. Each of these alerts comes with a short witness path, so confirming it is cheap.

Reachability should nevertheless order alerts rather than close them. The 1,011 alerts without a path still contain 239 reachable ones, and recall is lower for critical and high-severity CVEs than for moderate and low ones, so closing them would drop reachable alerts most often where the harm is greatest. For this use, the precision of the group reviewed first and the share of reachable alerts left outside it, 94% and 50% for F-VRA, say more than F1.

## 2. Why Application-Context Resolution Works

The part of a package that can be reused across applications is its facts, not its call edges, because the target of many calls inside a library is chosen by its caller [30], [38]. The comparison of T1 with S1 tests this directly. S1 adds precomputed package edges to the same facts and finds 11 more true paths, but also 27 false ones, 20 of which share a single edge from the Elasticsearch transport to the aiohttp client that holds only for applications configured to use aiohttp. Letting argument values flow across package boundaries, in contrast, adds 24 true paths and no false one. This is also why package-level graphs such as those of Drosos et al. [2] and Frankenstein [46] transfer poorly from Java to Python: without static types, a stored graph must either leave a dynamic call open or guess its target. F-VRA instead carries the summary-then-link model of Jam [32] over to Python, where value inference alone contributes 35.4 points of F1.

Fig. 37 places each analysis by its median elapsed time per application and its F1.

![Figure 37. Median elapsed time per application and F1 of each analysis. Open markers: F1 on the applications the baseline completed, or F-VRA including fact extraction.](figures/discussion_final/figure-37.png)

**Figure 37. Median elapsed time per application and F1 of each analysis. Open markers: F1 on the applications the baseline completed, or F-VRA including fact extraction.**

F-VRA is both the most accurate and the cheapest analysis. PyCG and PyFlow analyse the application and its dependencies as one program, so their cost grows with the environment and nothing is kept for the next application; even on the applications they complete their F1 stays at 54.4 and 38.7. JARVIS [ref] is the fastest baseline, but reaches an F1 of only 31.4. On paths with four or more implicit calls, none of the three finds anything, while F-VRA finds one in five. The cost advantage grows with use: extracting facts takes 0.45 of the 0.61 hours for all 358 applications, linking takes a median of 0.25 seconds, and the share of package uses served from the store reaches 82% over 899 lock files. Organisations that scan many services built on a common stack therefore benefit most.

## 3. Remaining Gaps

Recall is limited mainly by implicit dispatch in frameworks. About a third of the misses leave the analysed scope, and most of the rest break at the ASGI middleware chain, handlers looked up in registries or settings, or callbacks run by threads and event loops. A single missing implicit edge loses a whole path, so recall falls from 84% on paths without an implicit call to 21% on paths with four or more, a cost that edge-level evaluations of call graphs [36], [37] understate. Precision is limited mainly by branch conditions: half of the 16 false paths of T1 stop at a condition the application never meets, which condition-aware approaches such as CPVRA [31] and PyReach [34] could remove at a higher cost.

The results indicate which way to raise recall. Framework rules add 12 true paths and no false one. Guessing targets by name adds 20 true and 17 false paths. Analysing the whole environment adds 6 true and 5 false paths at nine times the cost and leaves three applications over the memory limit, so the slice is the better default scope. Further work should therefore model framework dispatch rather than widen the scope or guess targets.

## 4. Automatic Localization and Reachability

Fig. 38 shows how reachability changes with the number of localized targets.

![Figure 38. Reachability of T1 against the number of localized targets, without (a) and with (b) the patch. Dashed lines: the same measure with the reference functions.](figures/discussion_final/figure-38.png)

**Figure 38. Reachability of T1 against the number of localized targets, without (a) and with (b) the patch. Dashed lines: the same measure with the reference functions.**

The number of targets trades precision for recall. One target keeps precision near 93% but loses about ten points of recall, while three targets without the patch give an F1 of 63.8, only 1.5 points below the reference functions, at a precision of 83%. Three localized targets are thus usable for early screening of a vulnerability disclosed before a fix. Two cautions apply. First, 22–38% of the true positives with localized targets reach only functions that are not reference functions, so a reviewer should check which function a path actually reaches. Second, better localization does not mean better reachability: with the patch, localization is better at every rank, yet its top three targets give an F1 of 60.5 against 63.8 without it. Localization methods such as VFArchē [24], VFFinder [25] and VFCFinder [27] should therefore also be evaluated on the decisions they feed, not by ranking metrics alone.

In practice, these results suggest running function-level reachability after SCA to order alerts, investing in models of framework dispatch rather than in name guessing or wider scopes, and recording the source and rank of every target together with the function reached.

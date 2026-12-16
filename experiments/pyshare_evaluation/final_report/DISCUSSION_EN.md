# VII. Discussion

## 1. Answers to the Research Questions

Table 15 summarises the answers to the three research questions.

**Table 15.** Summary of the answers to the research questions.

| RQ | Question | Answer | Main evidence |
|---|---|---|---|
| RQ1 | How accurately does F-VRA detect reachable vulnerable functions? | Precision 93.7%, recall 49.6%, F1 64.9; higher than every SCA tool, the import check, Semgrep's rules, PyCG and PyFlow | Tables 1–9, Figs. 6–12 |
| RQ2 | What does the analysis cost, and how much is reused? | 1.4 s per application from scratch and 0.25 s with stored facts; 77% of package uses served from the store in whole environments | Tables 10–12, Figs. 13–14 |
| RQ3 | How well are vulnerable functions localized, and what does this change for reachability? | Hit@1 of 54% with the patch and 44% without it; three to five targets give an F1 within four points of the reference functions, at lower precision | Tables 13–14, Fig. 15 |

The results support the central design choice of F-VRA: package code is stored as facts and its calls are resolved with the values that each application supplies. This choice gives the precision of a call-graph analysis at a small fraction of its cost. The main limit is recall. Half of the reachable queries remain undetected, and the misses concentrate on paths that leave the analysed scope or pass through calls made by frameworks.

## 2. Reachability as Evidence for Alert Triage

An SCA alert and a reachability result answer different questions. The alert states that an installed release lies in the affected range of an advisory. The reachability result states whether an entry point of the application can call a vulnerable function. Our results show that the two are complementary rather than interchangeable.

Fig. 16 compares three ways to review the 1,264 SCA alerts. Reviewing them in order of severity is almost no better than a random order: after the first 253 alerts, it has found 21% of the reachable alerts, against 20% for a random order. Severity does not predict reachability on this dataset, because the share of reachable alerts is between 33% and 41% at every severity level (Table 7). Reviewing first the alerts for which F-VRA reports a path finds 50% of the reachable alerts after the same 253 alerts. Half of the reachable alerts are found after 257 alerts instead of about 600.

Two consequences follow. First, reachability should be used to order alerts rather than to close them. After the alerts with a path, the remaining 1,011 alerts still contain 239 reachable ones, and their order then falls back to severity. Second, F1 is not the most informative measure for this use. A security team cares about the precision of the group it reviews first, which sets how much effort is spent on irrelevant alerts, and about the share of reachable alerts left outside that group, which sets the exposure it defers. F-VRA gives 94% and 50% on these two measures. The lower recall on critical and high-severity CVEs (Table 4) reinforces the point: the most severe alerts are also the ones most often left outside the reviewed group, so severity and reachability should be combined rather than one replacing the other.

## 3. Resolving Package Calls in the Application Context

Precomputing a call graph for each package is attractive because the graph can be reused by every application that installs the package. The comparison of T1 with S1 shows what this reuse costs. A precomputed edge must hold for every caller of the package, whereas whether a call is made often depends on the values the application passes: which HTTP backend is configured, which handler class is registered, which callback is supplied. S1 adds such edges and gains 11 true paths, but it also reports 27 false ones, and every one of these 38 changes goes through a precomputed edge. F-VRA reuses what does not depend on the application, the facts, and resolves what does, the calls.

The ablation identifies what makes this resolution effective. Inferring the values that reach a call accounts for most detected paths, and following functions passed as arguments, binding arguments to parameters and letting values cross package boundaries each add several points of F1. Context sensitivity adds nothing: with up to 16 contexts per function, C1 gives exactly the same answers as T1. On this dataset, merging the values of all callers loses no path and creates no false one, so the cheaper context-insensitive analysis is sufficient.

The misses show where further gains lie. Paths break mainly at calls that frameworks make on the application's behalf: middleware chains in ASGI frameworks, handlers looked up in registries or settings, and callbacks run by threads or event loops. The framework rules of F-VRA already add 12 paths without any false positive, which suggests that modelling these conventions is a safe way to raise recall. Name-based guessing, the alternative, adds as many false paths as true ones (T3-3 against T1).

## 4. Cost, Reuse and Scope

Fig. 17 places each analysis by its median cost per application and its F1. F-VRA is two orders of magnitude cheaper than PyFlow and PyCG and more accurate, also when the two baselines are scored only on the applications they completed. Part of the difference comes from failure modes of whole-program analysis. PyCG and PyFlow process the application and its dependencies as one program, so their cost grows with the environment, a single unsupported file can stop the analysis of a whole application, and nothing is kept for the next application. F-VRA extracts facts per release and per file, skips a file it cannot parse, and links only the part of the environment that the entry points reach.

Reuse matters more as the number of applications grows. In the analysed scope, which contains few packages per application, 30% of the package uses are served from the store. In whole environments the share rises to 77%, and the simulation over 899 lock files shows it still rising after several hundred applications. An organisation that scans many services built on a common stack is therefore the setting in which the fact store pays off most. Because facts depend only on the release, they can also be extracted once and shared between organisations; the content check ensures that a stored entry is used only for the code it was extracted from.

The choice of scope is a trade-off with a clear answer on this dataset. Analysing the whole installed environment instead of the slice costs nine times more per application and changes F1 by less than one point. It recovers 8 of the 90 paths that leave the slice, but most of them also cross the implicit calls that F-VRA does not model, so a wider scope alone does not recover them. We therefore recommend the slice as the default scope, extended only to the packages through which an application's requests are dispatched.

## 5. Targets from Localization

Localization quality and reachability quality are related but not equivalent. Fig. 18 shows that the number of localized targets acts as a control of precision against recall. One target keeps precision at the level of the reference functions but loses about ten points of recall. Five targets recover that recall, but each additional target is another chance to reach an unrelated function that the application does use, and precision falls to 72–74%. Without the patch, three targets give the best F1 of the automatic choices (63.8); with the patch, five do (61.6). F1 hides part of the cost: per query, even the best choice decides 48 queries wrongly that the reference functions decide correctly, against 24 in the other direction.

A better ranking does not translate directly into better reachability. With the patch, localization is better at every rank, yet its top three targets give a lower reachability F1 than those without the patch, mainly through more false paths. A positive reachability result obtained with automatic targets is therefore not evidence that a reference vulnerable function is reached. In practice, a reachability record should state where its targets came from and name the function actually reached, so that a reviewer can check the target and the path separately. Without a patch, which is the situation of a vulnerability disclosed before a fix, three localized targets give a reachability F1 close to that of manually identified functions, at a precision of 83% instead of 94%.

## 6. Implications

For practitioners, the results suggest using function-level reachability to order SCA alerts, keeping alerts without a path in the queue rather than closing them, and reading the witness path of each reported alert to confirm it. For tool builders, they suggest storing per-package facts rather than per-package call graphs, keeping the analysis context-insensitive, and spending effort on models of framework dispatch rather than on wider scopes or name-based guessing. For researchers, the dataset shows that the hard cases are long paths with many implicit calls, which existing call-graph tools for Python rarely reach.

# VIII. Threats to Validity

**Construct validity.** A reported path shows structural reachability: an entry point can call the vulnerable function along statically resolved calls. It does not show that the vulnerability can be triggered or exploited, and the absence of a path does not prove that the function cannot run. F-VRA ignores branch conditions, which explains half of its false positives (near misses), and it does not follow calls into native extensions. The labels follow the same notion of reachability, and a query labelled unreachable is unreachable within the labelled scope. Labels and tools also start from the same entry points, which a fixed policy selects and from which it excludes test and documentation directories. Code started in other ways, such as plugins loaded at run time, lies outside both, so the results measure reachability from these entry points only. The vulnerable functions themselves are uncertain for some queries: the labeller confirmed the reference function of the affected release for 1,143 queries, moved it to another function for 112, and remained unsure for 15. We count a query without an answer as not detected, which penalises tools that fail or time out, notably PyCG. Table 3 reports the baselines on the applications they completed to separate the two effects.

For RQ3, two choices shape what is measured. First, a predicted function matches a reference function only when the file and the qualified name agree, so a correct function that was moved or renamed counts as a miss. Second, localization ranks the functions of the upstream repository at the last vulnerable commit, whereas reachability is computed on the release that each application installs. Some ranked functions lie in files that are not shipped, such as benchmarks, examples and documentation, and others do not exist in the older releases that applications install. With one target, 70–74 of the 1,236 queries have no target in the installed code (Table 14). ΔF1 therefore measures localization and this mismatch together.

**Internal validity.** All 1,270 labels were produced by an agent and checked by scripts, without human review. Absolute scores are therefore results against the current labels, and the labels may share blind spots with static analysis. The same authors built F-VRA and both datasets, so the design of F-VRA may follow the same conventions as the labelling, for example on which framework calls count as edges; we release the labels with their witness paths so that others can check them. The labels were drawn on whole installed environments, whereas the main comparison analyses the vulnerable slice. This places 90 reachable paths out of reach of every scope-restricted tool, F-VRA, PyCG and PyFlow alike, and lowers their recall rather than changing their order. Installation was incomplete for 538 queries, which may hide paths through missing packages. Recall of F-VRA is not lower on these queries (51.5% against 47.7%), but the labels and the analyses see the same incomplete environments, so the effect cannot be measured fully.

The main configuration was chosen on a separate development set of 27 projects and 806 queries with a rule fixed in advance. The ablation, the error analysis and the breakdowns by path and severity were made after the results were known; they serve to explain the results, not to confirm them. The classification of missed paths into mechanisms relies on keywords in the labeller's notes and is indicative only.

The reference functions of the CVE-to-VF dataset come from the fixing patch for 96.8% of the groups and from the advisory, a proof of concept or the maintainers for the rest. A reference set may still miss a vulnerable function, in which case a correct prediction counts as wrong. Localization uses an LLM (qwen3-coder at temperature 0), and each case was ranked once. Served models are not fully deterministic, so a repeated run may rank some cases differently. The model may also have seen the descriptions, patches or code of older CVEs during training, which would inflate localization accuracy, most of all in the patch-hidden mode. Many CVEs in the datasets are recent, which limits this effect but does not exclude it.

Times are CPU times measured on a machine that also ran other workloads; they indicate relative rather than absolute cost. The time and memory limits of every tool are listed in Table W.

**External validity.** The dataset covers 358 Python web and backend applications from GitHub, 285 CVEs and 99 vulnerable packages, at a fixed cutoff date. The applications are not a random sample. They were found through the first page of GitHub code search results, and 997 searches had further pages that were not collected. Three packages (authlib, aiohttp and django) account for 34% of the queries, and the false positives of S1 concentrate on one edge in one package. The CVEs are also recent: 201 of the 285 CVEs, and 1,088 of the 1,270 queries, date from 2025 or 2026. The results may differ for older vulnerabilities and for other domains, such as data science or command-line tools. They may also differ for frameworks with other dispatch conventions, for applications in Python 2 (two such queries were excluded) and for other languages. Only CVEs whose vulnerable functions could be identified are included, which may favour vulnerabilities with clear patches. The SCA tools were run once, with their advisory databases at that date; their alerts depend on database coverage at the time of scanning.

**Conclusion validity.** Queries of the same application are not independent. We therefore report 95% confidence intervals from a cluster bootstrap over applications (over packages for localization). For paired comparisons we use the exact McNemar test, whose p-values are approximate because the test assumes independent queries. Each tool and configuration was run once, on one machine. The main conclusions rest on large differences, such as 238 true paths for F-VRA against 91 for PyFlow. Smaller differences rest on few queries and could change with another sample of applications: S1 and T1 disagree on 38 queries, T3-3 and T1 on 37, and the S1 difference is concentrated in a few applications. Several subgroups are small, for example 27 reachable critical queries and 46 transitive ones, and differences within them rest on few queries.

# IX. Conclusion

SCA tools report a vulnerability when an application installs an affected release, whether or not the application can call the vulnerable code. This paper presented F-VRA, which closes this gap for Python. F-VRA localizes the vulnerable functions of a CVE, stores the facts of each package release once, and resolves package calls in the context of each application to decide whether an entry point can reach a vulnerable function. We evaluated it on two new datasets: a CVE-to-VF dataset of 1,697 CVE groups in 398 packages, and a reachability dataset of 1,270 queries over 358 applications and 285 CVEs.

The answers to the three research questions are as follows. For RQ1, F-VRA reaches a precision of 93.7% and a recall of 49.6% (F1 64.9). This is the highest F1 of all tools compared. It keeps the precision of call-graph tools, which find at most 19% of the reachable queries, while the SCA tools are right about the function in fewer than 40% of their alerts. Used to order SCA alerts, it finds half of the reachable alerts after the first fifth of the queue, against about a fifth for an order by severity. For RQ2, F-VRA analyses an application in a median of 1.4 s from scratch and 0.25 s with stored facts, two orders of magnitude less than PyCG and PyFlow. In whole environments, 77% of the package uses are served from the store. For RQ3, F-VRA ranks a vulnerable function first for 54% of the CVEs with the patch and 44% without it. Three localized targets give a reachability F1 within 1.5 points of the reference functions, at a precision of 83% instead of 94%. These results suggest that function-level reachability is practical for ordering SCA alerts, though not for closing them, and that per-release facts resolved in the application context are a better unit of reuse than per-package call graphs.

**Limitations.** F-VRA has five main limitations.
- **Recall.** Half of the reachable queries are missed. Most misses occur at calls that frameworks make on the application's behalf, such as middleware chains in ASGI frameworks, handlers looked up in registries or settings, and callbacks run by task queues, threads or event loops. Widening the analysed scope recovers few of them, because the same paths also cross these implicit calls.
- **Conditions.** The analysis ignores branch conditions. A path guarded by a configuration value or a check that never holds in the application is still reported, and such near misses account for half of the false positives.
- **Unresolvable calls.** Calls into native extensions, calls through reflection and dynamic imports, and calls whose receiver has more than 60 possible values are not followed, so paths through them are missed.
- **Memory.** Linking loads the facts of a whole package the first time any of its functions is reached. Memory therefore grows with the size of the packages that are touched rather than with the code that is reached, and very large packages in whole environments can exceed the memory limit.
- **Localization.** Functions are ranked on the upstream repository at the last vulnerable commit, not on the release that an application installs. Some ranked functions are not shipped or do not exist in the installed release. A path is structural evidence, not proof that the vulnerability can be triggered.

**Future directions.** Each limitation suggests a direction.
- **Framework dispatch.** Modelling how frameworks dispatch requests, tasks and callbacks is the most direct way to raise recall. The existing framework rules add paths without false positives, so this can be done without giving up precision.
- **Condition-aware pruning.** Pruning branches that depend on settings or constants of the application could remove most near misses.
- **Per-module loading.** Loading facts per module rather than per package would bound memory by the reached code and make whole-environment analysis routine.
- **Localization on installed releases.** Localization should rank functions of the installed release, or map ranked functions onto it and discard unshipped files, so that every target exists where reachability is computed. Reachability could in turn feed back into localization, for example by preferring functions that applications actually call.
- **Data and reuse.** The labels need human review and explicit evidence for unreachable queries. The evaluation should extend to whole installed environments, other domains and other languages. Because facts depend only on the release, a shared store built once per release could serve many organisations. Combining reachability with input or taint constraints could move the result from structural reachability towards exploitability.

---

## Ghi chú cho bạn (không đưa vào bài)

**Mục VIII và IX (viết ngày 16/12):**
6. Câu cũ ở Conclusion validity nói "so sánh bằng số đếm, không dùng kiểm định thống kê". Câu này mâu thuẫn với Experimental Design (bootstrap theo cụm và McNemar), nên đã được sửa cho khớp.
7. Các ý mới thêm vào Threats: chính sách chọn điểm vào; độ lệch giữa snapshot upstream và bản đã cài ở RQ3 (70–74 query, Table 14); cùng nhóm tác giả làm cả công cụ lẫn dataset; nguồn của hàm lỗi tham chiếu (96,8% từ bản vá); LLM không tất định và có thể đã thấy CVE cũ khi huấn luyện; repo được tìm chỉ qua trang kết quả đầu; CVE tập trung ở 2025–2026 (201/285 CVE, 1.088/1.270 query, đếm từ `queries.csv`).
8. Chưa kiểm được ngày cắt dữ liệu huấn luyện của qwen3-coder, nên câu về rò rỉ dữ liệu chỉ nói "giới hạn nhưng không loại trừ".
9. Conclusion dùng số của slice (T1: 93,7 / 49,6 / 64,9). Chạy trên môi trường đầy đủ ra F1 65,5 (4 GiB) và chưa được đưa vào bài.
10. Ý "nạp facts theo cả package nên tốn bộ nhớ" lấy từ lần chạy trên môi trường đầy đủ (3 ứng dụng vượt 4 GiB; riêng Papr-ai/memory-opensource, T1 chạm tới 18.766 hàm nhưng bộ nhớ lên tới 3,91 GiB). Lần chạy này chưa có trong Results, nên Conclusion chỉ nêu định tính.

**Hình và bảng mới:**

| Số | File | Nội dung |
|---|---|---|
| Table 15 | (trong bài) | Tóm tắt câu trả lời cho 3 RQ |
| Fig. 16 | `figures/discussion/d1-review-effort.png` | Đường cong công sức rà soát: sau bao nhiêu cảnh báo thì tìm được bao nhiêu cảnh báo tới được, với 3 thứ tự rà soát |
| Fig. 17 | `figures/discussion/d2-cost-accuracy.png` | Chi phí (trung vị giây/ứng dụng, thang log) so với F1 của từng phân tích |
| Fig. 18 | `figures/discussion/d3-target-count.png` | Precision, recall, F1 của T1 theo số đích định vị (top 1/3/5), có patch và không có patch |

Số liệu của Fig. 16 nằm trong `results/discussion.json`; script là `discussion_figures.py`.

**Cần bạn xác nhận hoặc kiểm thêm:**
1. Câu "a rule fixed in advance" và tập phát triển 27 project / 806 query lấy từ `EXPERIMENTAL_DESIGN_EN.md`. Bản v15 cũ có câu thừa nhận đã xem kết quả của khoảng 120 scope đánh giá trước khi chốt T1. Tôi không kiểm được điều này còn đúng với v16 hay không. Nếu còn đúng thì nên thêm lại câu đó.
2. Câu về giới hạn tài nguyên chỉ dẫn tới Table W. Table W do session trước điền và còn thiếu phiên bản OSV-Scanner và Snyk.
3. Lần kiểm tính nhất quán của facts (trích lại rồi so với bản đã lưu) cho kết quả 4.479/4.485 giống nhau, khác với con số 4.127/4.127 trước đây. Tôi chưa giải thích được 6 trường hợp khác, nên không đưa vào Threats. Nếu muốn nhắc đến việc kiểm này thì cần tìm hiểu trước.
4. Câu "facts can be shared between organisations" là hệ quả về thiết kế, chưa được đo. Nếu thấy quá đà thì bỏ.
5. Câu "severity does not predict reachability" dựa trên tỷ lệ cảnh báo tới được theo từng mức (33–41%, Table 7) và đường cong Fig. 16; chỉ đúng trên bộ dữ liệu này.

# V. Experimental Design

This section describes the tools compared with F-VRA, the measures used to answer RQ1–RQ3, and the setting of all runs. Every tool receives the same inputs. Labels are read only when the answers are scored, never while the tools run.

## 1. Baselines and Configurations

**Reachability baselines.** We compare F-VRA with baselines at two levels of analysis. At the dependency level, the first baseline (B0) reports a query whenever the installed version of the package lies in the affected range of the CVE. It combines four software composition analysis (SCA) tools: OSV-Scanner, pip-audit, Semgrep Supply Chain and Snyk Open Source. A query counts as alerted when at least one tool reports the same repository, package, version and CVE. All four tools read the same list of installed packages. The second baseline (B1) reports a query as reachable when the application code imports the vulnerable package. B1 shows how much is gained by analysing calls rather than imports.

At the call-graph level, we use two research tools for Python and one commercial tool. PyCG 0.0.8 [ref] builds a context-insensitive call graph of the whole program by fixed-point iteration; we allow at most 256 iterations. PyFlow [ref] analyses the application and its packages together and uses one level of call-site context; we allow at most 50,000 iterations per repository. Both tools build one graph per repository, and that graph answers all queries of the repository. The reachability rules of Semgrep Supply Chain match code patterns that the vendor has written for selected CVEs. They do not search for a call path to the vulnerable function, so they answer a related but different question. We therefore report Semgrep in a separate table: a matching rule counts as reachable, a rule without a match as unreachable, and a CVE without a rule as no answer.

**Comparison conditions.** F-VRA, PyCG and PyFlow receive the same application code, the same entry points, the same target functions and the same set of installed packages. When a tool fails on a repository (error, timeout or memory limit), every query of that repository counts as not detected. Failures are reported separately by cause. We also score each baseline on the subset of repositories that it completed, so that its accuracy can be read apart from its failures.

**F-VRA configurations.** All configurations start from the same entry points and differ only in how calls are linked (Table X). N resolves names and, as a last resort, takes any function of the named package whose name ends in the same way. S0 keeps only resolved names. S1 adds the inference of receivers, callbacks, decorators and framework objects to S0. T1 keeps the inference of S1 but drops the edges of the precomputed package call graphs, so it uses the release facts only. S2, S3 and S4 add a same-name fallback at calls that remain open: S2 adds it to S0 and searches the packages the calling module imports, S3 adds the same rule to S1, and S4 searches every package in scope. T3 adds the same-name fallback to T1. The fallback is applied only when the number of same-name candidates is at most a cap, written after the configuration name (e.g., S3-5). None of these configurations is context-sensitive.

**Selection of the main configuration.** We chose the main configuration on a separate development set of 27 projects and 806 queries. Before looking at the results, we fixed the following rule: take the configuration with the highest F1, and if another configuration is less than one point lower, prefer the one with fewer false positives. This rule selected T1 (Table Y). The development labels come from an earlier labelling round and use a stricter definition of reachability, so we use the development set only to rank configurations and not to report accuracy.

**Supplementary configurations.** Two further analyses were defined after the results of T1 on the evaluation set were known. We report them as supplementary and did not use them to change the main configuration. C1 adds application context to T1: the values of parameters, variables, return values and attributes inside a package are kept apart per application function that calls into the package, with at most 16 contexts per function. The ablation study removes one part of T1 at a time (Table Z):
- type inference (names only);
- argument passing to parameters;
- argument passing across package boundaries;
- callbacks and decorators;
- declared parameter types;
- framework rules.

**Localization baselines.** For RQ3, we compare the localization component of F-VRA with three methods on the CVE-to-VF dataset. We adapted each method to Python; the adaptations follow the main idea of each method but are not exact reproductions.
- D_LEX ranks functions by lexical similarity to the CVE description with a term-weighted vector space model, following VFDetector [ref].
- D_SEM uses a large language model (LLM) to extract the attack vector and root cause from the description. It then ranks functions, together with their local call context, by embedding similarity, following VFFinder [ref].
- P_MODIFIED returns the unordered set of functions whose old-side lines are changed by the fixing patch.

F-VRA is run in two modes. In the patch-present mode, candidates come from the patch tracker and from BM25 and embedding retrieval fused by reciprocal rank. In the patch-hidden mode, the patch is withheld and candidates come from retrieval only. In both modes the pool holds at most 100 candidates, which are ranked by pairwise LLM comparison (8 Swiss rounds, then all pairs among 20 finalists). All LLM-based methods use the same model (qwen3-coder), and all embedding-based methods use the same embedding model (bge-m3).

To measure the effect of localization on reachability, we replace the reference vulnerable functions of each downstream query by the top-K functions returned by the localizer and run T1 again with all other inputs unchanged.

## 2. Evaluation Metrics

**Reachability (RQ1).** Each query has one label, reachable or unreachable within the analysed scope. A true positive is a query that the tool reports as reachable and whose label is reachable. A false positive is a query reported as reachable whose label is unreachable. A false negative is a reachable query that the tool does not report, including queries on which the tool failed or ran out of time. We report precision $P = TP/(TP+FP)$, recall $R = TP/(TP+FN)$ and $F_1 = 2PR/(P+R)$. We also report recall by dependency type, by length of the reference path and by the number of implicit (framework-mediated) steps on the path, because these properties are expected to affect detection.

To assess F-VRA as a filter for SCA alerts, we keep the alerts of B0 for which F-VRA reports a path. We report the precision of the kept alerts and the number of reachable alerts that the filter removes.

**Cost and sharing (RQ2).** We measure CPU time per repository in two settings:
- linking and querying only, with the facts of all releases already built;
- the full cost from scratch, which adds the time to build the facts of every needed release and of the application.

We report the median, the 90th and 95th percentiles, the maximum and the total over all repositories. We also report the number of release archives whose facts must be built, both for the whole environment and for the dependency slice (the vulnerable package and the packages that depend on it). We check stability by comparing the verdicts obtained when the facts are rebuilt and when the scope changes from the whole environment to the slice.

**Localization and its downstream effect (RQ3).** For a case $c$ with reference set $V^*_c$ and ranked list $\hat{V}_c$, let $\hat{V}^K_c$ be the first $K$ entries. We use four measures:
- $\mathrm{Hit@}K = \mathbb{1}[\hat{V}^K_c \cap V^*_c \neq \emptyset]$;
- $\mathrm{Recall@}K = |\hat{V}^K_c \cap V^*_c| / |V^*_c|$;
- $\mathrm{Full\text{-}Set\ Recall@}K = \mathbb{1}[V^*_c \subseteq \hat{V}^K_c]$;
- the mean reciprocal rank (MRR), the inverse rank of the first correct function, which is set to 0 when none appears in the first 20.

We report $K \in \{1, 5\}$ and Hit@20, averaged over cases. A predicted function matches a reference function when both have the same file and the same qualified name once the module prefix taken from the file path is removed. P_MODIFIED returns an unordered set, so we report only its set recall and its size. The downstream effect is $\Delta F_1 = F_1(\Phi \mid \hat{V}^K) - F_1(\Phi \mid V^*)$, computed on the same queries.

**Statistical analysis.** Queries of the same application are not independent, and neither are cases of the same package. We therefore compute 95% confidence intervals with a cluster bootstrap of 2,000 resamples, drawing applications (for reachability) or packages (for localization) with replacement. For paired comparisons between F-VRA and a baseline on the same queries, we use the exact McNemar test on the discordant queries. This test assumes independent queries. Its p-values are therefore approximate and are read together with the bootstrap intervals.

## 3. Experimental Environment

Table W lists the environment and the limits of all runs. Each limit was set on the development set or on a pilot run before the evaluation, and the reason for each is given in the table.

| Item | Setting |
|---|---|
| Machine (reachability) | Intel Core i5-14400F (10 cores, 16 hardware threads), 32 GB RAM, Windows 11 Pro |
| Machines (localization) | six worker machines, each running one shard of 264–300 cases with two case workers |
| Software | Python 3.12; PyCG 0.0.8; PyFlow 0.1.2 (upstream commit b454f8d with three call-graph fixes); pip-audit 2.10.1; Semgrep 1.168.0; OSV-Scanner 2.2.3; Snyk CLI 1.1307.4 |
| Models | qwen3-coder (LLM, temperature 0) and bge-m3 (embedding), served through an OpenAI-compatible API |
| Observation time | 2026-12-01 00:00 UTC for all sources; SCA scans run on 2026-12-13 |
| Fact building, per release | 900 s, 10 GiB (3,399 of 3,400 releases completed; 99% under 197 s) |
| Linking and querying, per repository | 120 s, 4 GiB, at most 300,000 reached functions |
| Values per expression | at most 60, larger sets count as unknown (F1 on the development set stopped improving at 60) |
| Subclasses tried for a declared type | at most 8 (20 and 50 gained 0.1 F1 points and added 5 false positives on the development set) |
| PyCG and PyFlow, per repository | 600 s CPU time, 10 GiB, at most 30 min wall-clock time |
| C1, per repository | 600 s |

Time limits for PyCG and PyFlow are given in CPU time rather than wall-clock time, so that load from other processes on the same machine does not stop a run early. All reported times are CPU times summed per process. They were measured while other jobs ran on the machine, so they indicate relative cost rather than exact latency.

Every input and output is stored with its SHA-256 digest, including source archives, release facts, labels, tool answers and scan results. The labels and the inputs used for scoring were frozen on 2026-12-14, and changes to the labels after that date are not reflected in the results. Runs can be resumed and skip work whose outputs already exist, so an interrupted run does not change the results.

---

## Ghi chú cho bạn (không đưa vào bài)

**Phần cần bạn điền hoặc kiểm tra**
1. **Table W đã điền** (16/12). OSV-Scanner 2.2.3 và Snyk CLI 1.1307.4 được tra từ Docker image có digest khớp với `sca-coverage-v15/receipt.json`. Còn thiếu phần cứng của 6 máy định vị (không có trong kết quả chạy).
2. **Tập phát triển:** báo cáo 14/12 ghi 27 project, 806 query. Outline cũ ghi "5 repo, 806 query". Tôi dùng số trong báo cáo, cần bạn xác nhận.
3. **Phiên bản dataset:** mục này không ghi số query của tập đánh giá để tránh mâu thuẫn. Kết quả chạy trên v15 (1.237 query được chấm, 350 repo), còn mục Dataset Characteristics mô tả v16 (1.270 query, 358 repo). Phải thống nhất trước khi nộp.
4. **Nhãn "VFDetector", "VFFinder"** lấy từ tên trong mã (`method_label`). Cần kiểm tra trích dẫn gốc. Patch-present của F-VRA trong mã ghi "VFArCHE-inspired". Nếu ý tưởng tracker lấy từ VFArCHE thì nên trích dẫn ở §3.4, không để thành đóng góp.

**Những gì tôi cố ý viết thận trọng**
- C1 và ablation được ghi là phân tích bổ sung, định nghĩa sau khi đã xem kết quả T1, đúng như báo cáo ghi.
- Semgrep được báo ở bảng riêng, vì nó không trả lời cùng câu hỏi.
- Các baseline định vị được ghi là "adapted, not exact reproductions".
- p-value của McNemar được ghi là xấp xỉ, vì các query trong cùng repo không độc lập.
- Thời gian được ghi là "relative cost", vì đo khi máy đang chạy việc khác.

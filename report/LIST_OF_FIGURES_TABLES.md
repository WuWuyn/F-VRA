# List of Figures and Tables

Numbers are those Word assigns after the fields are updated. "Shown" gives the number currently displayed in the docx when it differs. Proposed captions are marked *(new)* or *(edit)*.

## Figures

| No. | Section | Caption | Note |
|---|---|---|---|
| 1 | I.1 Context and Background | Software development, vulnerability disclosure, and dependency-level vulnerability identification. | |
| 2 | I.1 | Python dependency exposure and advisory records. | |
| 3 | I.1 | Illustrative resolution of dependency declarations to installed package versions. | |
| 4 | I.1 | Package-level vulnerability identification with pip-audit. | |
| 5 | I.1 | Package-level vulnerability exposure and function-level reachability. | |
| 6 | I.2 Research Gaps and Motivation | Illustrative calling path from application code to a vulnerable function across Python dependencies. | |
| 7 | II Literature Review | Distribution of reviewed studies across the four research directions. | |
| 8 | II | Research taxonomy for software supply-chain vulnerability assessment. | "FIGURE" → "Figure" |
| 9 | II.1 | Illustrative example of hybrid vulnerable-function localization (adapted from Zhang et al., 2025 [24]). | "FIGURE" → "Figure" |
| 10 | II.2 | Illustrative example of static call-graph construction for Python (adapted from Salis et al., 2021 [30]). | "FIGURE" → "Figure" |
| 11 | II.3 | Illustrative example of dependency exposure, code usage, and vulnerable-function reachability (adapted from Wu et al., 2023 [4]). | "FIGURE" → "Figure" |
| 12 | II.4 | Illustrative example of cached call-graph construction and reuse (adapted from Keshani et al., 2023 [43]). | "FIGURE" → "Figure" |
| 13 | III Methodology | Research methodology of the study. | |
| 14 | III.1.1 | Construction pipeline of the Function-Level Vulnerability Dataset. | add period |
| 15 | III.1.2 | Construction pipeline of the Application Vulnerability Reachability Dataset. | add period |
| 16 | III.2 Analysis with F-VRA | Overview of F-VRA. | add period |
| 17 | IV.1.1 | Example of an annotated function-level vulnerability record. | add period |
| 18 | IV.1.1 | Publication year and function-count distributions in D_VF: (a) advisory–package groups by publication year, excluding 137 undated groups, and (b) verified vulnerable functions per group. | |
| 19 | IV.1.1 | Mapping types, supporting evidence, and function roles in D_VF: (a) mapping type per group, (b) verification evidence per group, and (c) assigned function roles. | |
| 20 | IV.1.2 | Structure of an application-level reachability record. | add period |
| 21 | IV.1.2 | Corpus-level distributions in D_R: (a) preliminary reachability labels across 1,270 queries, (b) activation mechanisms across 41,523 entry points, and (c) reconstruction completeness across 358 installed environments. | |
| 22 | IV.1.2 | Query counts and preliminary reachability breakdown across the ten most frequent affected packages in D_R. | |
| 23 | IV.1.2 | Example application call graph and CVE-2026-40347 call path. | |
| 24 | IV.1.2 | Query concentration and application scale. | panels (a)–(e) not described |
| 25 | IV.1.2 | Path length and packages traversed. | panels (a)–(b) not described |
| 26 | V RQ1 1.1 | Answers of each tool on reachable and unreachable queries. | |
| 27 | V RQ1 1.1 | Witness steps, implicit-call mechanisms and false positives of T1. | panels (a)–(c) not described |
| 28 | V RQ1 1.1 | SCA alerts kept and filtered by F-VRA, for each SCA tool. | |
| 29 | V RQ1 1.1 | Flow of all queries from SCA alert to the decision of F-VRA. | |
| 30 | V RQ1 1.1 | F-VRA extension displaying all dependency vulnerability findings and their function-level reachability results. | |
| 31 | V RQ1 1.2 | Elapsed time per application. | |
| 32 | V RQ1 1.2 | Reuse of package facts over 899 lock files: (a) share of release uses served from the store, (b) cumulative fact-extraction time with and without the store. | |
| 33 | V RQ1 1.2 | True and false paths reported by each linking configuration. | |
| 34 | V RQ1 1.3 | F1 lost when one mechanism of T1 is removed. | |
| 35 | V RQ2 2.1 | Localization outcome and its effect on reachability. | panels (a)–(b) not described |
| 36 | VI.1 | Reachable SCA alerts found against alerts reviewed, for three review orders. | shown 32 |
| 37 | VI.2 | Median elapsed time per application and F1 of each analysis. Open markers: F1 on the applications the baseline completed, or F-VRA including fact extraction. | shown 33; not cited in text |
| 38 | VI.3 | Reachability of T1 against the number of localized targets, without (a) and with (b) the patch. Dashed lines: the same measure with the reference functions. | shown 34 |
| 39 | Appendix | F-VRA extension displaying vulnerability findings with recorded call-path evidence. | shown 35 |
| 40 | Appendix | F-VRA extension providing inline vulnerability annotations, vulnerable-function mapping, and detailed reachability evidence in Visual Studio Code. | shown 36 |

## Tables

| No. | Section | Caption | Note |
|---|---|---|---|
| 1 | I.5 Research Scope | Research scope and exclusions. | |
| 2 | II.5 Positioning and Research Gap | Comparative fit–gap analysis of existing research on function-level vulnerability assessment. | |
| 3 | III.3 Evaluation Procedure | Confusion matrix for structural reachability detection. | IV.1 also cites "Table 3" for a dataset summary that is no longer in the docx |
| 4 | IV.1.2 | Dependency and call-graph scale of the 358 applications. | *(edit)* placeholder "Bảng thống kê ?? …" |
| 5 | IV.2 Experimental Setup | Analysis configurations. | *(edit)* was "Configuration setting" |
| 6 | IV.2 | Mechanisms removed in the ablation study. | *(edit)* was "Analysis mechanism for ablation study" |
| 7 | IV.3 Experimental Environment | Hardware and software environment. | add period |
| 8 | IV.3 | Resource limits and analysis parameters. | add period; text cites it as "Table 9" |
| 9 | V RQ1 1.1 | Detection results on 1,270 queries. | |
| 10 | V RQ1 1.1 | Completion of the call-graph analyses on the 358 applications. | |
| 11 | V RQ1 1.1 | Detection on the applications each baseline completed. | |
| 12 | V RQ1 1.1 | SCA alerts before and after filtering by F-VRA. | *(new)* caption missing |
| 13 | V RQ1 1.2 | Elapsed seconds per application. | shown 12 |
| 14 | V RQ1 1.2 | Reuse of package facts. | *(new)* caption missing |
| 15 | V RQ1 1.2 | Linking configurations of F-VRA. | shown 13 |
| 16 | V RQ1 1.2 | Analysed slice against the whole installed environment. | shown 14 |
| 17 | V RQ1 1.3 | Recall by property of the reference path. | shown 15 |
| 18 | V RQ1 1.3 | Ablation of T1. | shown 16 |
| 19 | V RQ2 2.1 | Localization accuracy. | *(new)* caption missing |
| 20 | V RQ2 2.1 | First-ranked functions that are absent from the installed code. | shown 17 |
| 21 | V RQ2 2.2 | Reachability of T1 with each choice of targets. | shown 18 |
| 22 | V RQ2 2.2 | Localization errors that change the verdict of T1, by direction. | shown 19 |

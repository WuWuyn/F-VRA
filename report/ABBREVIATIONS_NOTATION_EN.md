# Abbreviations

A list of abbreviations, acronyms, configuration identifiers and mathematical symbols used in this report, with their meanings.

| Abbreviation / Symbol | Meaning |
|---|---|
| API | Application Programming Interface |
| ASGI | Asynchronous Server Gateway Interface |
| AST | Abstract Syntax Tree |
| B0 | Version-based detection baseline (union of OSV-Scanner, pip-audit, Semgrep SC and Snyk Open Source) |
| B1 | Import-based reachability baseline |
| BM25 | Best Matching 25 (Okapi BM25 ranking function) |
| C1 | T1 with application-level context sensitivity |
| CLI | Command-Line Interface |
| CORS | Cross-Origin Resource Sharing |
| CPU | Central Processing Unit |
| CVE | Common Vulnerabilities and Exposures |
| CVE-to-VF | CVE-to-Vulnerable-Function Mapping |
| D_LEX | Lexical localization baseline (term-weighted vector space model) |
| D_SEM | Semantic localization baseline (LLM-extracted vulnerability aspects) |
| F-VRA | Function-level Vulnerability Reachability Analysis |
| FN | False Negative |
| FP | False Positive |
| GHSA | GitHub Security Advisory |
| GiB | Gibibyte |
| HTTP | Hypertext Transfer Protocol |
| IDE | Integrated Development Environment |
| JSON | JavaScript Object Notation |
| LLM | Large Language Model |
| MCP | Model Context Protocol |
| MRO | Method Resolution Order |
| MRR | Mean Reciprocal Rank |
| N | Name-based resolution with a permissive suffix fallback |
| NVD | National Vulnerability Database |
| OAuth | Open Authorization |
| OSS | Open-Source Software |
| OSV | Open Source Vulnerabilities |
| PyPI | Python Package Index |
| REST | Representational State Transfer |
| RQ | Research Question |
| S0 | Strict name-based resolution |
| S1 | S0 with inference mechanisms and precomputed package call-graph edges |
| S2, S3, S4, T3 | Configurations with a same-name fallback; a suffix -k (e.g. S3-5, T3-3) sets the maximum number of candidates |
| SBOM | Software Bill of Materials |
| SC | Supply Chain (Semgrep Supply Chain) |
| SCA | Software Composition Analysis |
| SZZ | Śliwerski–Zimmermann–Zeller algorithm |
| T1 | Primary F-VRA configuration: inference over release-level facts, without precomputed package graphs |
| TN | True Negative |
| TP | True Positive |
| URL | Uniform Resource Locator |
| VF | Vulnerable Function |
| 𝒟_VF, 𝒟_R | Function-Level Vulnerability Dataset; Application Vulnerability Reachability Dataset |
| t_cut | Historical observation cutoff |
| 𝒬 | Set of evaluated vulnerability queries |
| q = (p, c, r) | Query of application p, vulnerability c and installed affected release r |
| k | Import package |
| C_p, E_p, Scope_p | Source tree, entry points and analyzed import packages of application p |
| V_c | Reference vulnerable-function set of c |
| T_q, T_K | Target set of query q; top-K localized functions |
| K | Number of top-ranked functions kept as targets |
| y_q, ŷ_q | Reference and predicted reachability label of q |
| L | Vulnerable-function localizer |
| Fun_r | Functions extracted from the code of release r |
| d_c, fix_c | Advisory description and fixing patch of c |
| rk_m(g), w_m | Rank of function g under ranker m ∈ {lex, emb}; fusion weight of m |
| u_g, rank_u | Fused retrieval score of g; ranking by u_g |
| Fun_fix, Fun_fix⁺ | Patch seed functions; seeds expanded by up to two hops |
| 𝒫, 𝒫⋆ | Candidate pool; tournament finalists |
| w(g, g′), g ≻ g′ | Pairwise LLM outcome; g preferred over g′ |
| V_g, V⋆_g | Swiss-round score; round-robin wins of g |
| φ | Package fact extractor |
| F_p, F_k, F | Project facts; facts of package k; all facts loaded for p |
| h_k | Content digest of package k |
| S | Persistent fact store |
| e, e₁ ⊔ e₂ | Symbolic expression; choice between alternatives |
| param(f, i) | i-th parameter of function f |
| s | Call site |
| τ_i, d_i | Declared type and default value of the i-th parameter |
| Λ | Application-context linker |
| Obj, ⊤ | Abstract objects; unknown value |
| inst(C), bound(C, m) | Instance of class C; method m bound to an instance of C |
| σ, ⟦e⟧σ | Value environment; objects obtained by evaluating e under σ |
| callee(o) | Function invoked when object o is called |
| R_p, pred_p | Reached functions of p; predecessor (caller, call site) of each reached function |
| O_p, done_p | Open call sites; whether linking reached its fixpoint within budget |
| W | Linking worklist |
| κ, μ | Widening threshold (60); subclass expansion bound (8) |
| Δ, δ_q | Decision function; verdict of q (REACHABLE, NO_PATH or UNKNOWN) |
| π_q | Witness call path of q |
| P, R, F1 | Precision, recall, F1-score |
| Hit@K, Recall@K, MRR@20 | Localization hit rate and recall at cutoff K; mean reciprocal rank at cutoff 20 |
| rank_c | Rank of the first reference function for c |
| 𝟙[·], \|X\| | Indicator function; cardinality of set X |
| ΔF1 | F1(T_K) − F1(V_c), the change in F1 when localized targets replace reference targets |
| ρ | Spearman rank correlation coefficient |

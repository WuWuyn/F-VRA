# III. Methodology

This section states the problem formally, presents the research framework (Fig. 13) and then follows its three phases. Phase 1 builds the two datasets: the CVE-to-VF dataset $\mathcal{D}_{\mathrm{VF}}$ and the reachability dataset $\mathcal{D}_{\mathrm{R}}$ (Section 3). Phase 2 analyses every query with F-VRA and with the baselines (Section 4). Phase 3 scores the answers against the labels to answer RQ1 and RQ2 (Section 5). The tool versions, run limits and machines are given in Section IV.

## 1. Problem Formulation and Notation

**Applications and environments.** An application $p$ consists of its own code $C_p$ and its environment $\mathit{Env}_p$, the set of import packages installed with it. Each package $k \in \mathit{Env}_p$ belongs to a release $r(k)$, that is, one version of one distribution as published on PyPI. For a piece of code $x$, we write $\mathit{Fun}(x)$ for the functions that $x$ defines. The *entry points* $E_p \subseteq \mathit{Fun}(C_p) \cup \bigcup_{k \in \mathit{Env}_p} \mathit{Fun}(k)$ are the functions that the runtime or a framework invokes on behalf of the application: routes and views, command-line commands, `__main__` blocks, tools of an MCP server, and handlers inside a package that the application activates, such as a middleware class it registers.

**Queries.** An SCA alert pairs $p$ with a CVE $c$ whose affected version range contains a release $r$ installed in $\mathit{Env}_p$. We call
$$q = (p, c, r)$$
a *query*. Its *vulnerable functions* $V_c \subseteq \mathit{Fun}(r)$ are the functions of $r$ that contain the flaw described by $c$. Strictly, $V_c$ depends on the release, since a function can be renamed, moved or absent in another version; we write $V_c$ when $r$ is clear from the query.

**Reachability.** Let $\to$ be the call relation of $p$, closed over the application and all installed packages, where $f \to g$ holds if executing $f$ can invoke $g$ directly, or through a framework, a callback or the runtime. The query $q$ is *reachable* if there is a path
$$e = f_0 \to f_1 \to \dots \to f_n = v, \qquad f_0 \in E_p,\; v \in V_c .$$
The path may cross any number of packages, so vulnerabilities in transitive dependencies are covered. Reachability is a structural property: a path shows that the vulnerable code can be invoked, not that it can be exploited, and branch conditions on the path are not considered.

**Analysis.** A reachability analysis $b$ answers each query with a verdict
$$\delta_b(q) \in \{\textsf{REACHABLE}, \textsf{NO\_PATH}, \textsf{UNKNOWN}\}$$
and, for $\textsf{REACHABLE}$, returns a witness path $\pi_b(q)$. We omit the subscript for F-VRA. Static analysis of Python cannot model every call, for example calls through reflection or native code. $\textsf{NO\_PATH}$ therefore states that no path exists under the semantics the analysis models, and $\textsf{UNKNOWN}$ states that the analysis did not finish or lacked the code it needed.

**Ground truth.** Each query of $\mathcal{D}_{\mathrm{R}}$ carries a label $y_q \in \{0, 1\}$, where $y_q = 1$ means reachable, and evidence $e_q$: the reference path for a reachable query, and the points at which every explored caller chain stops for an unreachable one. The labels are used only in Phase 3.

Table 1 collects the notation used in the rest of the paper.

**Table 1.** Notation.

| Symbol | Meaning |
|---|---|
| $p$, $C_p$, $\mathit{Env}_p$ | application, its code, its installed packages |
| $k$, $r(k)$, $h(k)$ | import package, its release, digest of its source |
| $\mathit{Scope}_p \subseteq \mathit{Env}_p$ | analysed scope: packages whose code may be followed |
| $E_p$ | entry points of $p$ |
| $c$, $d_c$, $\mathit{fix}_c$ | CVE, its description, its fixing patch (if any) |
| $q = (p, c, r)$ | query |
| $V_c$ | reference vulnerable functions of $c$ in $r$ |
| $\rho(v)$ | role of $v \in V_c$: root cause or usage site |
| $y_q$, $e_q$ | label and evidence of $q$ |
| $\mathcal{D}_{\mathrm{VF}}$, $\mathcal{D}_{\mathrm{R}}$ | CVE-to-VF dataset, reachability dataset |
| $\mathcal{L}$, $T_q$ | localization, targets of $q$ (first $K$ localized functions) |
| $\varphi$, $F_p$, $F_k$, $S$ | fact extractor, application facts, package facts, fact store |
| $\Lambda$, $\sigma$, $\llbracket e \rrbracket_\sigma$ | linking, value environment, value of expression $e$ |
| $R_p$, $\mathit{pred}_p$, $O_p$, $\mathit{done}_p$ | reached functions, first-call records, open calls, completion flag |
| $\Delta$, $\delta(q)$, $\pi(q)$ | decision, verdict, witness path |
| $\mathcal{B}$, $\delta_b(q)$ | baselines, verdict of baseline $b$ |

## 2. Research Framework

Fig. 13 shows the research framework. It is organised in three phases, and the separation between them is what keeps the evaluation fair: the ground truth built in Phase 1 flows only into Phase 3, never into Phase 2.

![Fig. 13](figures/framework/research-framework-landscape.png)

**Fig. 13.** Research framework of the study.

**Phase 1: dataset construction.** The inputs are three public sources observed at a fixed time $t_0$: security advisories with their fixing patches $\mathit{fix}_c$, open-source Python applications with their code $C_p$, and the releases $r$ published on PyPI. Patch analysis maps each fixing patch to the functions it changes, and VF verification decides which of these functions carry the flaw and with which role $\rho$. The result is $\mathcal{D}_{\mathrm{VF}} = \{(c, V_c)\}$. In a second lane, the environment $\mathit{Env}_p$ of each application is reconstructed and its entry points $E_p$ are extracted. The vulnerable functions $V_c$ are bound to the exact releases installed in each environment, and every query is labelled with $y_q$ and evidence $e_q$, then checked. The result is $\mathcal{D}_{\mathrm{R}} = \{(q, y_q, e_q)\}$.

**Phase 2: analysis.** F-VRA and the baselines $\mathcal{B}$ receive the same inputs for each query: the application code, the installed packages of the analysed scope, the entry points and the target functions. F-VRA computes the targets $T_q = \mathcal{L}(c, r)$ from the advisory, builds the facts $F_p$ and $F_k$, links them from $E_p$, and returns $(\delta(q), \pi(q))$. The baselines return $\delta_b(q)$ for $b \in \mathcal{B}$.

**Phase 3: evaluation.** The verdicts are scored against the labels. The two research questions use the same analysis but different targets:

- for **RQ1**, the targets are the reference functions, $T_q = V_c$, so that reachability is measured independently of localization;
- for **RQ2**, the targets are the first $K$ localized functions, $T_q = \{g_1, \dots, g_K\}$, and every other input stays the same.

Table 2 relates each sub-question to its objective, the data it uses and the quantities it measures. Section 5 defines these quantities.

**Table 2.** Research questions, objectives and measurements.

| RQ | Objective | Data | Measured |
|---|---|---|---|
| RQ1a: what does reachability add over SCA and call-graph tools? | O1a: compare F-VRA with four SCA tools, an import check, Semgrep's reachability rules, PyCG and PyFlow on the same queries, entry points and reference functions | $\mathcal{D}_{\mathrm{R}}$, $T_q = V_c$ | $P$, $R$, $F_1$; queries found by one tool only; precision of the SCA alerts kept |
| RQ1b: what does reusing package facts change in cost and precision? | O1b: measure analysis time and reuse of stored facts; compare F-VRA with a variant that adds precomputed per-package call graphs | $\mathcal{D}_{\mathrm{R}}$, lock files | time per application; share of package uses served from the store; verdicts that change |
| RQ1c: what breaks the paths, and what creates false ones? | O1c: locate the first broken call of every missed path; classify missed and false paths by mechanism | $\mathcal{D}_{\mathrm{R}}$, $e_q$ | recall by path property; break points by location and kind; false paths by cause |
| RQ2a: what limits localization, with and without the patch? | O2a: evaluate localization on $\mathcal{D}_{\mathrm{VF}}$ in both modes; identify where it fails | $\mathcal{D}_{\mathrm{VF}}$ | Hit@$K$, Recall@$K$, MRR; failure stage |
| RQ2b: which localization errors change the verdict, and in which direction? | O2b: replace $V_c$ by the top-$K$ localized functions, keep all other inputs, and classify the queries whose verdict changes | $\mathcal{D}_{\mathrm{R}}$, $T_q = \{g_1..g_K\}$ | $\Delta F_1$; changed queries by error kind and direction |

## 3. Phase 1: Dataset Construction

The two datasets are built in sequence and linked by normalised CVE identifiers, package names, release versions and function identities. $\mathcal{D}_{\mathrm{VF}}$ provides the vulnerable functions of each CVE in the upstream repository of the affected package; $\mathcal{D}_{\mathrm{R}}$ places these functions in the releases that real applications install and labels whether each application reaches them. Every step writes its output once, together with the SHA-256 digest of every file, and the next step reads only files whose digest matches. All sources are observed at the same time $t_0$ = 1 December 2026, 00:00 UTC.

### 3.1 CVE-to-VF Dataset $\mathcal{D}_{\mathrm{VF}}$

The unit of $\mathcal{D}_{\mathrm{VF}}$ is a *CVE–package group*, a vulnerability together with one affected package. A record is
$$\big(c,\; k,\; V_c,\; \rho,\; \mathit{ev}_c\big), \qquad \rho : V_c \to \{\textsf{root\_cause}, \textsf{usage\_site}\},$$
where $\mathit{ev}_c$ is the evidence that supports $V_c$. We write $\mathcal{D}_{\mathrm{VF}} = \{(c, V_c)\}$ when the other fields are not needed. The construction has four steps.

**Advisory aggregation.** Python security advisories are collected from several vulnerability databases and merged through their aliases, so that one vulnerability disclosed under several identifiers becomes one record. A vulnerability that affects several packages yields one group per package, which preserves the many-to-many relation between vulnerabilities and packages.

**Domain screening and source resolution.** Groups are kept when the affected package serves web or backend applications, the domain of $\mathcal{D}_{\mathrm{R}}$. For each kept group, the upstream repository is resolved, together with the fixing commit $\mathit{fix}_c$ and the last vulnerable revision before it. When no fixing commit is linked, release notes, pull requests, issue discussions, proof-of-concept exploits and maintainer statements are used to locate the fix.

**Patch analysis.** The functions changed by the fix are obtained from a structural diff of the two revisions:
$$\mathit{Fun}_{\mathit{fix}}(c) = \{\, g \in \mathit{Fun}(r^{\uparrow}_c) \mid \mathit{lines}(g) \cap \mathit{lines}(\mathit{fix}_c) \neq \emptyset \,\},$$
where $r^{\uparrow}_c$ is the last vulnerable revision and $\mathit{lines}$ gives the source lines of a function or the old side of the hunks of a patch. $\mathit{Fun}_{\mathit{fix}}(c)$ is a candidate set, not the answer: a security fix often also refactors code, adds defensive checks or changes callers that do not carry the flaw, and the flawed function is not always among the functions the fix changes.

**VF verification.** Two reviewers independently examine each candidate set against the advisory and the source, and decide which functions carry the flaw. Each verified function receives its role $\rho(v)$: *root cause* when it implements the flawed behaviour, *usage site* when it invokes that behaviour in a way that exposes it. Each group also receives a mapping type: a single function, several independent functions, or several functions that realise the flaw together. The evidence $\mathit{ev}_c$ records whether $V_c$ is supported by the patch or by an advisory, a proof of concept or a maintainer statement. Disagreements are resolved by discussion or by a third reviewer. The candidate pools that the localization methods later build are kept apart from these annotations, so that no method sees the verified functions.

The yield of each step and the composition of $\mathcal{D}_{\mathrm{VF}}$ are reported in Section IV.

### 3.2 Reachability Dataset $\mathcal{D}_{\mathrm{R}}$

The unit of $\mathcal{D}_{\mathrm{R}}$ is a query $q = (p, c, r)$. A record is $(q, y_q, e_q)$, together with $E_p$, $V_c$, the installed environment $\mathit{Env}_p$ and descriptive attributes of the query (dependency type, severity, weakness class). The construction has seven steps; each step records its exclusions with a reason code.

**Step 1: CVE catalogue.** The groups of $\mathcal{D}_{\mathrm{VF}}$ are matched with the official CVE records, the reviewed PyPI advisories and the list of release files on PyPI, all as of $t_0$. A group is kept if it maps to a single CVE identifier and its affected range contains at least one release published before $t_0$. The catalogue is then frozen, before any application is searched, so that the availability of applications cannot influence which vulnerabilities are studied.

**Step 2: application discovery.** Public GitHub repositories that declare a catalogued package in a dependency manifest or lock file are retrieved by code search and deduplicated. They are filtered by repository metadata and activity, removing forks, archived projects, tutorials and repositories without recent commits. For each remaining repository, the dependency files at the last commit before $t_0$ are read again, and a CVE–repository pair is kept when the declared or locked version lies in the affected range of $c$. The source code is then inspected for the construction of a web server, an API or an MCP server, outside tests and examples, and repositories that are reusable libraries rather than applications are removed. A small number of applications is set aside as a development cohort for tool calibration and is not part of the evaluation.

**Step 3: environment reconstruction.** For each application, the environment $\mathit{Env}_p$ is installed in an isolated Linux x86-64 container, with the Python version that the repository declares (3.8 to 3.14). Versions pinned in a lock file are kept, and their hashes are checked against the lock file; versions that are not pinned are resolved using only releases published before $t_0$. Platform and environment markers are evaluated for the target machine, so that a package that is locked but not installed on Linux, or installed only in development, is not counted. A pair becomes a query only if the affected release $r$ is actually installed. When other packages fail to install, the environment is kept as partial and the query is flagged, because the missing code could hide a path.

**Step 4: entry-point extraction.** A static extractor reads the source of the application and lists the functions at which execution begins:
$$E_p = E^{\mathit{main}}_p \cup E^{\mathit{cli}}_p \cup E^{\mathit{web}}_p \cup E^{\mathit{mcp}}_p \cup E^{\mathit{hook}}_p \cup E^{\mathit{pkg}}_p ,$$
namely `__main__` blocks and declared scripts; command-line commands; web routes, Django views and REST resources; tools and handlers of MCP servers; hooks, middleware and dependencies that the application registers; and handlers inside a package that the application activates, such as the views of a URL configuration it includes. Directories of tests, documentation, examples and benchmarks are excluded. If no entry point is found, the queries of the application are excluded; the extractor never treats every function as an entry point. The same $E_p$ is given to F-VRA and to every baseline.

**Step 5: release binding.** $\mathcal{D}_{\mathrm{VF}}$ gives the vulnerable functions $V^{\uparrow}_c \subseteq \mathit{Fun}(r^{\uparrow}_c)$ in the upstream repository, whereas a query needs them in the installed release $r$. A binding function
$$\beta : (V^{\uparrow}_c, r) \mapsto V_c \subseteq \mathit{Fun}(r)$$
maps each upstream function to its counterpart in $r$. First, each function of $V^{\uparrow}_c$ is looked up by file and qualified name in the installed wheel of $r$. Second, every installed release, whether its match is complete or not, is examined by an LLM agent that reads the fixing patch and the code of the release and decides, with written evidence, whether the matched functions contain the pre-fix vulnerable code (*confirmed*), whether the code lives in a function with another name or location (*remapped*), whether the release does not contain the vulnerable code at all (*absent*), or whether the case cannot be settled (*unsure*). Third, a program checks that every bound function exists in the release, is unique and lies in the stated file. Queries whose release has no bound function are excluded, and queries bound with an *unsure* decision are flagged so that they can be filtered.

**Step 6: labelling.** Each query is labelled by an LLM agent that sees the application code, the code of every installed package, the entry points $E_p$, the bound functions $V_c$ and the advisory text. The agent is not allowed to run any call-graph tool, to see the output of F-VRA or of the baselines, or to execute project code. It searches backwards: starting from each $v \in V_c$, it finds the callers of $v$ in the installed code, then the callers of those callers, until it reaches an entry point or the callers run out. The label is
$$y_q = \begin{cases} 1 & \text{if a path } e_q = \langle f_0, \dots, f_n \rangle,\ f_0 \in E_p,\ f_n \in V_c, \text{ is found},\\ 0 & \text{if every caller chain from every } v \in V_c \text{ ends before an entry point.} \end{cases}$$
For $y_q = 1$, the evidence $e_q$ lists every edge $(f_{i-1}, f_i)$ with the file and line of the call and its kind, $\mathit{kind}(f_{i-1}, f_i) \in \{\textsf{call}, \textsf{implicit}\}$. An edge is *implicit* when the call is made by a framework, a registry, a callback or the runtime rather than written in the source, for example a router invoking a registered view or a thread running the function passed to it. For $y_q = 0$, the evidence $e_q$ is the *frontier*: every function at which a chain stopped, with the reason. When a negative query has a complete path that starts at a function the entry-point policy does not count, for example a server started from the command line, the path is recorded as a *near miss* and the label stays $0$. The labelling rules follow the definition of Section 1. A call below a branch condition counts, but a method call counts only if the code creates an object of the receiver's class or a registry in the code lists it; a middleware that nobody registers or a class that nobody creates gives no edge. Cases decided once are recorded in the guideline and applied to every repository in the same way. A query that the agent cannot settle from the code is excluded with its reason.

**Step 7: quality checks.** Four checks are applied to the labels:
- a program verifies every decision: each function on $e_q$ exists, each edge points to a line that names the callee, each path starts in $E_p$ and ends in $V_c$, and each negative label covers every $v \in V_c$;
- a second agent relabels a sample of queries blind to the first label, and the agreement is reported;
- queries of the same repository with the same vulnerable functions must carry the same label;
- each disagreement found is traced to its cause, and all labels that share that cause are re-examined.

The labels and the bound functions are produced by agents and checked by programs; they are not reviewed one by one by a person. We therefore report the results as agreement with these labels, and we release the labels with their evidence so that they can be checked independently. The yield of each step and the composition of $\mathcal{D}_{\mathrm{R}}$ are given in Section IV.

**Label scope and analysed scope.** The labels are decided over the whole installed environment $\mathit{Env}_p$. The tools, in contrast, receive the *dependency slice*
$$\mathit{Scope}_p = \{\, k_c \,\} \cup \{\, k \in \mathit{Env}_p \mid k \text{ depends on } k_c \text{ directly or transitively} \,\},$$
taken over every vulnerable package $k_c$ of the application, together with the application code $C_p$. A reference path that passes through a package outside $\mathit{Scope}_p$ cannot be followed by any tool restricted to the slice. We keep these paths in the dataset, flag them, and report recall both on all reachable queries and on those whose path lies inside the slice. RQ1b also compares the slice with the whole environment.

## 4. Phase 2: Analysis with F-VRA and the Baselines

### 4.1 Overview of F-VRA

F-VRA computes the verdict of a query as a composition of four transformations (Fig. 14):
$$
\underbrace{(c, r) \xrightarrow{\;\mathcal{L}\;} T_q}_{\text{localization}}
\qquad
\underbrace{C_p \xrightarrow{\;\varphi\;} F_p}_{\text{project analysis}}
\qquad
\underbrace{k \xrightarrow{\;\varphi,\,S\;} F_k}_{\text{package analysis}}
\qquad
\underbrace{(F_p, \{F_k\}, E_p) \xrightarrow{\;\Lambda\;} (R_p, \mathit{pred}_p, O_p, \mathit{done}_p)}_{\text{linking}}
$$
followed by the decision $\delta(q) = \Delta(T_q, R_p, \mathit{done}_p)$ and the witness $\pi(q)$, which is read from $\mathit{pred}_p$.

![Fig. 14](figures/framework/fvra-transform.png)

**Fig. 14.** F-VRA as a sequence of data transformations. Shaded boxes are inputs and outputs; rounded boxes are processing steps, each labelled with the mapping it computes; arrows carry the data passed between steps.

The transformations differ in what they depend on, and this is the basis of reuse. $\mathcal{L}$ depends only on the CVE and the release, never on the application. $\varphi(k)$ depends only on the package, so it is computed once and shared by every application that installs $k$. Only $\Lambda$ depends on both the application and its packages, and it runs once per application: a single result $R_p$ answers every query of $p$. Moreover, $\Lambda$ does not read the targets, so $R_p$, $\mathit{pred}_p$ and $\mathit{done}_p$ are the same whatever $T_q$ is. This is what allows RQ2 to replace the targets while keeping everything else fixed.

The central design choice is the boundary between $\varphi$ and $\Lambda$. F-VRA adapts the summary-then-link approach of Jam [ref], designed for JavaScript, to Python. Approaches that reuse analysis across an ecosystem typically store a call graph per package and join these graphs per application [2], [32], [46]. In Python, however, many calls inside a library are decided by its caller: the library calls a function the application passed in, invokes a method on an object the application created, or dispatches to a subclass the application defined [30], [38], [40]. A per-package call graph must leave such edges out or guess them, and any edge it keeps is asserted for every caller of the package. F-VRA therefore lets $\varphi$ produce *facts* in which every call target is still an unevaluated expression, and it resolves all calls, in the application and in its packages, inside $\Lambda$, using the values that the application actually supplies.

### 4.2 CVE-to-VF Localization $\mathcal{L}$

Localization is a function
$$\mathcal{L} : (c, r) \mapsto \langle g_1, g_2, \dots, g_{20} \rangle, \qquad g_i \in \mathit{Fun}(r),$$
that ranks the functions of the affected code by how likely each one is to contain the vulnerability described by $c$. The targets of a query are its first $K$ functions,
$$T_q = \{g_1, \dots, g_K\}.$$
The rest of F-VRA uses only $T_q$, so any localizer can be plugged in, and setting $T_q = V_c$ evaluates reachability independently of localization. The design follows the two-mode approach of VFArCHE [ref], adapted to Python. In the *patch-present* mode, the fixing patch $\mathit{fix}_c$ is used when it exists; in the *patch-hidden* mode, only the advisory is used, which is the situation for a newly disclosed CVE or one fixed without a public patch. Both modes take five steps.

**Function extraction.** Every function of the code under analysis is parsed into a record with its name, qualified name, file, line range, docstring and body. In our evaluation, localization ranks the functions of the last vulnerable revision of the upstream repository, $\mathit{Fun}(r^{\uparrow}_c)$, as $\mathcal{D}_{\mathrm{VF}}$ does; the targets are carried to the installed release $r$ by file and qualified name. A target with no counterpart in $r$ cannot be reached, and RQ2 examines this mismatch.

**Retrieval.** The query text is the CVE description $d_c$. Two rankers order the functions by their textual similarity to $d_c$: BM25 over the name, qualified name, file, docstring and body of each function, and the cosine similarity of their embeddings. Let $\mathit{rk}_m(g)$ be the rank of $g$ under ranker $m \in \{\mathit{lex}, \mathit{emb}\}$. The two rankings are merged by weighted reciprocal rank fusion:
$$s(g) = \sum_{m} \frac{w_m}{60 + \mathit{rk}_m(g)}, \qquad w_{\mathit{lex}} = 0.45,\; w_{\mathit{emb}} = 0.55,$$
where a function with a BM25 score of zero receives no lexical term. We write $\mathit{rank}_s$ for the functions ordered by decreasing $s(g)$. Lexical matching finds functions that share identifiers with the advisory, such as a parameter or option it names; embedding similarity finds functions whose behaviour matches the description in other words.

**Patch tracking (patch-present mode).** A patch tracker selects functions from the patch in two stages. It first takes the *seeds*: the functions whose lines overlap a changed line on either side of the patch, the functions named in the headers of the changed hunks, the functions whose names are called in the changed lines, and the functions that reference a global, import or symbol the patch changes. Common names such as `get` or `append` are ignored, and a called name shared by more than 25 functions is not used as a seed. It then expands the seeds through the callers, the callees and the functions that use the same data, up to two steps away:
$$\mathit{Fun}^{+}_{\mathit{fix}} = \{\, g \mid \mathrm{dist}(g, \mathit{Fun}_{\mathit{fix}}) \le 2 \,\},$$
where $\mathrm{dist}$ counts steps over these three relations and $\mathit{Fun}_{\mathit{fix}}$ denotes the seeds. The expansion is needed because the function that contains the flaw is not always the one the fix changes [24], [44].

**Candidate pool.** The pool $P$ holds at most 100 functions. In the patch-present mode, it lists the tracked functions first and fills the remaining places with the best functions of $\mathit{rank}_s$:
$$P = \mathit{Fun}^{+}_{\mathit{fix}} \cdot \mathit{rank}_s, \qquad |P| \le 100,$$
where $\cdot$ denotes concatenation without repetition, truncated to the size limit. In the patch-hidden mode, $P$ is the first 100 functions of $\mathit{rank}_s$.

**Pairwise ranking.** An LLM compares the candidates two at a time. For a pair $(g, g')$, it receives the CVE description and the name, file and source of both functions, and it answers which one is more likely to be vulnerable, or that they are tied. We write the outcome as
$$w(g, g') \in \{0, \tfrac{1}{2}, 1\}, \qquad w(g', g) = 1 - w(g, g'),$$
with $w(g, g') = 1$ when $g$ is preferred, written $g \succ g'$. A relative judgement of this kind is easier to make consistently than an absolute score for each function. Comparing all pairs of 100 candidates would need 4,950 calls, so the comparisons are organised as a tournament. The candidates start in their pool order, and each candidate has a score $W(g) = 0$. In each of 8 Swiss rounds, the candidates are sorted by $W$ (with ties broken by $s$), adjacent candidates are paired, and each pair adds $w(g, g')$ to $W(g)$ and $w(g', g)$ to $W(g')$. The 20 candidates with the highest $W$ become finalists and play every other finalist once. The finalists are ordered by their wins in this round robin,
$$W^{\star}(g) = \sum_{g' \in P^{\star} \setminus \{g\}} w(g, g'),$$
where $P^{\star}$ is the set of finalists, and this order is the output $\langle g_1, \dots, g_{20} \rangle$ of $\mathcal{L}$. A ranking costs at most $8 \cdot 50 + \binom{20}{2} = 590$ comparisons, and identical pairs are answered once.

### 4.3 Fact Extraction $\varphi$ and the Fact Store $S$

**Unit of analysis.** The unit of extraction and reuse is the *import package*, the top-level module or package directory that a release installs, such as `starlette` or `python_multipart`. Its digest $h(k)$ is computed from its name, the relative path of each Python file and the hash of each file's content, so two environments that contain the same source code of $k$ share one digest, whatever release, wheel or version label it came from. The application is treated as one more import package.

**Expressions.** The extractor describes every value of the program by a symbolic expression that the linker evaluates later. Let $\mathcal{E}$ be the language
$$ e ::= x \;\mid\; \mathsf{param}(f, i) \;\mid\; \mathsf{self}.a \;\mid\; e.a \;\mid\; e(e_1, \dots, e_n) \;\mid\; \mathsf{lit} \;\mid\; e_1 \sqcup e_2 ,$$
where $x$ is a module-level or imported name, $\mathsf{param}(f, i)$ the $i$-th parameter of function $f$, $e.a$ an attribute read, $e(e_1, \dots, e_n)$ the result of a call, $\mathsf{lit}$ a literal or built-in value, and $e_1 \sqcup e_2$ a choice between alternatives. Functions, lambdas and classes defined in the code, `super()`, properties and the value promised by a type annotation are also expressions. Anything outside these forms is recorded as unknown. A few library idioms keep their meaning: `functools.partial(f, …)` is written as $f$, `getattr(x, "a")` with a literal name as $x.a$, and helpers that load an object from a dotted string, such as `import_string`, are written so that the linker can resolve the string. A container is written as the union of its elements.

**Extraction.** $\varphi$ parses every Python file of an import package into a syntax tree; it never imports or executes the code, and a file that cannot be parsed is skipped without stopping the package. Within each module, class and function body, a first pass collects what each statement binds, and a second pass evaluates the right-hand side of each binding once every name of the scope is known, so that a name used before its assignment in the text is still recognised as local. Each variable keeps at most six alternative expressions. The facts are:

- for each function $f$: its module and class; its kind (function, static method, class method or property); its parameters with declared types $\tau_i$ and defaults $d_i$; its decorators; the assignments $\ell \leftarrow e$ to locals and to attributes of `self`; the expressions it returns or yields; and its call sites $s = e_0(e_1, \dots, e_n)$, each with its line;
- for each class $C$: its base classes $\mathit{bases}(C)$, its methods $\mathit{methods}(C)$ and the expressions assigned to its attributes;
- for each module: its bindings, its imports and its star imports, with the module body recorded as one more function.

Calls that the syntax hides are added as call sites: a `with` statement calls `__enter__` and `__exit__`, a `for` loop calls `__iter__`, and a subscript calls `__getitem__`. A type annotation is turned into the value it promises: `Optional`, `Union` and `X | Y` are unfolded, `List[H]` is written as `H`, and `Type[C]` as the class `C`. A FastAPI default `Depends(f)` gives the parameter what $f$ returns.

Expressions are recorded, not evaluated. A call such as `app.run()` inside a library is stored as $\mathsf{param}(f, 1).\mathit{run}()$, and which function it calls stays undefined until an application binds the parameter. This is what makes the facts independent of any application.

**Project and package analysis.** For the application, $F_p = \varphi(C_p)$, computed for each analysis, since the application code is not shared. For a package, extraction is memoised in the store $S$, which maps digests to facts:
$$
F_k \;=\;
\begin{cases}
S[h(k)] & \text{if } h(k) \in \mathrm{dom}(S),\\
\varphi(k), \quad S \leftarrow S \cup \{h(k) \mapsto \varphi(k)\} & \text{otherwise.}
\end{cases}
$$
Because $\varphi(k)$ contains no resolved call, it is valid for every application that installs $k$, and the digest lets a later run check that the stored facts match the installed code. The cost of analysing a new application is therefore $\varphi(C_p)$, $\varphi(k)$ for the packages of $\mathit{Scope}_p$ not yet in $S$, and one run of $\Lambda$.

### 4.4 Application-Context Linking $\Lambda$

**Abstract values.** Linking evaluates expressions of $\mathcal{E}$ to sets of abstract objects
$$\mathit{Obj} = \mathit{Fun} \;\cup\; \mathit{Cls} \;\cup\; \{\mathsf{inst}(C)\} \;\cup\; \{\mathsf{bound}(C, m)\} \;\cup\; \mathit{Mod} \;\cup\; \{\top\},$$
namely functions, classes, instances of a class, methods bound to an instance, modules and the unknown value $\top$. Properties, `super()` proxies, primitive values and names outside the analysed scope are further kinds of object; an object outside the scope is carried along but never entered. A value environment $\sigma$ maps every parameter, variable, attribute and return value to a subset of $\mathit{Obj}$, and $\llbracket e \rrbracket_\sigma$ denotes the value of $e$ under $\sigma$. A dotted name is evaluated by finding its longest prefix that is a loaded module and reading members and attributes along the rest; an attribute of a class or instance is found by walking the class and its bases in a linearised order that approximates Python's method resolution order. The analysis is flow-insensitive and context-insensitive: the values reaching a parameter from all callers are merged.

**Linking as a fixpoint.** Let $F = F_p \cup \bigcup_{k \in \mathit{Scope}_p} F_k$, where the facts of a package are loaded the first time one of its names is evaluated, so packages the program never names are never loaded. $\Lambda$ computes the least sets $R_p \subseteq \mathit{Fun}(F)$ and $\sigma$ closed under the following rules.

1. **Start.** $E_p \subseteq R_p$; an entry point that names a class starts at its constructor.
2. **Call.** For $f \in R_p$, a call site $s = e_0(e_1, \dots, e_n)$ in $f$ and $o \in \llbracket e_0 \rrbracket_\sigma$, let
$$\mathit{callee}(o) = \begin{cases} o & \text{if } o \in \mathit{Fun},\\ \mathit{init}(C) & \text{if } o = C \in \mathit{Cls} \text{ (with receiver and result } \mathsf{inst}(C)),\\ C.\texttt{\_\_call\_\_} & \text{if } o = \mathsf{inst}(C),\\ m & \text{if } o = \mathsf{bound}(C, m), \end{cases}$$
where $\mathit{init}(C)$ stands for the methods `__init__`, `__new__` and `__post_init__` of $C$. Then
$$ g = \mathit{callee}(o) \in R_p, \qquad \sigma(\mathsf{param}(g, i)) \supseteq \llbracket e_i \rrbracket_\sigma, \qquad \mathit{pred}_p(g) = (f, s) \text{ if } g \text{ is new}.$$
Arguments are bound by position and keyword, surplus arguments go to `*args` and `**kwargs`, and the receiver of a bound method is bound to its first parameter.
3. **Flow.** Every assignment $\ell \leftarrow e$ in a reached function gives $\sigma(\ell) \supseteq \llbracket e \rrbracket_\sigma$, and every return gives the result of the call its value.
4. **Declared types.** $\sigma(\mathsf{param}(f, i)) \supseteq \llbracket d_i \rrbracket_\sigma \cup \{\mathsf{inst}(C') \mid C' \preceq \tau_i\}$, where $C' \preceq \tau_i$ ranges over the declared class and its subclasses defined in the application or in the class's own package. A parameter that no caller reaches therefore still has values.
5. **Implicit calls.** A decorated function is replaced by the wrapper its decorator returns, and the wrapper receives the original function. Reading an attribute that is a property calls its getter. A callable passed to the standard library to be run later, for example by a thread, an executor or an event loop, is called, and a handler class passed to the standard-library servers in `http`, `socketserver` or `asyncio` has its documented handler methods called. A parameter named `request` that has no other value receives the request class of the web framework its module imports (Django, Django REST framework, Starlette or FastAPI, aiohttp, Sanic or Tornado). A setting read from the Django settings object yields the value the application assigns, or else Django's documented default. We call the last two the *framework rules*.

Rule 2 is where application context enters a package: an object created in $C_p$ flows through $\sigma$ into a parameter of a library function, and a call site of the library on that parameter evaluates to the application's own method. Values cross package boundaries exactly as they move inside one package.

**Computation.** $\Lambda$ keeps a worklist $W$, initialised with $E_p$. It repeatedly takes a function from $W$ and applies rules 2 to 5 to its call sites and assignments. Each computed value records which functions read it. When a value grows, every function that read it returns to $W$:
$$\sigma(\ell) \text{ grows} \;\Rightarrow\; W \leftarrow W \cup \mathit{readers}(\ell).$$
Module bodies are evaluated when the module is first needed, so that objects created at import time, such as an application object and the routes registered on it, carry their values into the framework; importing a module is not itself a call, so the functions called by a module body are not marked as reached unless a call from $E_p$ reaches them.

**Widening and open calls.** So that one ambiguous expression does not pull in most of the program, $\Lambda$ widens large value sets,
$$ |\llbracket e \rrbracket_\sigma| > \kappa \;\Rightarrow\; \llbracket e \rrbracket_\sigma = \{\top\}, $$
and a declared type stands for at most $\mu$ subclasses, beyond which only the declared class is used. We use $\kappa = 60$ and $\mu = 8$, values chosen on the development set (Section IV). A call site whose callee evaluates to $\emptyset$ or $\{\top\}$ is an *open call* and is added to $O_p$ with its reason: the callee is unknown, or the receiver of a method call is unknown. A method call on a receiver whose classes are all known and none of which defines the method is not open, because it calls into a built-in or external type. F-VRA does not guess the target of an open call from its name, because the same method name is shared by many unrelated classes.

**Termination.** Linking ends at the fixpoint, when $W = \emptyset$ and no value grows, and then $\mathit{done}_p = \mathit{true}$. It also stops when a time or size budget is reached (120 seconds or 300,000 reached functions); the result then keeps every function reached so far, and $\mathit{done}_p = \mathit{false}$.

### 4.5 Impact Decision $\Delta$ and Witness $\pi$

Given the targets $T_q$ and the linking result of $p$, the decision is
$$
\delta(q) = \Delta(T_q, R_p, \mathit{done}_p) =
\begin{cases}
\textsf{REACHABLE} & \text{if } T_q \cap R_p \neq \emptyset,\\
\textsf{UNKNOWN} & \text{else if } E_p \cap \mathit{Fun}(F) = \emptyset,\\
\textsf{NO\_PATH} & \text{else if the package of } T_q \text{ is not installed},\\
\textsf{UNKNOWN} & \text{else if } T_q \not\subseteq \mathit{Fun}(F) \text{ or } \neg\mathit{done}_p,\\
\textsf{NO\_PATH} & \text{otherwise.}
\end{cases}
$$
A target reached before a budget stops linking still yields $\textsf{REACHABLE}$, because the path found remains valid. An unfinished analysis never yields a negative answer.

For a reachable query, the witness is obtained by following $\mathit{pred}_p$ back from a reached target $t \in T_q \cap R_p$:
$$\pi(q) = \langle e, \dots, \mathit{pred}_p(\mathit{pred}_p(t)), \mathit{pred}_p(t), t \rangle, \qquad e \in E_p .$$
Each step names the file and line of the call and the rule that resolved it: entry point, name, receiver value, constructor, decorator, property or standard-library callback. An analyst can check the answer by reading these lines, and the kind of each step shows which steps rest on inferred values. For $\textsf{NO\_PATH}$ and $\textsf{UNKNOWN}$, the open calls $O_p$ show where the analysis lost track of the program.

### 4.6 Baselines $\mathcal{B}$

The baselines cover the two levels at which reachability is decided in practice. At the dependency level, an SCA tool $b$ answers $\delta_b(q) = \textsf{REACHABLE}$ when it reports the package, version and CVE of $q$ (or a verified alias of the CVE); we use OSV-Scanner, pip-audit, Semgrep Supply Chain and Snyk Open Source. The import check answers $\textsf{REACHABLE}$ when any module of $C_p$ imports the top-level package that contains a function of $T_q$. At the call-graph level, PyCG builds a context-insensitive call graph of the whole program, and PyFlow analyses the application and its packages together with one level of call-site context; for both, $\delta_b(q) = \textsf{REACHABLE}$ when the graph contains a path from $E_p$ to $T_q$. The reachability rules of Semgrep Supply Chain match code patterns written by the vendor for selected CVEs; they answer a related but different question and are scored separately. Every baseline receives the same $C_p$, $\mathit{Scope}_p$, $E_p$ and $T_q$ as F-VRA. For localization (RQ2a), F-VRA is compared with a lexical and a semantic retrieval method and with the set of functions changed by the fix. The configurations of all baselines and of the F-VRA variants are given in Section IV.

## 5. Phase 3: Evaluation Procedure

### 5.1 Common Scoring Rule

Let $Q$ be the set of queries of $\mathcal{D}_{\mathrm{R}}$. For an analysis $b$, the prediction is $\hat{y}_b(q) = \mathbb{1}[\delta_b(q) = \textsf{REACHABLE}]$, so that $\textsf{NO\_PATH}$, $\textsf{UNKNOWN}$, a failure and a timeout all count as not detected. Then
$$\mathit{TP}_b = |\{q \in Q \mid \hat{y}_b(q) = 1 \wedge y_q = 1\}|, \quad \mathit{FP}_b = |\{q \mid \hat{y}_b(q) = 1 \wedge y_q = 0\}|, \quad \mathit{FN}_b = |\{q \mid \hat{y}_b(q) = 0 \wedge y_q = 1\}|,$$
$$P_b = \frac{\mathit{TP}_b}{\mathit{TP}_b + \mathit{FP}_b}, \qquad R_b = \frac{\mathit{TP}_b}{\mathit{TP}_b + \mathit{FN}_b}, \qquad F_{1,b} = \frac{2 P_b R_b}{P_b + R_b}.$$
Each tool and configuration runs once on the same queries. We compare them by counts on the same queries, that is, by the difference in true and false positives and by the queries that one analysis decides correctly and the other does not.

### 5.2 RQ1a: Comparison with SCA and Call-Graph Tools

**Aggregate detection.** We compute $P_b$, $R_b$ and $F_{1,b}$ for F-VRA and for every $b \in \mathcal{B}$, with $T_q = V_c$.

**Complementarity.** For each tool, let $D_b = \{q \mid \hat{y}_b(q) = 1 \wedge y_q = 1\}$ be its detected reachable queries. For each baseline, we report $|D_{\text{F-VRA}} \setminus D_b|$ and $|D_b \setminus D_{\text{F-VRA}}|$, the reachable queries that only one of the two finds.

**Failures.** A call-graph tool that fails on an application leaves every query of that application undetected. To separate failures from accuracy, we also score each call-graph baseline on $Q^{\mathit{done}}_b$, the queries of the applications it completed, and score F-VRA on the same queries. Failures are reported by cause: timeout, error and memory limit.

**Alerts kept by F-VRA.** F-VRA is meant to act on the alerts of an SCA tool. For an SCA tool $s$ with alert set $A_s \subseteq Q$, the alerts kept are $A^{+}_s = \{q \in A_s \mid \delta(q) = \textsf{REACHABLE}\}$. We report the precision before and after,
$$\frac{|\{q \in A_s \mid y_q = 1\}|}{|A_s|} \quad\text{and}\quad \frac{|\{q \in A^{+}_s \mid y_q = 1\}|}{|A^{+}_s|},$$
and the reachable alerts that are not kept, $|\{q \in A_s \setminus A^{+}_s \mid y_q = 1\}|$, by tool and by severity.

### 5.3 RQ1b: Cost and Reuse of Package Facts

**Analysis time.** For an application $p$, let $t_\Lambda(p)$ be the elapsed time of loading the facts and linking, and $t_\varphi(x)$ the elapsed time of extracting the facts of $x$. We measure two settings:
$$C^{\mathit{stored}}(p) = t_\Lambda(p), \qquad C^{\mathit{scratch}}(p) = t_\Lambda(p) + t_\varphi(C_p) + \sum_{k \in \mathit{Scope}_p} t_\varphi(k).$$
$C^{\mathit{stored}}$ is the cost when the facts of every package are already in $S$; $C^{\mathit{scratch}}$ adds the extraction of the application and of every package in its scope, each package counted once for each application that uses it, so it assumes no reuse at all. For PyCG and PyFlow, we measure the elapsed time of a whole run. We report the median, the 90th and 95th percentiles, the maximum and the total over all applications. To see what drives the linking time, we relate $t_\Lambda(p)$ to $|R_p|$ and to the number of packages loaded.

**Reuse.** Over a set of applications $\mathcal{P}$, a *package use* is a pair $(p, k)$ with $k \in \mathit{Scope}_p$. A use is served from the store when an earlier application already needed the same release. The share of uses served from the store is
$$U(\mathcal{P}) = 1 - \frac{\big|\bigcup_{p \in \mathcal{P}} \mathit{Scope}_p\big|}{\sum_{p \in \mathcal{P}} |\mathit{Scope}_p|},$$
where the union counts distinct releases. In the evaluation we identify a release by the SHA-256 digest of its wheel; F-VRA keys $S$ by the digest $h(k)$ of the source of each import package, which can only merge more releases, so $U$ is a lower bound on the reuse that F-VRA achieves. We compute $U$ for the analysed slice and for the whole environment of the applications of $\mathcal{D}_{\mathrm{R}}$. To see how reuse grows with the number of applications, we also compute $U$ over a larger set of real lock files, adding applications in random order, and estimate the extraction time saved compared with analysing each application alone.

**Facts against package call graphs.** To isolate the design choice of Section 4.1, we compare F-VRA (configuration T1) with a variant S1 that uses the same facts and the same linker and, in addition, adds the edges of a call graph $G_k$ precomputed for each package:
$$f \in R_p \;\wedge\; (f, g) \in G_k \;\Rightarrow\; g \in R_p .$$
Since S1 only adds edges, $R_p^{\mathrm{T1}} \subseteq R_p^{\mathrm{S1}}$. We examine every query on which the two verdicts differ, $Q_{\neq} = \{q \mid \hat{y}_{\mathrm{T1}}(q) \neq \hat{y}_{\mathrm{S1}}(q)\}$, record whether the witness $\pi_{\mathrm{S1}}(q)$ uses an edge of some $G_k$, and count how many of these queries each configuration decides correctly.

**Analysed scope.** We run T1, S1 and the closest variant with a name fallback on the slice $\mathit{Scope}_p$ and on the whole environment $\mathit{Env}_p$, and compare $F_1$, the number of reference paths outside the slice that are found, the packages loaded and the time per application.

### 5.4 RQ1c: Broken and False Paths

**Recall by path property.** We break recall down by properties of the reference path $e_q = \langle f_0, \dots, f_n \rangle$ of each reachable query: its length $n$; its number of implicit edges $|\{i \mid \mathit{kind}(f_{i-1}, f_i) = \textsf{implicit}\}|$; whether it lies in the slice; and the dependency type, severity, affected package and application framework of the query.

**First broken call.** For each reachable query that F-VRA misses ($y_q = 1$, $\hat{y}(q) = 0$), we locate the first call of the reference path that F-VRA does not take. Linking is run again with a larger budget, which gives $R^{\prime}_p \supseteq R_p$, and the break is at
$$j(q) = \max\{\, i \mid f_i \in R^{\prime}_p \,\}, \qquad \text{broken call } (f_{j(q)}, f_{j(q)+1}).$$
Each miss is classified first by scope (some $f_i$ lies in a package outside $\mathit{Scope}_p$) and otherwise by the location of the caller $f_{j(q)}$ (application code $C_p$ or package code) and the kind of the broken edge ($\textsf{call}$ or $\textsf{implicit}$). The labeller's note on the broken edge is then assigned to a mechanism (for example a middleware chain, a registry or settings lookup, a callback run by a thread or event loop, or an asynchronous protocol) by keyword matching, taking the first group whose keywords occur.

**False paths.** For each query that F-VRA reports with $y_q = 0$, we inspect the witness $\pi(q)$ and the evidence $e_q$. A false path is a *near miss* when the labeller recorded a complete path that starts outside the entry-point policy or that the application cannot take because of a condition; otherwise it is classified by the step of $\pi(q)$ that the labeller rejects. We also count how the false paths are distributed over applications, since several false paths in one application may share one cause.

**Witness paths.** For each true witness, we report its length, whether it ends at the same vulnerable function as $e_q$, and the rule that resolved each step, which shows how many steps rest on inferred values rather than on names.

**Mechanisms.** Two supplementary analyses, defined after the main results were known, explain which mechanisms create true and false paths. The configuration grid varies how calls are linked (value inference, package call graphs, and a fallback that links an open call to functions with the same name), and the ablation removes one mechanism of T1 at a time: value inference, argument binding, values across package boundaries, callbacks and decorators, declared parameter types, and framework rules. A context-sensitive variant (C1) tests whether merging the values from all callers costs accuracy. For each variant we report $\mathit{TP}$, $\mathit{FP}$ and the change in $F_1$ relative to T1.

### 5.5 RQ2a: Localization Accuracy and Its Limits

**Accuracy.** For a case $(c, V_c) \in \mathcal{D}_{\mathrm{VF}}$ and the ranked list $\mathcal{L}(c, r) = \langle g_1, g_2, \dots \rangle$, let $T^K = \{g_1, \dots, g_K\}$. We use
$$\mathrm{Hit@}K = \mathbb{1}[T^K \cap V_c \neq \emptyset], \qquad \mathrm{Recall@}K = \frac{|T^K \cap V_c|}{|V_c|}, \qquad \mathrm{MRR@}20 = \frac{1}{\min\{i \le 20 \mid g_i \in V_c\}},$$
with $\mathrm{MRR@}20 = 0$ when no $g_i$ with $i \le 20$ is in $V_c$, averaged over the cases that every method completed. A predicted function matches a reference function when both lie in the same file and the reference name equals the predicted qualified name, alone or prefixed by the module name derived from the file path. A reference function listed with several roles is counted once. Every method queries with $d_c$ only; CWE text is withheld.

**Failure stage.** For each case that F-VRA misses at rank $K$, we locate the stage that fails:
$$\textit{retrieval failure: } P \cap V_c = \emptyset, \qquad \textit{ranking failure: } P \cap V_c \neq \emptyset \wedge T^K \cap V_c = \emptyset .$$
We compare the two modes on these stages and measure the effect of pairwise ranking by comparing $\mathrm{Hit@}K$ in the pool order with $\mathrm{Hit@}K$ after the tournament.

**Release mismatch.** Localization ranks $\mathit{Fun}(r^{\uparrow}_c)$, whereas a query needs functions of the installed release $r$. For each query and each $K$, we count the queries for which no target exists in the installed code, $T_q \cap \mathit{Fun}(r) = \emptyset$. Such a query cannot be found whatever the analysis does.

### 5.6 RQ2b: Effect of Localization on the Verdicts

**Replacement.** For every query whose CVE has a ranking, we replace the reference functions by targets chosen without labels: the top $K \in \{1, 3, 5\}$ of each mode, and the functions changed by the fix. Because $\Lambda$ does not read the targets, $R_p$, $\mathit{pred}_p$ and $\mathit{done}_p$ are the same for every choice, and the verdict changes only through $\Delta$:
$$\delta(q \mid T) = \Delta(T, R_p, \mathit{done}_p).$$
We report $P$, $R$ and $F_1$ for each choice, and
$$\Delta F_1 = F_1(\delta \mid T_q) - F_1(\delta \mid V_c),$$
the difference between the $F_1$ obtained with the localized targets and with the reference functions, on the same queries.

**Changed verdicts.** $F_1$ can hide changes that cancel out, so we examine every query whose prediction changes, $\hat{y}(q \mid T_q) \neq \hat{y}(q \mid V_c)$. Each change has a *direction*, a path added ($0 \to 1$) or a path lost ($1 \to 0$), and an *effect* on correctness, determined by $y_q$. Each change is attributed to the kind of localization error that causes it:

| Error kind | Condition | Possible direction |
|---|---|---|
| target absent from the release | $T_q \cap \mathit{Fun}(r) = \emptyset$ | path lost |
| vulnerable function missed | $T_q \cap V_c = \emptyset$, $V_c \cap R_p \neq \emptyset$, $T_q \cap R_p = \emptyset$ | path lost |
| non-vulnerable function reached | $(T_q \setminus V_c) \cap R_p \neq \emptyset$, $V_c \cap R_p = \emptyset$ | path added |

A path added for a query with $y_q = 0$ is a new false positive; a path added for a query with $y_q = 1$ occurs when a localized target lies on another path of the application. We report the number of changed queries in each cell, for each mode and each $K$, and relate them to the localization accuracy of the same cases, to test whether better ranking yields better verdicts.

---

## Ghi chú cho bạn (không đưa vào bài)

**Cấu trúc.** Methodology đi theo ba phase của hình framework (Fig. 13): mục 3 = Phase 1, mục 4 = Phase 2, mục 5 = Phase 3. Mục 4 gộp nội dung hình thức của `APPROACH_EN.md` §2.2–6, và đưa phần cấu hình localization (BM25 + embedding, RRF 0,45/0,55, k = 60, tracker 2 bước, pool ≤ 100, 8 vòng Swiss, 20 finalist) vào lại §4.2, vì đây là phương pháp chứ không chỉ là cấu hình. Các con số đã đối chiếu với code: `retrieval/candidates.py` (RRF), `evaluation/rq3.py` (pool trong lần chạy đánh giá: hàm của tracker trước, cắt ở 100, phần còn lại lấy theo RRF), `code/tracker.py` (max_depth 2, bỏ tên chung, fan-out > 25), `ranking/methods/pairwise.py` (A/B/TIE → 1/0/½; sắp theo điểm rồi theo s(g)). Phiên bản tool, giới hạn chạy, máy: để ở Section IV. Các số lượng (yield từng bước, thành phần dataset) cũng để ở Section IV, để Methodology chỉ mô tả quy trình.

**Ký hiệu mới so với APPROACH_EN.** $d_c$ (mô tả CVE), $r^{\uparrow}_c$ (bản upstream cuối còn lỗi), $V^{\uparrow}_c$ và $\beta$ (gắn hàm lỗi vào release), $\mathit{kind}(\cdot)$, $w(g,g')$, $W$, $W^\star$, $P^\star$, $\mathit{readers}$, $\hat{y}_b$, $D_b$, $A_s$, $A^+_s$, $Q^{\mathit{done}}_b$, $C^{\mathit{stored}}$, $C^{\mathit{scratch}}$, $t_\Lambda$, $t_\varphi$, $U$, $G_k$, $Q_{\neq}$, $j(q)$, $R'_p$. Giữ nguyên các ký hiệu đã chốt: $q=(p,c,r)$, $V_c$, $T_q$, $F_p$, $F_k$, $h(k)$, $S$, $\Lambda$, $\Delta$, $\delta(q)$, $\pi(q)$, $y_q$, $e_q$, $\rho$ (chỉ cho vai trò VF), $\kappa = 60$, $\mu = 8$. Mục 4.2 dùng $\mathit{Fun}_{\mathit{fix}}$ cho các hàm seed của tracker và $\mathit{Fun}^{+}_{\mathit{fix}}$ cho phần mở rộng 2 bước, khớp Fig. 14. Mục 3.1 cũng dùng $\mathit{Fun}_{\mathit{fix}}(c)$ cho bước patch analysis của dataset; hai nghĩa gần nhau nhưng không trùng hẳn (tracker còn lấy hàm được gọi trong hunk). Nếu muốn tách, đổi một trong hai.

**Những chỗ tôi viết khác bản docx hiện tại, cần bạn chốt.**
1. **Gán nhãn D_R.** Bản docx III.1.2 ghi "blind secondary auditing, and independent human review". `CONSTRUCTION_REPORT_VI.md` và README v16 ghi rõ nhãn do agent gán, chương trình kiểm, *chưa có người duyệt từng nhãn*; agent khác gán lại mù 40 query, khớp 39/40. Tôi viết theo đúng báo cáo xây dựng (Step 6–7) và bỏ câu "human review". Đây là mâu thuẫn mức Cao trong tài liệu góp ý.
2. **D_VF "two reviewers… third reviewer".** Tôi giữ theo docx và Table 1 ("Human-reviewed and adjudicated"). Bạn kiểm lại người duyệt là người hay agent.
3. **Số repo của D_VF.** Docx ghi 401, `DATASET_CHARACTERISTICS_VI.md` ghi 407. Methodology không ghi số này; Section IV cần thống nhất.
4. **Tập phát triển.** Báo cáo xây dựng v16 tách 5 repo làm development cohort; Experimental Design chọn T1 trên tập 27 project, 806 query (vòng gán nhãn trước). Methodology chỉ nói "development cohort" (Step 2) và "development set (Section IV)" (κ, μ), không ghi số.
5. **Truy vấn localization.** Docx cũ ghi "extended with the description of its CWE"; bản v16 không dùng CWE (Experimental Design). Tôi viết $d_c$ only.
6. **RQ2b.** Bảng phân loại lỗi (absent / missed / non-vulnerable reached) là phương pháp đề xuất theo O2b. `RESULTS_EN.md` hiện mới có số "not in installed code" và 48/24 query đổi kết luận cho patch-hidden top-3, chưa có bảng theo loại lỗi. Cần chạy thêm để điền. Tương tự RQ2a: tỷ lệ pool miss (23% / 7%) đã có, phần ranking failure cần tách số.
7. **Số hình.** Fig. 13 (framework) và Fig. 14 (F-VRA) theo docx; Fig. 5 trong APPROACH_EN là cùng hình với Fig. 14. `[ref]` cho Jam và VFArCHE cần điền số tài liệu.
8. Nếu Methodology dùng bản này, `APPROACH_EN.md` (§2–6) và phần "F-VRA configurations / Localization baselines" của `EXPERIMENTAL_DESIGN_EN.md` sẽ trùng một phần; khi ghép vào docx nên giữ bản này cho III và rút gọn hai file kia.

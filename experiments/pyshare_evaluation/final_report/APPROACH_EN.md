# IV. Approach

## 1. Problem Formulation

An application $p$ consists of its own code $C_p$ and the environment $\mathit{Env}_p$, the set of import packages installed with it. Each package $k \in \mathit{Env}_p$ belongs to a release $r(k)$. We write $\mathit{Fun}(x)$ for the functions defined in the code $x$, and $E_p \subseteq \mathit{Fun}(C_p) \cup \bigcup_{k} \mathit{Fun}(k)$ for the entry points of $p$, that is, the functions that the runtime or a framework invokes on behalf of the application.

An SCA alert pairs $p$ with a CVE $c$ whose affected range contains a release $r$ installed in $\mathit{Env}_p$. We call $q = (p, c, r)$ a *query*. Let $V_c \subseteq \mathit{Fun}(r)$ be the vulnerable functions of $c$ in $r$. The query is *reachable* if the call relation of $p$, closed over all installed packages, contains a path
$$e = f_0 \rightarrow f_1 \rightarrow \dots \rightarrow f_n = v, \qquad e \in E_p,\; v \in V_c .$$
The path may cross any number of packages, so vulnerabilities in transitive dependencies are covered. Reachability is a structural property: a path shows that vulnerable code can be invoked, not that it can be exploited.

A reachability analysis answers each query with $\delta(q) \in \{\textsf{REACHABLE}, \textsf{NO\_PATH}, \textsf{UNKNOWN}\}$ and, for $\textsf{REACHABLE}$, returns a witness path $\pi(q)$. Static analysis of Python cannot model every call, for example calls through reflection or native code. $\textsf{NO\_PATH}$ therefore states that no path exists under the semantics the analysis models, and $\textsf{UNKNOWN}$ states that the analysis did not finish or lacked the code it needed.

## 2. Overview of F-VRA

F-VRA computes $\delta(q)$ as a composition of four transformations (Fig. 5):
$$
\underbrace{(c, r) \xrightarrow{\;\mathcal{L}\;} T_q}_{\text{localization}}
\qquad
\underbrace{C_p \xrightarrow{\;\varphi\;} F_p}_{\text{project analysis}}
\qquad
\underbrace{k \xrightarrow{\;\varphi,\,S\;} F_k}_{\text{package analysis}}
\qquad
\underbrace{(F_p, \{F_k\}, E_p) \xrightarrow{\;\Lambda\;} (R_p, \mathit{pred}_p)}_{\text{linking}}
$$
followed by a decision $\delta(q) = \Delta(T_q, R_p)$ and a witness $\pi(q)$ read from $\mathit{pred}_p$.

The transformations differ in what they depend on. $\mathcal{L}$ depends only on the CVE and the release, never on the application. $\varphi(k)$ depends only on the package, so it is computed once and shared by every application that installs $k$. Only $\Lambda$ depends on both the application and its packages, and it runs once per application: a single linking result $R_p$ answers every query of $p$.

The central design choice is the boundary between $\varphi$ and $\Lambda$. Approaches that reuse analysis across an ecosystem store a call graph per package and join these graphs per application. In Python, however, many calls inside a library are decided by its caller: the library calls a function the application passed in, invokes a method on an object the application created, or dispatches to a subclass the application defined. A per-package call graph must leave such edges out or guess them, and any edge it keeps is asserted for every caller. F-VRA therefore lets $\varphi$ produce *facts* in which every call target is still an unevaluated expression, and resolves all calls, in the application and in its packages, inside $\Lambda$ with the values that the application actually supplies.

## 3. CVE-to-VF Localization

Localization is a function
$$\mathcal{L} : (c, r) \mapsto \langle g_1, g_2, \dots \rangle, \qquad g_i \in \mathit{Fun}(r),$$
that ranks the functions of the affected release by how likely each is to contain the vulnerability described by $c$. The targets of a query are its first $K$ functions, $T_q = \{g_1, \dots, g_K\}$. The rest of F-VRA uses only $T_q$, so any localizer can be plugged in, and setting $T_q = V_c$ evaluates reachability independently of localization (RQ1, RQ2). The instantiation we use, which ranks candidates retrieved from the advisory and, when available, the fixing patch by pairwise LLM comparison, is described with the experimental setup (Section V).

## 4. Fact Extraction: Project and Package Analysis

### 4.1 Facts

Let $\mathcal{E}$ be the language of symbolic expressions
$$ e ::= x \;\mid\; \mathsf{param}(f, i) \;\mid\; \mathsf{self}.a \;\mid\; e.a \;\mid\; e(e_1, \dots, e_n) \;\mid\; \mathsf{lit}$$
where $x$ is a module-level or imported name, $\mathsf{param}(f,i)$ the $i$-th parameter of function $f$, and $e.a$ an attribute read. The extractor $\varphi$ maps the syntax tree of a code unit to a set of facts over $\mathcal{E}$:

- for each function $f$: its parameters with declared types $\tau_i$ and defaults $d_i$, its decorators, the assignments $\ell \leftarrow e$ to locals and to attributes of `self`, its returned expressions, and its call sites $s = e_0(e_1, \dots, e_n)$;
- for each class $C$: its base classes $\mathit{bases}(C)$ and methods $\mathit{methods}(C)$.

Expressions are recorded, not evaluated. A call site such as `app.run()` inside a library is stored as $\mathsf{param}(f, 1).\mathit{run}()$; which function it calls is undefined until an application binds the parameter. $\varphi$ reads source only and never executes it; a unit that cannot be parsed contributes no facts.

### 4.2 Project Analysis

For the application, $F_p = \varphi(C_p)$. The application code is not shared, so $F_p$ is computed for each application. The start set $E_p$, the entry points of the application together with the library handlers it activates (for example a middleware class it registers), is given with the dataset, so that F-VRA and every baseline start from the same functions, and so is the analysed scope $\mathit{Scope}_p \subseteq \mathit{Env}_p$, the packages whose code may be followed.

### 4.3 Package Analysis with Reuse

Let $h(k)$ be a digest of the source of package $k$ and $S$ a store mapping digests to facts. Package analysis is the memoised transformation
$$
F_k \;=\;
\begin{cases}
S[h(k)] & \text{if } h(k) \in \mathrm{dom}(S),\\
\varphi(k), \quad S \leftarrow S \cup \{h(k) \mapsto \varphi(k)\} & \text{otherwise.}
\end{cases}
$$
Because $\varphi(k)$ contains no resolved call, it is valid for every application that installs $k$, and the digest makes reuse checkable against the installed code. The cost of a new application is therefore $\varphi(C_p)$, $\varphi(k)$ for the packages not yet in $S$, and one run of $\Lambda$.

## 5. Application-Context Linking

### 5.1 Abstract Values

Linking evaluates expressions of $\mathcal{E}$ to sets of abstract objects
$$\mathit{Obj} = \mathit{Fun} \;\cup\; \mathit{Cls} \;\cup\; \{\mathsf{inst}(C)\} \;\cup\; \{\mathsf{bound}(C, m)\} \;\cup\; \{\top\},$$
namely functions, classes, instances of a class, methods bound to an instance, and the unknown value $\top$. An environment $\sigma$ maps every parameter, variable and attribute to a subset of $\mathit{Obj}$; $\llbracket e \rrbracket_\sigma$ denotes the value of $e$ under $\sigma$. The analysis is flow- and context-insensitive: the values reaching a parameter from all callers are merged.

### 5.2 Linking as a Fixpoint

$\Lambda$ computes the least sets $R_p \subseteq \mathit{Fun}$ and $\sigma$ closed under the following rules, where $F = F_p \cup \bigcup_{k \in \mathit{Scope}_p} F_k$ and the facts of a package are loaded the first time one of its names is evaluated.

1. **Start.** $E_p \subseteq R_p$.
2. **Call.** For $f \in R_p$, a call site $s = e_0(e_1, \dots, e_n)$ in $f$, and $o \in \llbracket e_0 \rrbracket_\sigma$, let $\mathit{callee}(o)$ be $o$ for a function, $\mathit{init}(C)$ for a class $C$ (with $\mathsf{inst}(C)$ as receiver and result), $C.\_\_call\_\_$ for $\mathsf{inst}(C)$, and $m$ for $\mathsf{bound}(C, m)$. Then
$$ g = \mathit{callee}(o) \in R_p, \qquad \sigma(\mathsf{param}(g, i)) \supseteq \llbracket e_i \rrbracket_\sigma, \qquad \mathit{pred}_p(g) = (f, s) \text{ if } g \text{ is new.}$$
3. **Flow.** Every assignment $\ell \leftarrow e$ in a reached function gives $\sigma(\ell) \supseteq \llbracket e \rrbracket_\sigma$, and a return gives the call result its value.
4. **Declared types.** $\sigma(\mathsf{param}(f,i)) \supseteq \llbracket d_i \rrbracket \cup \{\mathsf{inst}(C') \mid C' \preceq \tau_i\}$, so a parameter that no caller reaches still has values.
5. **Implicit calls** $\Phi$. Decorators replace a function by the wrapper they return; callables passed to standard-library schedulers (threads, executors, event loops) and handler classes passed to standard-library servers are called; a request parameter without values receives the request class of the web framework its module imports; a property read calls its getter.

Rule 2 is where application context enters a package: an object created in $C_p$ flows through $\sigma$ into a parameter of a library function, and a call site of the library on that parameter evaluates to the application's own method. Values cross package boundaries exactly as they move inside one package.

### 5.3 Widening and Open Calls

To keep one ambiguous expression from pulling in most of the program, $\Lambda$ widens large value sets,
$$ |\llbracket e \rrbracket_\sigma| > \kappa \;\Rightarrow\; \llbracket e \rrbracket_\sigma = \{\top\}, $$
and a declared type stands for at most $\mu$ subclasses (we use $\kappa = 60$, $\mu = 8$). A call site whose callee evaluates to $\{\top\}$ or $\emptyset$ is an *open call* $o \in O_p$, recorded with its reason. F-VRA does not guess the target of an open call from its name, because a method name is shared by many unrelated classes. $\Lambda$ terminates at the fixpoint, or earlier at a time or size budget, in which case $\mathit{done}_p = \mathit{false}$.

## 6. Impact Decision and Evidence

Given $T_q$ and the linking result of $p$,
$$
\delta(q) =
\begin{cases}
\textsf{REACHABLE} & \text{if } T_q \cap R_p \neq \emptyset,\\
\textsf{UNKNOWN} & \text{else if } E_p \cap \mathit{Fun}(F) = \emptyset,\\
\textsf{NO\_PATH} & \text{else if the affected package is not installed},\\
\textsf{UNKNOWN} & \text{else if } T_q \not\subseteq \mathit{Fun}(F) \text{ or } \neg\mathit{done}_p,\\
\textsf{NO\_PATH} & \text{otherwise.}
\end{cases}
$$
A target reached before a budget stops linking still yields $\textsf{REACHABLE}$, since the path found remains valid; an unfinished analysis never yields a negative answer.

For a reachable query, the witness is obtained by following $\mathit{pred}_p$ back from a reached target $t \in T_q \cap R_p$:
$$\pi(q) = \langle e, \dots, \mathit{pred}_p(\mathit{pred}_p(t)), \mathit{pred}_p(t), t \rangle .$$
Each step names the file and line of the call site and the rule that resolved it (entry point, name, receiver value, constructor, decorator, property or standard-library callback), so an analyst can check the answer and see which steps rest on inferred values. For $\textsf{NO\_PATH}$ and $\textsf{UNKNOWN}$, the open calls $O_p$ show where the analysis lost track of the program.

---

## Ghi chú cho bạn (không đưa vào bài)

Bản trước lưu ở `APPROACH_EN.v1-blocks.md`.

- **Đã bỏ:** mục Research Framework (Fig. 4) vì đó là thiết kế nghiên cứu, không phải phương pháp. Nếu cần giữ thì chuyển sang Experimental Design. Bỏ cả chi tiết của localization (BM25, embedding, RRF, patch tracker, Swiss 8 vòng, 20 finalist, pool 100). Mục 3 chỉ còn hàm trừu tượng $\mathcal{L}$ và câu dẫn sang Section V, nên phần cấu hình P_DUAL cần được viết ở Experimental Design.
- **Đã bỏ chi tiết hệ thống:** ngưỡng 120 giây / 300.000 hàm (chỉ còn "time or size budget"), danh sách framework cụ thể (Django, Starlette…), Django settings, `__new__`/`__post_init__`, chia theo import root. $\kappa = 60$ và $\mu = 8$ vẫn giữ vì kết quả phụ thuộc trực tiếp vào chúng; bỏ nếu muốn gọn hơn.
- **Cần bạn kiểm:** luật 3 (Flow) và luật return được viết gộp; code xử lý thêm các trường hợp như thuộc tính lớp và `super()`. Định nghĩa $\delta$ đã đối chiếu với thứ tự trong `answer()` của `tools/pyshare_eval.py`.
- Số hình (Fig. 5) và số mục Section V vẫn là tạm.

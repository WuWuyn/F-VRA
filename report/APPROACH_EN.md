# IV. Approach

## 1. Problem Formulation

An application $p$ consists of its own code $C_p$ and the environment $\mathit{Env}_p$, the set of import packages installed with it. Each package $k \in \mathit{Env}_p$ belongs to a release $r(k)$. We write $\mathit{Fun}(x)$ for the functions defined in the code $x$, and $E_p \subseteq \mathit{Fun}(C_p) \cup \bigcup_{k} \mathit{Fun}(k)$ for the entry points of $p$, that is, the functions that the runtime or a framework invokes on behalf of the application.

An SCA alert pairs $p$ with a CVE $c$ whose affected range contains a release $r$ installed in $\mathit{Env}_p$. We call $q = (p, c, r)$ a *query*. Let $V_c \subseteq \mathit{Fun}(r)$ be the vulnerable functions of $c$ in $r$. The query is *reachable* if the call relation of $p$, closed over all installed packages, contains a path
$$e = f_0 \rightarrow f_1 \rightarrow \dots \rightarrow f_n = v, \qquad e \in E_p,\; v \in V_c .$$
The path may cross any number of packages, so vulnerabilities in transitive dependencies are covered. Reachability is a structural property: a path shows that vulnerable code can be invoked, not that it can be exploited.

A reachability analysis answers each query with $\delta(q) \in \{\textsf{REACHABLE}, \textsf{NO\_PATH}, \textsf{UNKNOWN}\}$ and, for $\textsf{REACHABLE}$, returns a witness path $\pi(q)$. Static analysis of Python cannot model every call, for example calls through reflection or native code. $\textsf{NO\_PATH}$ therefore states that no path exists under the semantics the analysis models, and $\textsf{UNKNOWN}$ states that the analysis did not finish or lacked the code it needed.

## 2. Overview of F-VRA

### 2.1 System Description

F-VRA takes as input an SCA alert, the source code of the application that raised it, the start set of the application and the packages installed in its environment. For each alert it returns a verdict and, when the vulnerable code is reachable, the call path that shows it. Its five components, (A) to (E), each transform one representation of the data into the next; Fig. 5 shows these representations and transformations. This section describes what each component does, in the order in which data flows through them; Sections 3 to 6 then state the same steps formally.

#### Inputs and Units of Analysis

The unit of storage and reuse is the *import root*, the top-level module or package directory that a release installs, such as `starlette` or `python_multipart`. A release may install several import roots, and several releases may install the same one. Each import root is identified by a digest computed from its name, the relative path of each of its Python files and the hash of each file's content. Two environments that contain the same source code of an import root therefore share one digest, whatever release, wheel or version label it came from. The application is treated as one more import root, whose digest is computed over its own source tree.

The start set of an application lists the functions at which execution begins: routes and views, command-line commands, `__main__` blocks, and the handlers of a library that the application activates, for example a middleware class that it registers in a framework. The start set is part of the dataset, so that F-VRA and every baseline begin at the same functions. The analysed scope is the set of import roots whose code may be followed; F-VRA receives the same scope as the baselines.

#### (A) CVE-to-VF Localization

Localization reads the advisory of a CVE and ranks the functions of the affected release by how likely each is to contain the vulnerability. It first retrieves candidate functions whose names, files, documentation or bodies match the advisory. When a fixing patch is available, it adds the functions that the patch changes and their neighbours in the release. It then orders the candidates by asking an LLM which of two functions is more likely to be vulnerable, over a bounded number of pairs. The first $K$ functions of the ranking are the targets of the alert. Localization depends only on the CVE and the release; its result is the same for every application that installs the release, and the rest of F-VRA uses only the list of targets. The configuration we use is given with the experimental setup.

#### (B) and (C) Fact Extraction

Project analysis (B) and package analysis (C) run the same extractor; they differ only in what is kept. The extractor parses every Python file of an import root into a syntax tree. It never imports or executes the code. A file that does not parse is recorded as skipped, and the rest of the import root is still analysed.

*Expressions.* The extractor describes every value in the program by a small expression that the linker can evaluate later. An expression is one of the following: a module-level or imported name, written as its full dotted name; a parameter or a local variable of a function; the result of calling another expression; an attribute of another expression; a function, lambda or class defined in the code; a literal or built-in value; the value promised by a type annotation; `super()` inside a class; a property built from a getter; a string that spells a dotted name; or a choice between several expressions. An expression that falls outside these forms is recorded as unknown. A few library idioms keep their meaning: `functools.partial(f, …)` is written as `f`; `getattr(x, "name")` with a literal name is written as an attribute read; `copy` and `deepcopy` return what they receive; and helpers that load an object from a dotted string, such as `import_string` or `import_module`, are written so that the linker can resolve the string later. A container is written as the union of its elements, so a list of handlers stands for each handler, and an element taken from a container, a loop variable or an unpacked part stands for the container's elements.

*Two passes per scope.* Within a module, class or function body, a first pass collects what each statement binds: imports (including relative and star imports), nested functions and classes, assignments, annotated assignments, loop and `with` targets, exception names and values stored into containers through methods such as `append`, `add` or `update`. A second pass evaluates the right-hand side of each binding once every name of the scope is known, so that a name used before its assignment in the text is still recognised as local. Each variable keeps at most six alternative expressions.

*Facts of a function.* For every function, method and lambda, the extractor records: its module and enclosing class; whether it is a plain function, a static method, a class method or a property; its positional and keyword-only parameters and its `*args` and `**kwargs` parameters; the type annotation and the default value of each parameter; the annotated return type; its decorators; the expressions bound to its local variables; the expressions it returns or yields; the attributes it reads; and its call sites. A call site records the line, the expression of the callee, the expressions of the positional and keyword arguments, the called name, and whether the call is made on an attribute. Calls that the syntax hides are added as call sites: a `with` statement calls `__enter__` and `__exit__` of its manager (or their asynchronous variants), a `for` loop calls `__iter__` of what it iterates, and a subscript calls `__getitem__`.

*Type annotations.* An annotation is turned into the value it promises. `Optional`, `Union`, `Annotated` and `X | Y` are unfolded into their members; a container type such as `List[Handler]` is written as its element type; `Type[C]` is written as the class `C` itself; and an annotation given as a string is parsed. A parameter whose default is `Depends(f)` or `Security(f)`, as in FastAPI, receives what `f` returns.

*Facts of a class and a module.* For every class, the extractor records its bases as expressions, its methods, the attributes assigned in its body and the attributes assigned to `self` inside its methods, each with up to six expressions. For every module it records its bindings, its imports and its star imports. The body of a module is recorded as one more function, so that the calls made at import time are also available to the linker. A function defined twice, for example in two branches of an `if` or with `typing.overload`, is merged into one record.

*Reuse.* For the application, the facts are built for each analysis, because the application's code is not shared. For a package, the facts are written to a store under the digest of the import root. When another application installs an import root with the same digest, its facts are read from the store instead of being extracted again. Since a fact never names the target of a call, a stored record is valid for every application that installs that code.

#### (D) Application-Context Linking

Linking turns the facts of one application and of the import roots in its scope into the set of functions the application can reach, together with the call by which each was first reached.

*Loading.* Linking starts with the facts of the application. The facts of an import root are loaded the first time an expression names one of its modules; import roots that the program never names are never loaded. When the application and a package define a module with the same name, the application's module is used.

*Abstract values.* Every expression evaluates to a set of abstract values. A value is a function; a method bound to a receiver; a class; an instance of a class; a module; a property; a `super()` proxy; a primitive value such as a string, number or container; a name outside the analysed scope; or the result of calling such a name. Values outside the scope stay opaque: they are carried along, but they are never entered.

*Evaluation.* A dotted name is resolved by finding the longest prefix that is a loaded module and then reading members and attributes along the rest of the name. A member of a module is what the module binds to that name, then a submodule of that name, then a name provided by its star imports. An attribute of a class or instance is found by walking the class and its bases in a linearised order that places a shared ancestor after every class that inherits from it, which approximates Python's method resolution order. The first class that defines the name decides its value: a method read from an instance becomes a bound method, a static method stays a function, a property read from an instance runs its getter and yields what the getter returns, and a class or instance attribute yields the values assigned to it. Calling a function or bound method yields the values it returns together with its annotated return type; calling a class yields a new instance of that class; calling an instance yields what its `__call__` method returns. When a method such as `get`, `items` or `pop` is called on a container and nothing in the program defines it, the call yields the container's elements.

*Values of parameters.* A parameter has the values passed to it by every call that reaches its function, merged across calls. To these, linking adds the value promised by its annotation and the value of its default. An annotation with a class also stands for the subclasses of that class that the application or the class's own package defines, as long as there are at most eight of them. The first parameter of a method, `self` or `cls`, receives the receiver of each call; when no call has supplied one, it is an instance of the method's class.

*Following a call.* Linking keeps a worklist that begins with the functions of the start set; an entry of the start set that names a class begins at its `__init__` method. For each function taken from the worklist, it evaluates the callee of every call site. If the callee is a function, linking binds the arguments to the parameters by position and by keyword, passes surplus arguments to `*args` and `**kwargs`, and adds the function to the worklist if it is new. If the callee is a bound method, the receiver is also bound to the first parameter and recorded for the class, so that `super()` calls in that class find the same receivers. If the callee is a class, linking calls its `__init__`, `__new__` and `__post_init__` methods on a new instance of the class. If the callee is an instance, linking calls its `__call__` method. Each function that is reached for the first time records the function, line and kind of the call that reached it.

*Implicit calls.* Several calls do not appear in the source as calls, and linking adds them. A function with a decorator is passed to the decorator, and the wrapper that the decorator returns is reached from it. Reading an attribute that is a property calls its getter. A function or bound method passed to the standard library, for example to a thread, an executor or an event loop, is called, and a handler class passed to the standard-library servers in `http`, `socketserver` or `asyncio` has its documented handler methods called, such as `handle` or `do_GET`. A parameter named `request` that has no value from any call, annotation or default is given the request class of the web framework its module imports: Django, Django REST framework, Starlette or FastAPI, aiohttp, Sanic or Tornado. Reading a setting from the Django settings object yields the value assigned in the application's settings module, or else Django's documented default.

*Module bodies.* When a module is first needed, its body is evaluated in a configuring mode. The calls that the body makes pass their arguments on, so that, for example, an application object created at import time and the routes or middleware registered on it carry their values into the framework. Importing a module is not itself a call path, however, so the functions called in this mode are not marked as reached unless a call from the start set reaches them.

*Incremental growth.* The values of variables, parameters, attributes and return values only grow. Linking remembers each computed value and which functions and values read it. When a value grows, everything that read it is computed again and the functions that read it return to the worklist. A value set with more than sixty values is treated as unknown and is not followed, so that one ambiguous expression does not draw in most of the program.

*Open calls.* A call site whose callee evaluates to no value is recorded as *open*, with the reason: the callee is unknown, or the receiver of a method call is unknown. A method call on a receiver whose class and bases are all known and none of which define the method is not recorded as open, because it calls into a built-in or external type. F-VRA does not guess the target of an open call from its name, because the same method name is shared by many unrelated classes.

*Termination.* Linking ends when the worklist is empty and no value grows any more. It also stops after 120 seconds or once 300,000 functions are reached; the result then keeps every function reached so far, marked as unfinished. Linking runs once for an application, and its result answers every alert of that application.

#### (E) Impact Decision and Evidence

For each alert, the decision compares its targets with the functions that linking reached, in the following order. If a target was reached, the answer is REACHABLE, even if linking stopped at a limit afterwards, since the path found remains valid. Otherwise, if none of the start set could be found in the code, the answer is UNKNOWN. If the package that holds the targets is not installed, the answer is NO_PATH. If a target is absent from the analysed code, or if linking stopped at a limit, the answer is UNKNOWN. In every other case linking finished without reaching a target, and the answer is NO_PATH. An unfinished analysis thus never produces a negative answer.

The evidence for a REACHABLE answer is the chain of first calls, followed back from the target to a function of the start set. Each step gives the function, the line of the call and how the call was resolved: as an entry point, through a name, through the value of a receiver, as a constructor, through a decorator, as a property getter or as a standard-library callback. An analyst can check the answer by reading these lines, and the kind of each step shows which steps rest on inferred values. For answers other than REACHABLE, the open calls show where the analysis lost track of the program.

#### Example

For the FastAPI service `gearbox-matching` and CVE-2026-40347 in `python-multipart`, the witness has thirteen steps. Linking starts at the application's `get_app` function, which constructs a `FastAPI` object. The constructor of `FastAPI` calls its `setup` method, which registers routes through Starlette's `add_route`; the route object wraps the request handler with `request_response`. The handler that FastAPI generates reads the form of the request, which calls `Request.form` and `Request._get_form` in Starlette. These create Starlette's `MultiPartParser`, whose `parse` method calls `MultipartParser.write` in `python-multipart`, and `write` calls the vulnerable `_internal_write`. Only the first step lies in the application's own code; the other twelve are resolved inside FastAPI, Starlette and `python-multipart`, from the objects the application created.

### 2.2 Formal View

F-VRA computes $\delta(q)$ as a composition of four transformations (Fig. 5):
$$
\underbrace{(c, r) \xrightarrow{\;\mathcal{L}\;} T_q}_{\text{localization}}
\qquad
\underbrace{C_p \xrightarrow{\;\varphi\;} F_p}_{\text{project analysis}}
\qquad
\underbrace{k \xrightarrow{\;\varphi,\,S\;} F_k}_{\text{package analysis}}
\qquad
\underbrace{(F_p, \{F_k\}, E_p) \xrightarrow{\;\Lambda\;} (R_p, \mathit{pred}_p, O_p, \mathit{done}_p)}_{\text{linking}}
$$
followed by a decision $\delta(q) = \Delta(T_q, R_p, \mathit{done}_p)$ and a witness $\pi(q)$ read from $\mathit{pred}_p$.

Fig. 5 shows each transformation as a chain of processing steps, with the data passed between them written on the arrows; the shaded boxes are the three inputs (the advisory of $c$, the release $r$ and the application $p$) and the two outputs ($\delta(q)$ and $\pi(q)$). Each band is headed by the signature of its transformation, and each step is labelled with the mapping it computes, in the notation of Sections 3 to 6. $\mathcal{L}$ turns the advisory and the release into target functions: it extracts the functions $\mathit{Fun}(r)$ of $r$, ranks them against the description $c$ by the fused score $s(g) = \sum_m w_m / (60 + \mathit{rk}_m(g))$ of a lexical and an embedding ranker, maps the fixing patch $\mathit{fix}_c$ to the functions $\mathit{Fun}_{\mathit{fix}}$ whose lines it changes, merges both, with the changed functions and their neighbours first, into a pool $P$ of at most 100 functions, orders $P$ by pairwise LLM comparisons and keeps the first $K$ as $T_q$. $\varphi$ turns the source of one import root into facts in four steps: it parses each file into a syntax tree, collects what each scope binds, encodes every bound value as an expression of $\mathcal{E}$, and records the facts of every function and class; for a package, the digest $h(k)$ is looked up in the store $S$ first, and the steps run only when it is absent. $\Lambda$ turns the facts of the application and of its packages into the linking result by a worklist loop: it takes a reached function, evaluates the callee of each call site to abstract values, turns these values into call edges, binds the arguments into the value environment $\sigma$, and puts back on the worklist every function that read a value that grew. When the worklist is empty, or the budget is spent, $\Delta$ compares the reached functions with the targets and $\pi$ reads the path back. Up to the facts, every representation is independent of the application; only $\Lambda$ binds it.

![Fig. 5](figures/framework/fvra-transform.png)

**Fig. 5.** F-VRA as a sequence of data transformations.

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

- **Mục 2.1 (viết lại chi tiết, 17/12):** mô tả toàn bộ bên trong hệ thống bằng lời, theo đúng code: `tools/pyshare_facts.py` (facts-7) cho B/C, `tools/build_reachability.py` (digest của import root) cho phần lưu trữ, `tools/pyshare_link.py` (cấu hình T1: không dùng cạnh của graph dựng sẵn) cho D, `answer()` trong `tools/pyshare_eval.py` cho E. Các ngưỡng (6 biểu thức mỗi biến, 8 lớp con, 60 giá trị, 120 giây, 300.000 hàm) lấy từ code. Localization chỉ tả ở mức các bước, không có tham số. Mục 2.1 và 3–6 giờ nói cùng một nội dung hai lần (lời và ký hiệu); nếu bài quá dài có thể bỏ 2.2–6 hoặc rút gọn 2.1.
- **Mục 2.1 (bản trước):** mô tả hệ thống bằng lời theo năm khối của Fig. 5, không có ký hiệu, kèm một ví dụ chạy xuyên suốt: ứng dụng `chicagopcdc/gearbox-matching`, CVE-2026-40347, đường gọi 13 bước giống hình g0-hairball. Mục 2.2 giữ phần hình thức.

- **Đã bỏ:** mục Research Framework (Fig. 4) vì đó là thiết kế nghiên cứu, không phải phương pháp. Nếu cần giữ thì chuyển sang Experimental Design. Bỏ cả chi tiết của localization (BM25, embedding, RRF, patch tracker, Swiss 8 vòng, 20 finalist, pool 100). Mục 3 chỉ còn hàm trừu tượng $\mathcal{L}$ và câu dẫn sang Section V, nên phần cấu hình P_DUAL cần được viết ở Experimental Design.
- **Đã bỏ chi tiết hệ thống:** ngưỡng 120 giây / 300.000 hàm (chỉ còn "time or size budget"), danh sách framework cụ thể (Django, Starlette…), Django settings, `__new__`/`__post_init__`, chia theo import root. $\kappa = 60$ và $\mu = 8$ vẫn giữ vì kết quả phụ thuộc trực tiếp vào chúng; bỏ nếu muốn gọn hơn.
- **Cần bạn kiểm:** luật 3 (Flow) và luật return được viết gộp; code xử lý thêm các trường hợp như thuộc tính lớp và `super()`. Định nghĩa $\delta$ đã đối chiếu với thứ tự trong `answer()` của `tools/pyshare_eval.py`.
- Số hình (Fig. 5) và số mục Section V vẫn là tạm.
- (17/12) Fig. 5 (khổ ngang, bản cuối): hộp vuông tô xám là input (Advisory q, Release r, Application p) và output (Verdict δ(q), Path π(q)); hộp bo góc là bước xử lý, tên là động từ; dữ liệu ghi trên mũi tên. Localization: Extract functions, Score by text, Map patch, Build pool, Compare by LLM, Select. Fact extraction: Look up store, Parse files, Collect bindings, Encode values, Record facts. Linking: Seed worklist, Evaluate callee, Resolve call, Propagate values (quay lại Evaluate khi σ lớn lên), Check termination. Decision: Intersect, Trace back. Script `fvra_transform.py`; các bản trước lưu ở scratchpad. Bản toán hoá (17/12): mỗi khung có chữ ký của phép biến đổi (L: (c,r)↦T_q; φ: C_p↦F_p, k↦F_k; Λ: (F,E_p)↦(R_p,pred_p,O_p,done_p)), mỗi bước ghi ánh xạ nó tính, mũi tên ghi ký hiệu dữ liệu. Ký hiệu mới chỉ có trong hình và đoạn 2.2: fix_c, Fun_fix, rank_s, s(g), P. (17/12) Đồng bộ ký hiệu: release r, patch fix_c, VF chuẩn V_c, VF dự đoán T_q, verdict δ(q), path π(q), facts F_p, F_k, h(k), Env_p; ΔF1 = F1(δ|T_q) − F1(δ|V_c).

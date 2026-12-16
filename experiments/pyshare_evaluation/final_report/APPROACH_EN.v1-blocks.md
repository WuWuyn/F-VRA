# IV. Approach

This section defines the problem (Section 1), presents the research framework (Section 2) and gives an overview of F-VRA (Section 3). It then describes the two parts of F-VRA: the localization of vulnerable functions from a CVE (Section 4) and the reachability analysis (Section 5), whose results are combined into a decision with evidence (Section 6).

## 1. Problem Definition

An application runs its own code together with the package releases installed in its environment. An SCA tool raises an alert for a CVE when one of these releases lies in the affected version range of that CVE. We call the combination of an application, a CVE and an affected release a *query*. A query is reachable if a chain of calls leads from an entry point of the application to a vulnerable function of the CVE in that release. The chain may pass through any installed package, so vulnerabilities in transitive dependencies are covered. Reachability is a structural property. A path shows that the vulnerable code can be invoked, not that it can be exploited.

A tool answers each query with REACHABLE, NO_PATH or UNKNOWN, and a REACHABLE answer comes with the call path as evidence. Static analysis of Python cannot follow every call, for instance calls made through reflection or native code. A NO_PATH answer therefore means that no path was found under the semantics the analysis models, not that none exists. UNKNOWN means that the analysis did not finish or lacked the code it needed.

## 2. Research Framework

Fig. 4 shows the three phases of the study.

In the first phase, we build two datasets. From each advisory and its fixing patch, we identify and verify the vulnerable functions of the affected release, which yields the CVE-to-VF dataset. For each application, we reconstruct the environment installed at a fixed observation time, identify its entry points, and label each query. A reachable query is labelled with a reference path. An unreachable query is labelled with the points at which every explored branch stops. Section III describes both datasets.

In the second phase, F-VRA and the baselines analyse the same inputs: the application code, the installed releases, the entry points and the target functions. For RQ1 and RQ2, the targets are the reference vulnerable functions, so that reachability is measured independently of localization. For RQ3, the targets are the top-K functions that F-VRA localizes from the advisory, and every other input stays the same.

In the third phase, we evaluate the answers. The labels and the reference functions are used only in this phase (dashed arrows in Fig. 4). RQ1 compares each tool's answers with the labels. RQ2 measures the cost of the analysis and how much of it is shared across applications. RQ3 measures localization accuracy and its effect on the reachability results.

## 3. Overview of F-VRA

F-VRA has two parts that meet in a final decision (Fig. 5). The first part, *CVE-to-VF localization* (block A), turns the text of a CVE into a ranked list of functions of the affected release; its top K functions are the targets of the query. The second part, *reachability analysis*, determines which functions the application can call. It extracts the facts of the application and its start set (block B), extracts the facts of each installed package once and reuses them across applications (block C), and links these facts into the calls the application can make (block D). The *impact decision* (block E) compares the reached functions with the targets and returns the call path as evidence. The two parts are independent: localization does not depend on the application, and the reachability analysis does not depend on the CVE.

The core of the method is how the reachability analysis divides its work between what is computed once per package and what is computed for each application. Approaches that reuse analysis across an ecosystem typically store a call graph for each package and join these graphs for each application. In Python, however, many calls inside a library depend on its caller. A library may call a function that the application passed in, invoke a method on an object the application created, or dispatch to a subclass the application defined. A call graph built for the library alone must leave such calls unresolved or guess their targets. Moreover, an edge in a precomputed graph holds for every caller of the package, even though whether the call happens depends on the values a particular application supplies.

F-VRA therefore stores no resolved calls. For each package, it stores facts that describe what flows into each parameter, variable, attribute and call site, while leaving the target of every call open. These facts do not depend on any application, so they are extracted once and reused. All calls, in the application and in its packages, are resolved during linking with the values that the application actually supplies. Section V compares this design with a variant that adds precomputed per-package call graphs to the same linker.

## 4. CVE-to-VF Localization (Block A)

Block A ranks the functions of the affected release by how likely each one is to contain the vulnerability. It follows the two-mode design of VFArCHE [ref], adapted to Python. The *patch-present* mode uses the fixing patch when one is available. The *patch-hidden* mode uses only the advisory, which is the situation for a newly disclosed CVE or one fixed without a public patch. Both modes build a pool of candidate functions (Sections 4.1 and 4.2) and order it by pairwise comparison (Section 4.3).

### 4.1 Hybrid Retrieval

The query text is the CVE description, extended with the description of its CWE when one is given. Each function of the release is described by its name, qualified name, file, docstring and body. Functions are ranked by BM25 and by embedding similarity to the query, and the two rankings are merged by reciprocal rank fusion. Lexical matching finds functions that share identifiers with the advisory, such as a parameter or option it names; embedding similarity finds functions whose behaviour matches the description in other words.

### 4.2 Patch Tracker

In the patch-present mode, a patch tracker also selects functions from the patch. It starts from the functions that contain changed lines and those named in the changed hunks, ignoring common names such as `get` or `append`. It then adds their callers, their callees and the functions that use the same data, up to two steps away, because the function that contains the flaw is not always the one the fix changes. The candidate pool holds at most 100 functions: the tracker's functions first, followed by the best-ranked functions from retrieval. In the patch-hidden mode, the pool consists of the best-ranked functions from retrieval only.

### 4.3 Pairwise LLM Ranking

An LLM compares the candidates two at a time. For each pair, it receives the CVE description and the name, file and source of both functions. It answers which function is more likely to be vulnerable, or that the two are tied. A relative judgement of this kind is easier to make consistently than an absolute score for each function. To bound the number of comparisons, the candidates first play eight rounds of a Swiss-system tournament, in which each round pairs functions with similar scores. The 20 best then play every other finalist. The top K functions of the final ranking become the targets of the reachability analysis.

## 5. Reachability Analysis (Blocks B–D)

The reachability analysis works on facts rather than on call graphs. Blocks B and C extract facts from the application and from its packages with the same extractor; they differ only in what is kept for reuse. Block D links the facts of one application and its packages into the functions the application can call. Only Block D depends on both the application and its packages, and it is the only step repeated in full for every application.

### 5.1 Project Analysis and Start Set (Block B)

Block B extracts the facts of the application code with the extractor described in Section 5.2. Application facts are built for each application, because its code is not shared with others. Block B also takes the start set of the analysis. This set contains the entry points of the application, such as routes, views, command-line commands and `__main__` blocks, together with the library handlers the application activates, for example a middleware class it registers. The start set comes with the dataset, so that F-VRA and the baselines start from the same points. The analysed scope, that is, the set of installed packages whose code may be followed, is also an input, and F-VRA receives the same scope as the baselines.

### 5.2 Package Fact Extraction and Reuse (Block C)

**Facts.** The extractor reads the syntax tree of every Python file of a package without running it. For each function, it records the parameters with their declared types and default values, the values assigned to local variables and to attributes of `self`, the returned values, the decorators, the attributes read, and the call sites with their arguments. For each class, it records the base classes and methods. Values are recorded symbolically rather than resolved. For example, a call site may be recorded as "call the attribute `run` of the argument passed as `app`". What such a value refers to is decided only in Block D, once an application has supplied the argument. A file that cannot be parsed is skipped, so one faulty file does not stop the analysis of its package.

**Reuse.** Facts are stored per import package, that is, per top-level package a release installs. When an application needs a package that is already in the store, its facts are reused; otherwise they are extracted and added. Each entry is identified by a digest of the source it was built from, which lets a later run check that reused facts match the installed code. Analysing a new application therefore costs the extraction of its own facts, the extraction of packages not yet in the store, and the linking.

### 5.3 Application-Context Linking (Block D)

Block D starts from the start set and follows calls through the application and the packages in scope. It loads the facts of a package the first time a name of that package is needed, so packages that the application never reaches are not loaded.

**Linking.** A worklist holds the functions reached so far and begins with the start set. For each function taken from the worklist, Block D evaluates the callee of every call site to the set of objects it may denote: functions, classes, instances of classes, or methods bound to an instance. A function or method that is called receives the arguments of the call and joins the worklist if it is new. Calling a class runs its constructor (`__init__`, `__new__` or `__post_init__`) on a new instance of that class. Calling an instance runs its `__call__` method. Reading an attribute that is a property runs its getter.

**Values across package boundaries.** The arguments of a call become possible values of the callee's parameters. This is how an object created in the application reaches code inside a library, and how a library call made on that object is resolved to the application's own method. Values flow across package boundaries in the same way as within a package. When the values of a parameter, variable or attribute grow, Block D processes again the functions that read them. The declared type and the default value of a parameter are added to the values it receives, so a parameter that no caller reaches still has values; a declared class also stands for its subclasses. Linking ends when no new value and no new function appears.

**Implicit calls.** Python and its frameworks invoke much code without a call in the source. Block D models the common cases. A decorated function is replaced by the wrapper its decorator returns, and the wrapper receives the original function. A function passed to the standard library, for example to a thread, an executor or an event loop, is treated as called. A handler class passed to the standard-library servers in `http`, `socketserver` or `asyncio` has its documented handler methods called. A parameter named `request` that receives no other value is given the request class of the web framework its module imports: Django, Django REST framework, Starlette or FastAPI, aiohttp, Sanic or Tornado. The Django settings object returns the documented default of a setting that the application does not define. We call these the *framework rules*.

**Precision and limits.** The analysis is flow-insensitive and context-insensitive: the values that reach a parameter from all callers are merged. A value set larger than 60 objects is treated as unknown and not followed, so that one ambiguous expression does not make the analysis follow most of the program. A declared type stands for at most eight subclasses, beyond which only the declared class is used. A call whose target cannot be determined is recorded as *open*, with its reason: the callee is unknown, or the receiver of a method call is unknown. F-VRA does not guess the target of an open call from its name, because the name of a method is shared by many unrelated classes. Linking stops after 120 seconds or 300,000 reached functions.

Linking is not driven by a single query. It explores the application once from its start set, and the result answers every query of that application.

## 6. Impact Decision and Evidence (Block E)

Block E combines the two parts of F-VRA: the targets from localization (or the reference functions, in RQ1 and RQ2) and the functions reached by linking.

**Decision.** A query is REACHABLE when linking reached one of its target functions, even if linking later stopped at a limit, since a path found before the limit remains valid. Otherwise, the answer is UNKNOWN when no entry point of the start set was found in the code, when linking stopped at a limit, or when a target function is absent from the analysed code. If the affected package is not installed at all, the answer is NO_PATH. In all other cases, linking finished without reaching a target, and the answer is NO_PATH. An unfinished analysis thus never supports a negative answer.

**Evidence.** For each reached function, Block D records the call through which it was first reached. Following these records back from the target gives a call path to an entry point. Each step of the path names the file and line of the call and the way the call was resolved: as an entry point, by the name of a function or class, through the value of a receiver, by a constructor, a decorator, a property, or a standard-library callback. An analyst can check the answer by reading these lines, and the kind of each step shows which ones rest on inferred values. For a query answered NO_PATH or UNKNOWN, the open calls show where the analysis lost track of the program.

---

## Ghi chú cho bạn (không đưa vào bài)

**Thay đổi trong lần sắp xếp này** (bản trước lưu ở `C:\Users\lwh4i\AppData\Local\Temp\claude\s\167202484277\scratchpad\APPROACH_EN.blocks.md`):
- Bố cục mới: 1 Problem, 2 Framework, 3 Overview, 4 CVE-to-VF Localization (A), 5 Reachability Analysis (B–D), 6 Impact Decision and Evidence (E). Tên mục 4, 5.x và 6 khớp với tên khối trên Fig. 5.
- Nội dung kỹ thuật giữ nguyên từng câu. Phần viết mới chỉ gồm:
  - đoạn mở đầu chương;
  - 3: đoạn đầu nói F-VRA có hai phần độc lập gặp nhau ở khối E;
  - 4: một câu dẫn sang 4.1–4.3;
  - 4.1: một câu giải thích vì sao dùng cả BM25 và embedding;
  - 4.2: một mệnh đề giải thích vì sao tracker lan ra caller/callee, và một câu cho chế độ patch-hidden;
  - 5: đoạn dẫn nói B và C dùng chung một extractor, và chỉ D lặp lại cho mỗi ứng dụng;
  - 5.3: tiêu đề in đậm "Values across package boundaries" cho đoạn trước đây không có tiêu đề;
  - 6: một câu dẫn.
- Thứ tự trong mục 5 theo đúng hình (B, C, D), nên 5.1 nhắc tới extractor được mô tả ở 5.2.
- Các câu viết mới (lý do dùng cả hai cách truy xuất, lý do tracker lan rộng) là diễn giải thiết kế, không phải số đo. Nếu thấy thừa thì bỏ.

**Vẫn cần bạn xem (giữ từ bản trước):**
1. Câu về kiểu khai báo và luật `request` ở 5.3 đã được kiểm theo hàm `parameter()`.
2. **Lệch ở Results Table 6.** Bảng ghi cấu hình N là "name guess: last resort". Theo code, N giải một lời gọi chưa giải được bằng phần đuôi của tên đầy đủ trong package (`native_tail`), không phải đoán theo tên method. Nên sửa nhãn đó trong Results.
3. Số mục, số hình và các trích dẫn [ref] (VFArCHE, FASTEN/Präzi, Frankenstein) vẫn là tạm.

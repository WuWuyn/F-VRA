# VI. Discussion

  1. Prioritizing Rather Than Suppressing SCA Alerts

Giải thích vì sao severity không dự báo được reachability trên tập dữ liệu này, vì sao F1 không phải thước đo phù hợp nhất khi vận hành thực tế, kèm đường cong ưu tiên cảnh báo.

  2. Application-Context Resolution vs. Prebuilt Call Graphs

Diễn giải nguyên lý cốt lõi (giữ facts bất biến theo release, hoãn resolve tới lúc có ngữ cảnh ứng dụng) và đối chiếu trực tiếp với nghiên cứu trước: whole-program (PyCG [30], PyFlow [38], JARVIS), ghép call graph theo package (Drosos et al. [2], Nielsen et al. [32], Frankenstein [46]), và mô hình summary-then-link của Jam.

  3. Remaining Gaps in Recall and Precision

Bàn luận về hai giới hạn lớn nhất (implicit dispatch của framework và điều kiện nhánh chưa được xét) và so sánh ba hướng cải thiện: mô hình hóa quy ước framework (an toàn, tăng TP không thêm FP), đoán theo tên (thêm FP ngang TP), và mở rộng scope (chỉ cứu được ít đường vì vẫn vướng implicit call).

  4. Cost, Reuse, and Scope at Scale

Phân tích ý nghĩa của tái sử dụng facts khi số dịch vụ/ứng dụng tăng (hệ thống đa dịch vụ dùng chung stack), ghi rõ ý tưởng chia sẻ fact store giữa nhiều tổ chức là hệ quả thiết kế chưa được thực nghiệm đo; chốt khuyến nghị dùng slice làm mặc định thay vì whole environment dựa trên đánh đổi thời gian/bộ nhớ (4 GB) và lợi ích F1.

  5. Coupling Localization and Reachability Analysis

Bàn về vai trò của K như núm điều chỉnh precision–recall, lý do kết quả reachability dùng mục tiêu tự động không tương đương với chạm đúng hàm tham chiếu, đề xuất định vị trực tiếp trên bản đã cài và ghi kèm nguồn gốc mục tiêu (provenance) trong báo cáo kết quả.

  6. Implications for Practice and Research

Viết thành 3 đoạn văn ngắn (không tách sub-heading): hàm ý cho người dùng/đội bảo mật, người xây dựng công cụ, và nhà nghiên cứu

----

The results support the central design choice of F-VRA: package code is stored as facts and its calls are resolved with the values that each application supplies. This choice gives the precision of a call-graph analysis at a small fraction of its cost. The main limit is recall. Half of the reachable queries remain undetected, and the misses concentrate on paths that leave the analysed scope or pass through calls made by frameworks.

An SCA alert and a reachability result answer different questions. The alert states that an installed release lies in the affected range of an advisory. The reachability result states whether an entry point of the application can call a vulnerable function. Our results show that the two are complementary rather than interchangeable.

Fig. 16 compares three ways to review the 1,264 SCA alerts. Reviewing them in order of severity is almost no better than a random order: after the first 253 alerts, it has found 21% of the reachable alerts, against 20% for a random order. Severity does not predict reachability on this dataset, because the share of reachable alerts is between 33% and 41% at every severity level (Table 5). Reviewing first the alerts for which F-VRA reports a path finds 50% of the reachable alerts after the same 253 alerts. Half of the reachable alerts are found after 257 alerts instead of about 600.

![Figure 36. Reachable SCA alerts found against alerts reviewed, for three review orders.](figures/discussion_v4/figure-36.png)

**Figure 36. Reachable SCA alerts found against alerts reviewed, for three review orders.**

Two consequences follow. First, reachability should be used to order alerts rather than to close them. After the alerts with a path, the remaining 1,011 alerts still contain 239 reachable ones, and their order then falls back to severity. Second, F1 is not the most informative measure for this use. A security team cares about the precision of the group it reviews first, which sets how much effort is spent on irrelevant alerts, and about the share of reachable alerts left outside that group, which sets the exposure it defers. F-VRA gives 94% and 50% on these two measures. The lower recall on critical and high-severity CVEs (Table 4) reinforces the point: the most severe alerts are also the ones most often left outside the reviewed group, so severity and reachability should be combined rather than one replacing the other.

Precomputing a call graph for each package is attractive because the graph can be reused by every application that installs the package. The comparison of T1 with S1 shows what this reuse costs. A precomputed edge must hold for every caller of the package, whereas whether a call is made often depends on the values the application passes: which HTTP backend is configured, which handler class is registered, which callback is supplied. S1 adds such edges and gains 11 true paths, but it also reports 27 false ones, and every one of these 38 changes goes through a precomputed edge. F-VRA reuses what does not depend on the application, the facts, and resolves what does, the calls.

The ablation identifies what makes this resolution effective. Inferring the values that reach a call accounts for most detected paths, and following functions passed as arguments, binding arguments to parameters and letting values cross package boundaries each add a significant share. Context sensitivity adds nothing: with up to 16 contexts per function, C1 gives exactly the same answers as T1. On this dataset, merging the values of all callers loses no path and creates no false one, so the cheaper context-insensitive analysis is sufficient.

The misses show where further gains lie. Paths break mainly at calls that frameworks make on the application's behalf: middleware chains in ASGI frameworks, handlers looked up in registries or settings, and callbacks run by threads or event loops. The framework rules of F-VRA already add 12 paths without any false positive, which suggests that modelling these conventions is a safe way to raise recall. Name-based guessing, the alternative, adds as many false paths as true ones (T3-3 against T1).

Fig. 17 places each analysis by its median cost per application and its F1. F-VRA is two orders of magnitude cheaper than PyFlow and PyCG and more accurate, also when the two baselines are scored only on the applications they completed. Part of the difference comes from failure modes of whole-program analysis. PyCG and PyFlow process the application and its dependencies as one program, so their cost grows with the environment, a single unsupported file can stop the analysis of a whole application, and nothing is kept for the next application. F-VRA extracts facts per release and per file, skips a file it cannot parse, and links only the part of the environment that the entry points reach.

Fig. 17 Median CPU time per application and F1 of each analysis. Open markers: F1 on the applications the baseline completed, or F-VRA including fact extraction.

![Figure 37. Median CPU time per application and F1 of each analysis. Open markers: F1 on the applications the baseline completed, or F-VRA including fact extraction.](figures/discussion_v4/figure-37.png)

**Figure 37. Median CPU time per application and F1 of each analysis. Open markers: F1 on the applications the baseline completed, or F-VRA including fact extraction.**

Reuse matters more as the number of applications grows. In the analysed scope, which contains few packages per application, 30% of the package uses are served from the store. In whole environments the share rises to 77%, and the simulation over 899 lock files shows it still rising after several hundred applications. An organisation that scans many services built on a common stack is therefore the setting in which the fact store pays off most. Because facts depend only on the release, they can also be extracted once and shared between organisations; the content check ensures that a stored entry is used only for the code it was extracted from.

The choice of scope is a trade-off with a clear answer on this dataset. Analysing the whole installed environment instead of the slice costs nine times more per application and changes F1 by less than one point. It recovers 8 of the 90 paths that leave the slice, but most of them also cross the implicit calls that F-VRA does not model, so a wider scope alone does not recover them. We therefore recommend the slice as the default scope, extended only to the packages through which an application's requests are dispatched.

Localization quality and reachability quality are related but not equivalent. Fig. 18 shows that the number of localized targets acts as a control of precision against recall. One target keeps precision at the level of the reference functions but loses about ten points of recall. Five targets recover that recall, but each additional target is another chance to reach an unrelated function that the application does use, and precision falls to 72–74%. Without the patch, three targets give the best F1 of the automatic choices (63.8); with the patch, five do (61.6).

![Figure 38. Reachability of T1 against the number of localized targets, without (a) and with (b) the patch. Dashed lines: the same measure with the reference functions.](figures/discussion_v4/figure-38.png)

**Figure 38. Reachability of T1 against the number of localized targets, without (a) and with (b) the patch. Dashed lines: the same measure with the reference functions.**

A better ranking does not translate directly into better reachability. With the patch, localization is better at every rank, yet its top three targets give a lower reachability F1 than those without the patch, mainly through more false paths. A positive reachability result obtained with automatic targets is therefore not evidence that a reference vulnerable function is reached. In practice, a reachability record should state where its targets came from and name the function actually reached, so that a reviewer can check the target and the path separately. Without a patch, which is the situation of a vulnerability disclosed before a fix, three localized targets give a reachability F1 close to that of manually identified functions, at a precision of 83% instead of 94%.

For practitioners, the results suggest using function-level reachability to order SCA alerts, keeping alerts without a path in the queue rather than closing them, and reading the witness path of each reported alert to confirm it. For tool builders, they suggest storing per-package facts rather than per-package call graphs, keeping the analysis context-insensitive, and spending effort on models of framework dispatch rather than on wider scopes or name-based guessing. For researchers, the dataset shows that the hard cases are long paths with many implicit calls, which existing call-graph tools for Python rarely reach.

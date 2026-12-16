"""Describe the v16 pipeline script by script: what each step drops, and what the data looks like there.

  python -m experiments.reachability_pipeline.describe_steps --out DATASET_V16_STEPS_VI.md

Every number is counted from the sealed stages and the agents' decisions; a drop table that does not
end on the number of rows the next step reads stops the script.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path

from packaging.utils import canonicalize_name

from experiments.reachability_pipeline.build_dataset import INPUTS, PYTHON2, VF, WORK, collect, lines, sealed, sheet, spread

OUT: list[str] = []
WEAKNESS = {"other_weakness": "Khác", "resource_consumption": "Tiêu tốn tài nguyên", "access_control": "Kiểm soát truy cập",
            "injection": "Chèn mã, dữ liệu", "path_resolution": "Xử lý đường dẫn", "external_reference": "Tham chiếu ra ngoài",
            "no_cwe": "Không có CWE"}
PACKAGE = {"web_http": "Web, HTTP", "other": "Khác", "unclassified": "Không phân loại", "data": "Dữ liệu",
           "parsing_serialization": "Phân tích cú pháp, tuần tự hóa"}
SEVERITY = ("CRITICAL", "HIGH", "MODERATE", "LOW")


def n(value) -> str:
    if isinstance(value, str):
        return value
    text = f"{value:,.0f}" if value == int(value) else f"{value:,.1f}"
    return text.replace(",", "_").replace(".", ",").replace("_", ".")


def pct(part, whole) -> str:
    share = f"{100 * part / whole:.1f}%".replace(".", ",")
    return "<0,1%" if part and share == "0,0%" else ">99,9%" if part < whole and share == "100,0%" else share


def say(*text: str) -> None:
    """Each text is a paragraph of its own."""
    for block in text:
        OUT.extend([block, ""])


def table(head: list[str], rows: list, right: int = 1) -> None:
    """right: the number of leading text columns; the others are numbers."""
    say("\n".join(["| " + " | ".join(head) + " |", "|" + "|".join("---" if i < right else "---:" for i in range(len(head))) + "|",
                   *("| " + " | ".join(n(cell) for cell in row) + " |" for row in rows)]))


def step(script: str, title: str, does: str, command: str, reads: str, writes: str) -> None:
    say(f"## `{script}`: {title}", does)
    table(["", ""], [["Cách chạy", f"`{command}`"], ["Đầu vào", reads], ["Đầu ra", writes]], 2)


def drops(unit: str, start: int, rules: list, end: int, title: str = "Bảng loại") -> None:
    """rules: (code, when, why, dropped)."""
    say(f"### {title}", f"Đơn vị: **{unit}**. Tỷ lệ tính trên số còn lại ngay trước điều kiện đó.")
    rows, left = [["", "Đầu vào", "", "", "", start]], start
    for code, when, why, dropped in rules:
        rows.append([f"`{code}`", when, why, dropped, pct(dropped, left), left - dropped])
        left -= dropped
    if left != end:
        raise SystemExit(f"{unit}: the drops leave {left}, the data has {end}")
    rows.append(["**Còn lại**", "", "", f"**{n(start - end)}**", f"**{pct(start - end, start)}**", f"**{n(end)}**"])
    table(["Mã", "Bị loại khi", "Vì sao loại", "Loại", "Tỷ lệ", "Còn lại"], rows, 3)


def freq(title: str, head: str, counts, *, names: dict = {}, limit: int | None = None, total: int | None = None,
         order=None, unit: str = "Số lượng") -> None:
    counts = Counter(counts)
    total = total or sum(counts.values())
    keys = [key for key in order if key in counts] if order else [key for key, _ in sorted(counts.items(), key=lambda item: (-item[1], str(item[0])))]
    say(f"**{title}**")
    table([head, unit, "Tỷ lệ"], [[str(names.get(key, key)), counts[key], pct(counts[key], total)] for key in keys[:limit]])


def quant(title: str, rows: list) -> None:
    say(f"**{title}**")
    out = []
    for name, values in rows:
        s = spread(values)
        out.append([name, s["n"], s["min"], s["p25"], s["median"], s["p75"], s["p95"], s["max"], s["mean"]])
    table(["Đại lượng", "Số mẫu", "Nhỏ nhất", "25%", "Trung vị", "75%", "95%", "Lớn nhất", "Trung bình"], out)


def facts(title: str, rows: list) -> None:
    say(f"**{title}**")
    table(["Đại lượng", "Giá trị"], rows)


def stats() -> None:
    say("### Thống kê mô tả tại điểm này")


def read(*notes: str) -> None:
    say("### Nhận xét", "\n".join(f"- {note}" for note in notes))


def key(row) -> tuple[str, str, str]:
    return str(row["repo_id"]), row["cve_id"], canonicalize_name(row["distribution"])


def year(rows) -> Counter:
    return Counter(str(row["cve_id"]).split("-")[1] for row in rows)


def bands(values, edges) -> Counter:
    out = Counter()
    for value in values:
        low = 0
        for edge in edges:
            if value <= edge:
                out[str(edge) if low == edge else f"{low}–{edge}"] += 1
                break
            low = edge + 1
        else:
            out[f"trên {edges[-1]}"] += 1
    return out


def band_order(edges) -> list[str]:
    lows = [0, *(edge + 1 for edge in edges[:-1])]
    return [str(high) if low == high else f"{low}–{high}" for low, high in zip(lows, edges)] + [f"trên {edges[-1]}"]


def pair_stats(pairs: list[dict], sample: dict) -> None:
    """The same four tables for every set of CVE-repository pairs, so steps can be compared."""
    per_repo, per_cve = Counter(str(p["repo_id"]) for p in pairs), Counter(p["cve_id"] for p in pairs)
    info = [sample[p["cve_id"], canonicalize_name(p["distribution"])] for p in pairs]
    facts("Quy mô", [["Cặp CVE–repo", len(pairs)], ["Repo", len(per_repo)], ["CVE", len(per_cve)],
                     ["Thư viện có lỗi", len({canonicalize_name(p["distribution"]) for p in pairs})],
                     ["Repo chỉ có một CVE", sum(v == 1 for v in per_repo.values())],
                     ["CVE chỉ có ở một repo", sum(v == 1 for v in per_cve.values())]])
    quant("Mức tập trung", [["CVE mỗi repo", list(per_repo.values())], ["Repo mỗi CVE", list(per_cve.values())]])
    freq("Mức nghiêm trọng", "Mức", (row["severity"] for row in info), order=SEVERITY, unit="Số cặp")
    freq("Loại điểm yếu", "Nhóm", (row["group"] for row in info), names=WEAKNESS, unit="Số cặp")
    freq("10 thư viện có nhiều cặp nhất", "Thư viện", (canonicalize_name(p["distribution"]) for p in pairs), limit=10, unit="Số cặp")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    run = "python -m experiments.reachability_pipeline."
    work = "--work artifacts/pipeline_runs/reachability-v16"

    say("# Dataset v16: mô tả từng bước theo từng file chạy",
        "Mỗi mục ứng với một file trong `experiments/reachability_pipeline/`, theo đúng thứ tự chạy. Mỗi file có: việc nó làm, **bảng loại**, **thống kê mô tả dữ liệu ngay sau bước đó** và nhận xét.",
        "Mốc quan sát: 00:00 UTC ngày 01/12/2026. Protocol được khóa vào workspace từ bước 1; các bước sau đọc lại bản đó. Mọi số do `describe_steps.py` đếm từ dữ liệu của workspace `reachability-v16`, trừ bước 5 (chạy thử trên v14) và quyết định về hàm lỗi (hồ sơ dựng ở v15, dùng lại cho v16).",
        "> **Hàm lỗi và nhãn do agent review. Chưa có người duyệt từng nhãn.**",
        "Cách đọc bảng phân bố: **trung vị** là giá trị đứng giữa; **95%** nghĩa là 95% số mẫu không vượt quá giá trị đó. \"Cặp\" là một CVE đi với một repo.")
    at_map = len(OUT)

    # ---------------------------------------------------------------- step 1
    audit, scope = sealed("cves", "cve_audit"), sealed("cves", "cve_scope")
    releases, candidates = sealed("cves", "affected_releases"), sealed("cves", "vf_candidates")
    status = Counter(row["status"] for row in audit)
    # The funnel starts from the CVE-to-VF dataset, which keeps 1,697 of the 1,699 seed rows: two rows
    # name no vulnerable function. Step 1 ran on the seed, so their pairs leave here; both pairs end in
    # NO_VF_CANDIDATE at step 2, which is why nothing from 1,503 CVEs on changes.
    seed_rows = lines(WORK / "raw/seed/cve-to-vf.jsonl")
    no_vf = {row["group_id"] for row in seed_rows if not row["root_cause_functions"]}
    gone = {(row["cve_id"], canonicalize_name(row["distribution"])) for row in scope
            if all(s["group_id"] in no_vf for s in row["seed_rows"])}
    scope = [row for row in scope if (row["cve_id"], canonicalize_name(row["distribution"])) not in gone]
    releases = [row for row in releases if (row["cve_id"], canonicalize_name(row["distribution"])) not in gone]
    candidates = [row for row in candidates if (row["cve_id"], canonicalize_name(row["distribution"])) not in gone]
    if any(row.get("group_id") in no_vf for row in audit):
        raise SystemExit("a seed row without a vulnerable function is in the step 1 audit")
    seed = len(seed_rows) - len(no_vf)
    kept_rows = len({s["line"] for row in scope for s in row["seed_rows"] if s["group_id"] not in no_vf})
    unresolved = [row for row in audit if row["status"] == "SEED_CVE_UNRESOLVED"]
    step("step01_cves.py", "gom CVE, advisory và bản phát hành",
         f"Đối chiếu bộ CVE-to-VF ({n(seed)} nhóm; seed gốc có {n(len(seed_rows))} dòng, bỏ {len(no_vf)} dòng không có hàm lỗi: "
         + ", ".join(f"`{g}`" for g in sorted(no_vf))
         + ") với bản ghi CVE chính thức, advisory PyPI đã duyệt và chỉ mục tệp của PyPI. Mỗi dòng được quy về một CVE và một tên thư viện chuẩn.",
         f"{run}collection --step 1 {work} --protocol artifacts/pipeline_runs/protocol-v16.json --offline",
         f"{n(seed)} nhóm CVE→hàm lỗi", f"{n(len(scope))} cặp CVE–thư viện, danh sách phiên bản bị lỗi, hàm lỗi ứng viên")
    drops("dòng đầu vào", seed, [
        ("SEED_CVE_UNRESOLVED", "Chỉ có mã GHSA hoặc PYSEC, không quy được về mã CVE", "Không có định danh chung để đối chiếu", len(unresolved)),
        ("CVE_PUBLICATION_UNVERIFIED", "Bản ghi CVE chưa công bố hoặc thiếu ngày công bố trước mốc", "Không chứng minh được CVE đã có tại mốc", seed - len(unresolved) - kept_rows)], kept_rows)
    stats()
    per_dist = Counter(canonicalize_name(row["distribution"]) for row in scope)
    versions, files = defaultdict(set), Counter()
    for row in releases:
        pair = row["cve_id"], canonicalize_name(row["distribution"])
        versions[pair].add(row["version"])
        files[pair] += 1
    vfs = Counter((row["cve_id"], canonicalize_name(row["distribution"])) for row in candidates)
    facts("Quy mô", [["Cặp CVE–thư viện", len(scope)], ["CVE", len({row["cve_id"] for row in scope})], ["Thư viện", len(per_dist)],
                     ["Cặp có advisory đã duyệt", sum(row["status"] == "MATCHED_CLAIM" for row in scope)],
                     ["Cặp có tệp phát hành bị lỗi", len(files)], ["Bộ ba CVE–thư viện–phiên bản", sum(map(len, versions.values()))],
                     ["Dòng tệp phát hành bị lỗi", len(releases)], ["Hàm lỗi ứng viên", len(candidates)]])
    quant("Phân bố", [["CVE mỗi thư viện", list(per_dist.values())], ["Phiên bản bị lỗi mỗi cặp", [len(v) for v in versions.values()]],
                      ["Tệp phát hành mỗi cặp", list(files.values())], ["Hàm lỗi ứng viên mỗi cặp", list(vfs.values())]])
    freq("Năm của CVE", "Năm", year(scope), order=sorted(year(scope), reverse=True), limit=10, unit="Số cặp")
    freq("Loại tệp phát hành", "Loại", (row["kind"] for row in releases), names={"sdist": "Mã nguồn (sdist)", "wheel": "Tệp cài (wheel)"}, unit="Số dòng")
    origin = Counter(row["group_id"].split("-")[0] for row in unresolved)
    facts("Bản ghi bị bỏ qua nhưng không làm mất dòng nào", [
        ["Tệp PyPI không dùng được: tên sai chuẩn, không có ngày tải hoặc tải sau mốc", status["INDEX_FILE_EXCLUDED"]],
        ["Phiên bản không xác định được có nằm trong khoảng bị lỗi không", status["RANGE_UNRESOLVED"]]])
    old = sum(v for k, v in year(scope).items() if int(k) >= 2023)
    read(f"{origin['GHSA']} trong {len(unresolved)} dòng không quy được về CVE chỉ có mã GHSA; {origin['PYSEC']} dòng chỉ có mã PYSEC.",
         f"CVE từ 2023 trở lại chiếm {pct(old, len(scope))}, nên danh mục nghiêng về CVE mới.",
         f"Một nửa số thư viện chỉ có {n(spread(per_dist.values())['median'])} CVE, còn `{per_dist.most_common(1)[0][0]}` có {per_dist.most_common(1)[0][1]}. Phân bố rất lệch.",
         f"{n(sum(v == 1 for v in vfs.values()))}/{n(len(vfs))} cặp có đúng một hàm lỗi ứng viên.")

    # ---------------------------------------------------------------- step 2
    frame = [row for row in sealed("cve_sample", "frame") if (row["cve_id"], canonicalize_name(row["distribution"])) not in gone]
    state = Counter(row["status"] for row in frame)
    chosen = [row for row in frame if row["status"] == "ELIGIBLE"]
    sample = {(row["cve_id"], canonicalize_name(row["distribution"])): row for row in chosen}
    step("step02_cve_sample.py", "khóa danh mục CVE",
         "Giữ mọi cặp đủ bằng chứng, gắn nhóm điểm yếu theo CWE, mức nghiêm trọng và loại thư viện. Danh mục được khóa trước khi tìm ứng dụng. Không lấy mẫu.",
         f"{run}step02_cve_sample {work}", f"{n(len(frame))} cặp CVE–thư viện", f"{n(len(chosen))} cặp đủ điều kiện")
    drops("cặp CVE–thư viện", len(frame), [
        ("NO_SUPPORTED_CLAIM", "Không có advisory PyPI đã duyệt kèm khoảng phiên bản", "Không biết phiên bản nào bị lỗi", state["NO_SUPPORTED_CLAIM"]),
        ("NO_AFFECTED_FILE", "Không có tệp phát hành nào trong khoảng bị lỗi", "Không có mã để phân tích", state["NO_AFFECTED_FILE"]),
        ("NO_VF_CANDIDATE", "Không có hàm lỗi kèm tham chiếu bản vá", "Không có đích để tìm đường gọi", state["NO_VF_CANDIDATE"])], len(chosen))
    stats()
    per_dist = Counter(row["distribution"] for row in chosen)
    facts("Quy mô", [["CVE", len({row["cve_id"] for row in chosen})], ["Thư viện", len(per_dist)],
                     ["Thư viện chỉ có một CVE", sum(v == 1 for v in per_dist.values())]])
    say("**Loại điểm yếu theo mức nghiêm trọng**")
    cross = Counter((row["group"], row["severity"]) for row in chosen)
    groups = Counter(row["group"] for row in chosen)
    table(["Nhóm", *SEVERITY, "Tổng", "Tỷ lệ"], [[WEAKNESS[g], *(cross[g, s] for s in SEVERITY), v, pct(v, len(chosen))] for g, v in groups.most_common()]
          + [["**Tổng**", *(sum(cross[g, s] for g in groups) for s in SEVERITY), len(chosen), "100%"]])
    freq("Loại thư viện", "Loại", (row["package_type"] for row in chosen), names=PACKAGE, unit="Số CVE")
    freq("10 thư viện có nhiều CVE nhất", "Thư viện", per_dist, limit=10, unit="Số CVE")
    quant("Phân bố", [["CVE mỗi thư viện", list(per_dist.values())], ["Hàm lỗi ứng viên mỗi CVE", [row["vf_candidates"] for row in chosen]]])
    lost_django = sum(canonicalize_name(row["distribution"]) == "django" for row in frame if row["status"] == "NO_AFFECTED_FILE")
    serious = sum(row["severity"] in ("CRITICAL", "HIGH") for row in chosen)
    read(f"Chỉ mất {pct(len(frame) - len(chosen), len(frame))} số cặp. Lý do chính là PyPI không có tệp phát hành dùng được nào trong khoảng bị lỗi; {lost_django} trong {state['NO_AFFECTED_FILE']} cặp này thuộc Django.",
         f"{pct(serious, len(chosen))} số CVE ở mức HIGH hoặc CRITICAL.",
         f"10 thư viện đứng đầu chiếm {pct(sum(v for _, v in per_dist.most_common(10)), len(chosen))} số CVE.")

    # ---------------------------------------------------------------- step 3a
    queries, hits = sealed("search", "queries"), sealed("search", "hits")
    returned, downstream = sum(row["returned"] for row in queries), [row for row in hits if not row["upstream"]]
    kinds = ("requirements.txt", "pyproject.toml", "poetry.lock", "uv.lock", "Pipfile.lock")
    step("step03a_search.py", "tìm repo trên GitHub",
         "Với mỗi thư viện, tìm tên của nó trong 5 loại tệp phụ thuộc bằng GitHub Code Search. Chỉ lấy trang đầu, tối đa 100 kết quả. Chưa tải tệp nào.",
         f"{run}step03a_search {work} --fetch", f"{len(per_dist)} thư viện", f"{n(len(downstream))} kết quả, {n(len({row['repo_id'] for row in downstream}))} repo")
    drops("kết quả tìm", returned, [
        ("tên tệp, trùng", "Tên tệp sai mẫu (ví dụ `poetry.lock.bak`) hoặc tệp đã gặp", "Không phải tệp phụ thuộc đang dùng, hoặc đã đếm", returned - len(hits)),
        ("upstream", "Repo của chính thư viện có lỗi", "Cần ứng dụng dùng thư viện, không phải bản thân thư viện", len(hits) - len(downstream))], len(downstream))
    stats()
    by_kind = defaultdict(list)
    for row in queries:
        by_kind[row["filename"]].append(row)
    repos_kind = defaultdict(set)
    for row in downstream:
        repos_kind[row["filename"]].add(row["repo_id"])
    say("**Theo loại tệp**")
    table(["Loại tệp", "Lượt tìm", "Không có kết quả", "Còn trang sau", "Kết quả giữ lại", "Repo"],
          [[f"`{kind}`", len(by_kind[kind]), sum(row["returned"] == 0 for row in by_kind[kind]), sum(row["truncated"] for row in by_kind[kind]),
            sum(row["filename"] == kind for row in downstream), len(repos_kind[kind])] for kind in kinds])
    lock = set().union(*(repos_kind[k] for k in kinds[2:]))
    every = {row["repo_id"] for row in downstream}
    dists_repo, repos_dist = defaultdict(set), defaultdict(set)
    for row in downstream:
        dists_repo[row["repo_id"]].add(row["distribution"])
        repos_dist[row["distribution"]].add(row["repo_id"])
    facts("Quy mô", [["Repo khác nhau", len(every)], ["Repo có ít nhất một tệp khóa", len(lock)], ["Repo chỉ có requirements hoặc pyproject", len(every - lock)],
                     ["Thư viện có ít nhất một repo", len(repos_dist)], ["CVE của các thư viện đó", sum(per_dist[d] for d in repos_dist)]])
    quant("Phân bố", [["Repo mỗi thư viện", [len(v) for v in repos_dist.values()]], ["Thư viện tìm thấy mỗi repo", [len(v) for v in dists_repo.values()]]])
    freq("10 thư viện được nhiều repo nhắc tới nhất", "Thư viện", {d: len(v) for d, v in repos_dist.items()}, limit=10, total=len(every), unit="Số repo")
    cut = sum(row["truncated"] for row in queries)
    read(f"{cut}/{n(len(queries))} lượt tìm ({pct(cut, len(queries))}) còn kết quả ở trang sau. Vì vậy đây là mẫu thuận tiện, không phải toàn bộ GitHub.",
         "Số repo của các thư viện phổ biến bị chặn bởi giới hạn trang đầu, nên bảng trên không đo độ phổ biến thật.",
         f"{pct(len(lock), len(every))} số repo có tệp khóa, là nơi biết chắc phiên bản đang dùng.")

    # ---------------------------------------------------------------- step 3b metadata
    repos = sealed("repos", "repositories")
    state, report = Counter(row["status"] for row in repos), json.loads((WORK / "repos/report.json").read_bytes())
    good = [row for row in repos if row["status"] == "PASS"]
    whole = [row for row in repos if row["metadata"] == "OK"]
    step("step03b_repos.py", "lọc theo thông tin repo",
         "Đọc thông tin repo qua GitHub GraphQL: mô tả, chủ đề, ngôn ngữ, kích thước, lịch sử commit. Áp 14 điều kiện theo thứ tự cố định.",
         f"{run}step03b_repos {work} --fetch --workers 4", f"{n(len(repos))} repo", f"{n(len(good))} repo")
    rules = [("NO_METADATA", "GitHub không trả thông tin", "Không kiểm được điều kiện nào"),
             ("NO_DESCRIPTION", "Không có mô tả", "Không có căn cứ để biết repo làm gì"),
             ("NOT_SOURCE_REPOSITORY", "Private, fork, mirror hoặc template", "Không phải dự án gốc"),
             ("ARCHIVED", "Đã lưu trữ", "Không còn được duy trì"),
             ("CREATED_AFTER_CUTOFF", "Tạo sau mốc", "Chưa tồn tại tại mốc"),
             ("NO_WEB_TERM", "Mô tả và chủ đề không có từ khóa web", "Phạm vi là ứng dụng web, API, MCP"),
             ("NONAPP_TERM", "Có từ như `library`, `sdk`, `cli`, `tutorial`, `demo`", "Nhiều khả năng không phải ứng dụng"),
             ("PYTHON_TOO_SMALL", "Mã Python dưới 30.000 byte", "Quá nhỏ để là ứng dụng thật"),
             ("PYTHON_TOO_LARGE", "Mã Python trên 10.000.000 byte", "Vượt quy mô phân tích"),
             ("PYTHON_SHARE_LOW", "Python dưới 25% mã nguồn", "Phần chính viết bằng ngôn ngữ khác"),
             ("REPO_TOO_LARGE", "Repo trên 200 MiB", "Vượt quy mô tải và lưu"),
             ("NO_COMMIT_BEFORE_CUTOFF", "Không có commit trước mốc", "Không có bản mã để xét"),
             ("TOO_FEW_COMMITS", "Dưới 10 commit trước mốc", "Nhiều khả năng là repo thử"),
             ("INACTIVE", "Không có commit trong 365 ngày trước mốc", "Không còn hoạt động")]
    drops("repo", len(repos), [(*rule, state[rule[0]]) for rule in rules], len(good))
    stats()
    alone, base = report["fails_rule_alone"], report["fails_rule_alone_base"]
    say("**Mỗi điều kiện loại bao nhiêu nếu xét riêng?** Một repo có thể vi phạm nhiều điều kiện, nên cột này lớn hơn bảng loại.")
    late = ("NO_COMMIT_BEFORE_CUTOFF", "TOO_FEW_COMMITS", "INACTIVE")
    table(["Điều kiện", "Vi phạm khi xét riêng", "Trên số repo đã kiểm", "Tỷ lệ"],
          [[f"`{code}`", v, base["history" if code in late else "light"], pct(v, base["history" if code in late else "light"])]
           for code, v in sorted(alone.items(), key=lambda item: -item[1])])
    say("**So sánh trước và sau khi lọc** (trung vị)")
    measures = (("Sao", "stars"), ("Mã Python (byte)", "python_bytes"), ("Tỷ lệ Python", "python_share"), ("Dung lượng (KiB)", "disk_kib"))
    mid = lambda rows, field: spread([row[field] or 0 for row in rows])["median"]
    show = lambda field, value: pct(value, 1) if field == "python_share" else n(value)
    table(["Đại lượng", "Trước khi lọc", "Sau khi lọc"], [[name, show(f, mid(whole, f)), show(f, mid(good, f))] for name, f in measures])
    quant("Phân bố của repo còn lại", [["Sao", [r["stars"] for r in good]], ["Mã Python (byte)", [r["python_bytes"] for r in good]],
                                       ["Commit trước mốc", [r["commits_before_cutoff"] for r in good]], ["Commit trong 365 ngày", [r["commits_in_window"] for r in good]]])
    freq("Năm tạo repo", "Năm", (r["created_at"][:4] for r in good), order=sorted({r["created_at"][:4] for r in good}, reverse=True), limit=8, unit="Số repo")
    freq("10 từ khóa web hay gặp nhất", "Từ khóa", (t for r in good for t in r["web_terms"]), limit=10, total=len(good), unit="Số repo")
    read(f"`NO_WEB_TERM` loại nhiều nhất ({n(state['NO_WEB_TERM'])} repo). Đây là lọc theo từ khóa nên có thể loại nhầm, ví dụ `Significant-Gravitas/AutoGPT`.",
         f"Chỉ {pct(len(good), len(repos))} số repo qua được bước này.",
         f"Repo còn lại lớn hơn: trung vị mã Python tăng từ {n(mid(whole, 'python_bytes'))} lên {n(mid(good, 'python_bytes'))} byte.")

    # ---------------------------------------------------------------- step 3b SBOM
    boms, matches = sealed("sbom", "sbom_screening"), sealed("sbom", "matches")
    state = Counter(row["status"] for row in boms)
    has, good_boms = len(boms) - state["SBOM_UNAVAILABLE"], [row for row in boms if row["status"] == "PASS"]
    onward = state["PASS"] + state["SBOM_UNAVAILABLE"]
    step("step03b_sbom.py", "lọc theo danh sách thành phần của GitHub",
         f"Đọc SBOM (danh sách thư viện mà GitHub ghi nhận) của từng repo. {n(state['SBOM_UNAVAILABLE'])} repo không có SBOM **không bị loại**: chúng đi thẳng sang bước 3c.",
         f"{run}step03b_sbom {work} --fetch", f"{n(len(boms))} repo, trong đó {n(has)} có SBOM", f"{state['PASS']} repo đạt + {n(state['SBOM_UNAVAILABLE'])} repo không có SBOM = {n(onward)} repo")
    drops("repo có SBOM", has, [
        ("NO_WEB_FRAMEWORK", "Không có framework web nào trong danh sách 15 framework", "Không phải ứng dụng web", state["NO_WEB_FRAMEWORK"]),
        ("NO_LOCK_MATCH", "Không khóa phiên bản nào bị lỗi", "Không có CVE để hỏi", state["NO_LOCK_MATCH"])], state["PASS"])
    stats()
    table_rows = [row for row in boms if row["status"] != "SBOM_UNAVAILABLE"]
    quant("Phân bố trên repo có SBOM", [["Thư viện PyPI mỗi repo", [r["pypi_packages"] for r in table_rows]], ["Thư viện có phiên bản cụ thể", [r["locked_packages"] for r in table_rows]],
                                       ["CVE khớp phiên bản lỗi, ở repo đạt", [r["lock_matched_cves"] for r in good_boms]]])
    freq("Framework web, trên repo có SBOM", "Framework", (f for r in table_rows for f in r["web_frameworks"]), limit=10, total=has, unit="Số repo")
    level = Counter(row["level"] for row in matches)
    freq("Kết quả so phiên bản theo cặp CVE–repo", "Kết quả", level, unit="Số cặp",
         names={"LOCK_MATCH": "Khóa đúng phiên bản lỗi", "NO_MATCH": "Khóa phiên bản không lỗi", "UNPINNED": "Không ghi phiên bản", "NOT_IN_SBOM": "Không có trong SBOM"})
    read(f"Trong các cặp, chỉ {pct(level['LOCK_MATCH'], len(matches))} khóa đúng phiên bản lỗi. Phần lớn repo dùng phiên bản đã vá hoặc không bị ảnh hưởng.",
         f"{pct(state['SBOM_UNAVAILABLE'], len(boms))} số repo không có SBOM. Nếu loại chúng ở đây thì mẫu sẽ lệch theo tính năng của GitHub, nên chúng được kiểm bằng tệp gốc.",
         "SBOM phản ánh repo lúc tìm, không phải tại mốc, nên bước 3c phải kiểm lại.")

    # ---------------------------------------------------------------- step 3c
    screened, pairs = sealed("lockfiles", "repo_screening"), sealed("lockfiles", "pairs")
    state, pair_state = Counter(r["status"] for r in screened), Counter(p["status"] for p in pairs)
    passing = {str(r["repo_id"]) for r in screened if r["status"] == "PASS"}
    current = [p for p in pairs if p["status"] == "PASS" and str(p["repo_id"]) in passing]
    read_files = [f for r in screened for f in r["files"]]
    step("step03c_lockfiles.py", "kiểm tệp phụ thuộc tại commit trước mốc",
         "Đọc tệp phụ thuộc tại commit cuối cùng trước 01/12/2026. Xác nhận repo khóa đúng phiên bản bị lỗi và phiên bản đó có hàm lỗi ứng viên.",
         f"{run}step03c_lockfiles {work} --fetch --workers 4", f"{n(len(screened))} repo, {n(len(pairs))} cặp CVE–repo", f"{len(passing)} repo, {n(len(current))} cặp")
    drops("cặp CVE–repo", len(pairs), [
        ("NOT_LOCKED_AT_CUTOFF", "Repo không khóa phiên bản bị lỗi tại commit đó", "Không có bằng chứng ứng dụng dùng bản lỗi", pair_state["NOT_LOCKED_AT_CUTOFF"]),
        ("RELEASE_UNAVAILABLE", "Không đọc được bản phát hành", "Không có mã để kiểm", pair_state["RELEASE_UNAVAILABLE"]),
        ("VF_NOT_PYTHON", "Hàm lỗi không phải mã Python", "Ngoài phạm vi ngôn ngữ", pair_state["VF_NOT_PYTHON"]),
        ("VF_NOT_IN_VERSION", "Phiên bản đã khóa không có hàm lỗi ứng viên", "Không có đích trong phiên bản đó", pair_state["VF_NOT_IN_VERSION"]),
        ("repo bị loại", "Cặp đạt nhưng repo không có framework web", "Repo ngoài phạm vi", pair_state["PASS"] - len(current))], len(current))
    drops("repo", len(screened), [
        ("FILES_UNAVAILABLE", "Không đọc được tệp phụ thuộc", "Không có bằng chứng phiên bản", state["FILES_UNAVAILABLE"]),
        ("NO_WEB_FRAMEWORK", "Tệp phụ thuộc không có framework web", "Không phải ứng dụng web", state["NO_WEB_FRAMEWORK"]),
        ("NO_PASSING_PAIR", "Không còn cặp nào đạt ở bảng trên", "Không có câu hỏi nào", state["NO_PASSING_PAIR"])], len(passing), "Bảng loại theo repo")
    stats()
    pair_stats(current, sample)
    freq("Quan hệ phụ thuộc", "Loại", (p["dependency"] for p in current), names={"direct": "Trực tiếp", "transitive": "Gián tiếp"}, unit="Số cặp")
    freq("Vai trò trong tệp phụ thuộc", "Vai trò", (p["scope"] for p in current), names={"runtime": "Chạy thật", "dev": "Phát triển", "unknown": "Không rõ"}, unit="Số cặp")
    freq("Tệp phụ thuộc đã đọc", "Loại tệp", (f["kind"] for f in read_files), unit="Số tệp")
    reason = Counter(p["level_at_cutoff"] for p in pairs if p["status"] == "NOT_LOCKED_AT_CUTOFF")
    by_source = Counter((r["source"], r["status"] == "PASS") for r in screened)
    read(f"`NOT_LOCKED_AT_CUTOFF` gồm {n(reason['NO_MATCH'])} cặp không khớp phiên bản lỗi nào và {n(reason['CONSTRAINT_MATCH'])} cặp chỉ khai báo khoảng phiên bản.",
         f"Repo có SBOM đạt {pct(by_source['sbom', True], by_source['sbom', True] + by_source['sbom', False])}, repo không có SBOM đạt {pct(by_source['no_sbom', True], by_source['no_sbom', True] + by_source['no_sbom', False])}, vì nhóm đầu đã được lọc phiên bản trước.",
         f"Số cặp giảm {pct(len(pairs) - len(current), len(pairs))}. Đây là bước quyết định: từ \"có nhắc tới thư viện\" sang \"thật sự khóa bản lỗi\".")

    # ---------------------------------------------------------------- step 4.1 screen
    apps = sealed("screen", "repo_screening")
    inside = {str(r["repo_id"]) for r in apps if r["status"] == "PINNED_IN_SCOPE"}
    before, current = current, [p for p in current if str(p["repo_id"]) in inside]
    step("step04_screen.py", "tải mã nguồn và kiểm có phải ứng dụng không",
         "Tải mã nguồn tại commit đã chọn, rồi tìm trong mã chỗ dựng ứng dụng web, API hoặc MCP server. Bỏ qua thư mục test, tài liệu và ví dụ. Đồng thời gắn cờ repo có dấu hiệu là thư viện.",
         f"{run}step04_screen {work} --fetch --workers 4", f"{len(apps)} repo", f"{len(inside)} repo, {n(len(current))} cặp")
    drops("repo", len(apps), [("OUT_OF_SCOPE_APP_TYPE", "Không thấy mã dựng ứng dụng web, API hoặc MCP", "Có cài framework nhưng không phải ứng dụng web", len(apps) - len(inside))], len(inside))
    say(f"Theo cặp: {n(len(before))} → {n(len(current))}, loại {n(len(before) - len(current))}.")
    stats()
    kept = [r for r in apps if str(r["repo_id"]) in inside]
    freq("Framework tìm thấy trong mã", "Framework", (f for r in kept for f in r["web_frameworks"]), total=len(kept), unit="Số repo")
    freq("MCP server", "Nhóm", ("MCP qua " + r["transport"] if r["mcp_server"] else "Không phải MCP server" for r in kept), unit="Số repo")
    quant("Kích thước", [["Mã Python (byte)", [r["python_bytes"] for r in kept]], ["Tệp Python đã quét", [r["python_files_scanned"] for r in kept]],
                         ["Gói mã nguồn nén (byte)", [r["archive_bytes"] for r in kept]]])
    freq("Tháng của commit được chọn", "Tháng", (r["committed_at"][:7] for r in kept), order=sorted({r["committed_at"][:7] for r in kept}, reverse=True), limit=6, unit="Số repo")
    flagged = [r for r in kept if r["library_flag"]["flagged"]]
    freq("Dấu hiệu thư viện, chuyển sang bước sau", "Dấu hiệu", (" + ".join(r["library_flag"]["reasons"]) for r in flagged),
         names={"published_on_pypi": "Đã phát hành trên PyPI", "name_prefix": "Tên kiểu tiện ích mở rộng", "published_on_pypi + name_prefix": "Cả hai"}, unit="Số repo")
    recent = sum(r["committed_at"] >= "2026-09" for r in kept)
    read("Một repo có thể dùng nhiều framework, nên tổng tỷ lệ vượt 100%.",
         f"{pct(recent, len(kept))} số repo có commit trong ba tháng cuối trước mốc, tức là đang được phát triển.",
         f"{len(flagged)} repo chưa bị loại ở đây; chúng cần đọc kỹ hơn ở `step04_library.py`.")

    # ---------------------------------------------------------------- step 4.1 library
    marks = sealed("library", "labels")
    final = {str(r["repo_id"]): r["label"] for r in marks}
    label = Counter(final.values())
    step("step04_library.py", "phân loại ứng dụng hay thư viện",
         "Agent đọc từng repo bị gắn cờ, chọn một trong ba nhãn và ghi bằng chứng. Sau đó có một lượt xác nhận.",
         f"{run}step04_library {work} --agent agent_labels.csv --review review_v9.csv", f"{len(marks)} repo bị gắn cờ", f"{label['APPLICATION']} ứng dụng được giữ")
    drops("repo bị gắn cờ", len(marks), [
        ("OUT_OF_SCOPE_LIBRARY", "Là thư viện, ví dụ `sunscrapers/djoser`", "Không có điểm vào riêng; ứng dụng khác mới gọi nó", label["LIBRARY"]),
        ("OUT_OF_SCOPE_APP_TYPE", "Loại khác: `serhiiur/FastAPI-Notes` là bộ ghi chú, đoạn mã mẫu", "Không phải một ứng dụng", label["OTHER"])], label["APPLICATION"])
    stats()
    signal = Counter((" + ".join(r["reasons"]), r["label"]) for r in marks)
    names = {"published_on_pypi": "Đã phát hành trên PyPI", "name_prefix": "Tên kiểu tiện ích mở rộng", "published_on_pypi + name_prefix": "Cả hai dấu hiệu"}
    say("**Dấu hiệu so với kết luận**")
    table(["Dấu hiệu", "Ứng dụng", "Thư viện", "Khác", "Tổng"], [[name, *(signal[code, l] for l in ("APPLICATION", "LIBRARY", "OTHER")), sum(signal[code, l] for l in label)] for code, name in names.items()])
    facts("Lượt xác nhận", [["Nhãn giữ nguyên", sum(r["status"] == "CONFIRMED" for r in marks)], ["Nhãn bị đổi", sum(r["status"] == "CHANGED" for r in marks)]])
    read(f"Có mặt trên PyPI không đủ để kết luận là thư viện: {signal['published_on_pypi', 'APPLICATION']}/{sum(signal['published_on_pypi', l] for l in label)} repo chỉ có dấu hiệu này vẫn là ứng dụng.",
         f"Có cả hai dấu hiệu thì cả {signal['published_on_pypi + name_prefix', 'LIBRARY']} repo đều là thư viện.",
         "Người xác nhận nhìn thấy nhãn của agent, nên tỷ lệ giữ nguyên 100% không phải phép đo độc lập.")

    # ---------------------------------------------------------------- step 4.1 freeze
    cohort = {str(r["repo_id"]): r for r in sealed("downstream", "projects")}
    minus = lambda rows, code: [p for p in rows if final.get(str(p["repo_id"])) != code]
    s1, s2 = minus(current, "LIBRARY"), minus(minus(current, "LIBRARY"), "OTHER")
    s3 = [p for p in s2 if cohort[str(p["repo_id"])]["cohort"] != "dev"]
    step("step04_screen.py --freeze", "khóa tập nghiên cứu",
         "Ghép kết quả hai lượt trên, tách 5 repo làm tập phát triển để thử công cụ, rồi khóa tập chính. Chỉ lấy repo phát triển mà khi bỏ ra, mọi CVE vẫn còn trong tập chính.",
         f"{run}step04_screen {work} --freeze", f"{len(inside)} repo, {n(len(current))} cặp", f"{len({p['repo_id'] for p in s3})} repo chính, {n(len(s3))} cặp")
    drops("cặp CVE–repo", len(current), [
        ("OUT_OF_SCOPE_LIBRARY", f"Thuộc {label['LIBRARY']} repo thư viện", "Ngoài phạm vi", len(current) - len(s1)),
        ("OUT_OF_SCOPE_APP_TYPE", f"Thuộc {label['OTHER']} repo loại khác", "Ngoài phạm vi", len(s1) - len(s2)),
        ("tập phát triển", "Thuộc 5 repo phát triển", "Không dùng cùng dữ liệu để chỉnh và để đánh giá", len(s2) - len(s3))], len(s3))
    stats()
    pair_stats(s3, sample)
    primary = [r for r in cohort.values() if r["cohort"] != "dev"]
    freq("Framework", "Framework", (f for r in primary for f in r["web_frameworks"]), limit=8, total=len(primary), unit="Số repo")
    freq("Quan hệ phụ thuộc", "Loại", (p["dependency"] for p in s3), names={"direct": "Trực tiếp", "transitive": "Gián tiếp"}, unit="Số cặp")
    gone = {p["cve_id"] for p in before} - {p["cve_id"] for p in s3}
    read(f"So với cuối bước 3c, mất {len(gone)} CVE vì chúng chỉ xuất hiện ở repo bị loại.",
         f"Đây là tập nghiên cứu chính thức. Từ đây không thêm repo hay CVE nào nữa.")

    # ---------------------------------------------------------------- step 4.2
    pins = sealed("pins", "projects")
    check = {(str(r["repo_id"]), c["cve_id"], canonicalize_name(c["distribution"])): c for r in pins for c in r["pair_checks"]}
    current = [p for p in s3 if check[key(p)]["installed_on_target"]]
    state = Counter(check[key(p)]["status"] for p in s3)
    step("step04b_pins.py", "xác định phiên bản thật sự được cài",
         "Đọc tệp khóa và tính những thư viện có hiệu lực trên máy đích Linux x86-64 với đúng bản Python của repo. Repo không có tệp khóa thì giữ các phiên bản đã ghi và giải phần còn lại theo ngày mốc.",
         f"{run}step04b_pins {work}", f"{len(cohort)} repo (gồm 5 repo phát triển), {n(len(s3))} cặp chính", f"{n(len(current))} cặp chính")
    drops("cặp CVE–repo", len(s3), [
        ("VERSION_DIFFERS", "Môi trường dùng phiên bản khác bản lỗi đã ghi ở bước 3c", "Bản lỗi chỉ nằm ở tệp phụ", state["VERSION_DIFFERS"]),
        ("NOT_ACTIVE", "Thư viện không có trong môi trường đích", "Ứng dụng không cài nó trên Linux", state["NOT_ACTIVE"])], len(current))
    stats()
    facts("Các cặp còn lại", [["Phiên bản lấy thẳng từ tệp khóa (`ACTIVE`)", state["ACTIVE"]], ["Phiên bản đã ghi, phần còn lại phải giải (`PINNED_FOR_RESOLUTION`)", state["PINNED_FOR_RESOLUTION"]],
                              ["Repo còn ít nhất một cặp", len({p["repo_id"] for p in current})], ["CVE", len({p["cve_id"] for p in current})]])
    freq("Nguồn phiên bản, trên 376 repo", "Tệp", (r["source"]["kind"] for r in pins), unit="Số repo")
    freq("Bản Python đã chọn", "Python", (r["python"]["version"] for r in pins), order=[f"3.{i}" for i in range(8, 15)], unit="Số repo")
    freq("Cách chọn bản Python", "Cách", (r["python"]["source"] for r in pins), unit="Số repo",
         names={"explicit": "Repo ghi rõ", "range": "Theo khoảng repo cho phép", "default": "Mặc định 3.12", "wheels": "Bản có sẵn nhiều tệp cài nhất"})
    quant("Kích thước môi trường của repo có tệp khóa", [["Thư viện có hiệu lực mỗi repo", [len(r["packages"]) for r in pins if r["status"] == "LOCKED"]]])
    differ = Counter(cohort[str(p["repo_id"])]["repo"] for p in s3 if check[key(p)]["status"] == "VERSION_DIFFERS")
    read(f"{state['VERSION_DIFFERS']} cặp `VERSION_DIFFERS` tập trung ở {len(differ)} repo; `{differ.most_common(1)[0][0]}` chiếm {differ.most_common(1)[0][1]}.",
         f"{sum(r['status'] == 'LOCKED' for r in pins)}/{len(pins)} repo có tệp khóa dùng được, nên phiên bản của phần lớn repo là chắc chắn.")

    # ---------------------------------------------------------------- step 4.3
    installs = sealed("install", "projects")
    every = lines(INPUTS / "queries.jsonl")
    asked = {key(row): row for row in every}
    before, current = current, [p for p in current if key(p) in asked]
    report = json.loads((WORK / "install/report.json").read_bytes())
    step("step04c_install.py", "cài môi trường",
         "Cài toàn bộ thư viện của từng repo trong container Linux, chỉ dùng bản phát hành trước mốc và đối chiếu mã băm với tệp khóa. Không có tệp cài phù hợp thì thử dựng từ mã nguồn.",
         f"{run}step04c_install {work} --run", f"{len(installs)} repo, {n(len(before))} cặp chính", f"{n(len(current))} cặp, mỗi cặp thành một query")
    drops("cặp CVE–repo", len(before), [("ENV_INCOMPLETE", "Không cài được chính thư viện có lỗi", "Môi trường không có mã chứa hàm lỗi", len(before) - len(current))], len(current))
    stats()
    freq("Kết quả cài theo repo", "Kết quả", (r["status"] for r in installs), unit="Số repo",
         names={"INSTALLED": "Cài đủ", "INSTALLED_PARTIAL": "Thiếu một phần", "NOTHING_TO_INSTALL": "Không có gì để cài"})
    missing = [m for r in installs for m in r["missing"]]
    freq("Lý do thiếu thư viện", "Lý do", (m["reason"] for m in missing), unit="Số lượt",
         names={"NO_COMPATIBLE_WHEEL": "Không có tệp cài hợp với máy đích", "NOT_FROM_INDEX": "Không lấy từ PyPI", "SDIST_ONLY": "Chỉ có mã nguồn",
                "NO_RELEASE_FILES": "Tệp phát hành không còn", "NOT_IN_LOCK": "Không có trong tệp khóa", "HASH_NOT_IN_LOCK": "Mã băm không khớp tệp khóa"})
    quant("Phân bố theo repo", [["Thư viện cài được", [r["installed_packages"] for r in installs]], ["Thư viện thiếu", [len(r["missing"]) for r in installs]],
                                ["Thời gian cài (giây)", [round(r["cost"]["install_seconds"]) for r in installs if r.get("cost")]]])
    cost = report["cost"]
    facts("Chi phí", [["Lượt cài thư viện", cost["wheels"]], ["Lượt lấy lại từ kho chung", cost["cache_hits"]], ["Tải về (GiB)", cost["gib_downloaded"]],
                      ["Nếu không dùng kho chung (GiB)", cost["gib_without_sharing"]], ["Giờ cài", cost["install_hours"]], ["Giờ dựng từ mã nguồn", cost["build_hours"]],
                      ["Dựng được / dựng lỗi", f"{report['built_from_sdist']['BUILT']} / {report['built_from_sdist']['BUILD_FAILED']}"]])
    lost = [p for p in before if key(p) not in asked]
    read("Các cặp bị loại: " + "; ".join(f"`{repo}` ({dist}, {count} CVE)" for (repo, dist), count in Counter((cohort[str(p['repo_id'])]["repo"], p["distribution"]) for p in lost).most_common()) + ".",
         f"Thiếu thư viện **khác** không làm mất cặp. {sum(r['status'] == 'INSTALLED_PARTIAL' for r in installs)} repo thiếu một phần vẫn được giữ và gắn cờ.",
         f"Dùng kho chung giúp giảm lượng tải từ {n(round(cost['gib_without_sharing'], 1))} xuống {n(round(cost['gib_downloaded'], 1))} GiB.")

    # ---------------------------------------------------------------- step 4.4
    profiles = sealed("profiles", "runtime_profiles")
    main_profiles = [r for r in profiles if "dev" not in r["cohorts"]]
    state = Counter(r["scope_status"] for r in main_profiles)
    step("step04_profiles.py", "tìm điểm vào và khóa phạm vi phân tích",
         "Quét mã để tìm các hàm mà framework hoặc người dùng kích hoạt, cả trong ứng dụng lẫn trong thư viện mà ứng dụng đăng ký. Đồng thời kiểm từng thư viện đã cài với PyPI.",
         f"{run}step04_profiles {work}", f"{len(profiles)} repo", f"{n(sum(len(r['entry_points']) for r in profiles))} điểm vào trong ứng dụng và thư viện")
    say("### Bảng loại", "Bước này **không loại**; nó chỉ ghi trạng thái. Việc loại diễn ra ở `step06_queries.py`.")
    table(["Trạng thái của 371 repo chính", "Ý nghĩa", "Xử lý", "Repo"], [
        ["`SCOPE_VERIFIED`", "Bình thường", "Giữ", state["SCOPE_VERIFIED"]],
        ["`SOURCE_PATH_COLLISION`", "Hai thư viện ghi cùng một tệp với nội dung khác nhau", "Giữ, gắn cờ", state["SOURCE_PATH_COLLISION"]],
        ["`NO_ENTRY_POINT`", "Không có điểm vào", "Loại ở bước 6", state["NO_ENTRY_POINT"]]], 3)
    stats()
    kind = {"web": "Route web, view", "hook": "Hook, middleware", "main": "Khối `__main__`, lệnh khai báo", "mcp": "Công cụ, handler MCP", "cli": "Lệnh CLI"}
    in_app, in_pkg = Counter(i["type"] for r in profiles for i in r["entry_point_scan"]), Counter(i["type"] for r in profiles for i in r["package_entry_point_scan"])
    say("**Lượt phát hiện điểm vào theo loại**. Một hàm có thể được phát hiện ở nhiều loại, nên tổng lớn hơn số điểm vào.")
    table(["Loại", "Trong ứng dụng", "Trong thư viện", "Tổng"], [[name, in_app[k], in_pkg[k], in_app[k] + in_pkg[k]] for k, name in kind.items()])
    quant("Phân bố theo repo", [["Điểm vào", [len(r["entry_points"]) for r in profiles]], ["Trong đó ở thư viện", [len(r["package_roots"]) for r in profiles]],
                                ["Nút cây cú pháp của ứng dụng", [r["app_size"]["ast_nodes"] for r in profiles]], ["Thư viện trong phạm vi", [len(r["packages"]) for r in profiles]]])
    freq("Kiểm từng lượt thư viện với PyPI", "Kết quả", (p["status"] for r in profiles for p in r["packages"]), unit="Số lượt",
         names={"VERIFIED": "Khớp", "SOURCE_NOT_PORTABLE": "Không đưa được mã vào phạm vi", "ARTIFACT_PYTHON_MISMATCH": "Tệp cài không hợp bản Python"})
    owners = Counter(v["distribution"] for r in profiles for v in r["package_roots"].values())
    read(f"{sum(bool(r['package_roots']) for r in profiles)}/{len(profiles)} repo có điểm vào nằm trong thư viện, nhiều nhất từ " + " và ".join(f"`{d}` ({n(v)})" for d, v in owners.most_common(2)) + ".",
         "Ứng dụng được bật từ dòng lệnh ngoài mã, như `uvicorn main:app`, không được tính là điểm vào.")

    # ---------------------------------------------------------------- step 5
    trials = sheet(Path(__file__).parent / "results/reachability-v16/05_calibration/trials.csv")
    step("step05_calibrate.py", "thử giới hạn chạy công cụ",
         "Chạy thử PyShare trên 5 repo phát triển để biết mức thời gian và bộ nhớ hợp lý. Bước này chạy trên dữ liệu thử `v14`, chưa khóa trong v16.",
         f"{run}step05_calibrate --work artifacts/pipeline_runs/reachability-v14-caltry --worker-hours 0.5 --scheduled-slots 1 --memory-mib 16384", "5 repo phát triển", f"{len(trials)} phép đo")
    say("### Bảng loại", "**Không loại query nào.** Ứng dụng lớn hoặc chạy quá giờ vẫn nằm trong benchmark.")
    stats()
    trial = Counter((t["dimension"], t["status"]) for t in trials)
    unit = {"app": "Ứng dụng", "package": "Một thư viện", "environment": "Cả môi trường"}
    say("**Kết quả đo theo đơn vị**")
    table(["Đơn vị", "Xong", "Hết bộ nhớ", "Hết giờ", "Tổng"], [[name, trial[d, "COMPLETED"], trial[d, "MEMORY_LIMIT"], trial[d, "TIMEOUT"], sum(v for (x, _), v in trial.items() if x == d)] for d, name in unit.items()])
    done = [t for t in trials if t["status"] == "COMPLETED"]
    quant("Phép đo đã xong", [["Thời gian (giây)", [round(float(t["wall_seconds"]), 1) for t in done]], ["Bộ nhớ đỉnh (MiB)", [round(int(t["peak_rss_bytes"]) / 2**20) for t in done if t["peak_rss_bytes"]]]])
    read("Các repo này không nằm trong benchmark, nên việc chỉnh giới hạn không dùng dữ liệu đánh giá.")

    # ---------------------------------------------------------------- step 6 VF
    vf = sheet(VF / "vf-review-sheet.csv")
    step("step06_vf_map.py", "gắn hàm lỗi vào đúng phiên bản (agent review)",
         "Chương trình so hàm lỗi ứng viên với mã của từng phiên bản đã cài và dựng hồ sơ. Agent đọc bản vá và mã, rồi quyết định hàm nào là chỗ lỗi. Chương trình kiểm lại hàm đó tồn tại và duy nhất.",
         f"{run}step06_vf_map --work artifacts/pipeline_runs/reachability-v15 --out artifacts/pipeline_runs/vf-review-v15 --packets",
         f"{len({r['case'] for r in vf})} hồ sơ CVE–thư viện", f"{len(vf)} quyết định theo phiên bản")
    no_target = [r for r in vf if r["agent_targets"] in ("", "[]")]
    decision = Counter(r["agent_decision"] for r in no_target)
    drops("trường hợp CVE–phiên bản", len(vf), [
        ("UNSURE, không có hàm", "Agent không chỉ ra được hàm nào", "Không có đích để tìm đường", decision["UNSURE"]),
        ("ABSENT", "Phiên bản không chứa đoạn mã lỗi", "Không có lỗi để hỏi", decision["ABSENT"])], len(vf) - len(no_target))
    stats()
    auto, verdicts = ("ALL", "PARTIAL", "NONE"), ("CONFIRMED", "REMAPPED", "UNSURE", "ABSENT")
    cross = Counter((r["auto_outcome"], r["agent_decision"]) for r in vf)
    say("**Chương trình so khớp và quyết định của agent**")
    table(["Chương trình", *(f"`{v}`" for v in verdicts), "Tổng"], [[{"ALL": "Khớp đủ", "PARTIAL": "Khớp một phần", "NONE": "Không khớp"}[a], *(cross[a, v] for v in verdicts), sum(cross[a, v] for v in verdicts)] for a in auto]
          + [["**Tổng**", *(sum(cross[a, v] for a in auto) for v in verdicts), len(vf)]])
    quant("Phân bố", [["Phiên bản mỗi hồ sơ", list(Counter(r["case"] for r in vf).values())], ["Hàm lỗi mỗi phiên bản", [len(json.loads(r["agent_targets"] or "[]")) for r in vf if r not in no_target]]])
    freq("10 thư viện có nhiều trường hợp nhất", "Thư viện", (r["distribution"] for r in vf), limit=10, unit="Số trường hợp")
    concern = [r for r in vf if r["annotation_concern"]]
    kept_auto = cross["ALL", "CONFIRMED"]
    read(f"Khi chương trình khớp đủ, agent giữ nguyên {kept_auto}/{sum(cross['ALL', v] for v in verdicts)} trường hợp. Khi khớp một phần hoặc không khớp, agent đổi sang hàm khác ở {cross['PARTIAL', 'REMAPPED'] + cross['NONE', 'REMAPPED']} trường hợp.",
         f"Agent ghi nghi ngờ về chú thích gốc ở {len(concern)} dòng, thuộc {len({r['case'] for r in concern})} hồ sơ.",
         "Chưa có người duyệt các quyết định này.")

    # ---------------------------------------------------------------- step 6 queries
    state = Counter(row["status"] for row in every)
    ready = [row for row in every if row["status"] == "READY_FOR_REVIEW"]
    step("step06_queries.py", "tạo query",
         "Ghép cặp CVE–repo, thư viện đã cài, hàm lỗi và điểm vào thành query. Mọi query đủ điều kiện đều được đưa đi gán nhãn.",
         f"{run}step06_queries {work} --vf-bindings vf-bindings.jsonl", f"{n(len(every))} query", f"{n(len(ready))} query sẵn sàng")
    drops("query", len(every), [
        ("VF_BINDING_MISSING", "Không gắn được hàm lỗi vào phiên bản đã cài", "Không có đích", state["VF_BINDING_MISSING"]),
        ("NO_ENTRY_POINT", "Ứng dụng không có điểm vào", "Không có nơi bắt đầu", state["NO_ENTRY_POINT"]),
        ("VF_ABSENT_IN_RELEASE", "Phiên bản đã cài không chứa đoạn lỗi", "Không có lỗi để hỏi", state["VF_ABSENT_IN_RELEASE"])], len(ready))
    stats()
    pair_stats(ready, sample)
    freq("Quan hệ phụ thuộc", "Loại", (r["dependency_type"] for r in ready), names={"direct": "Trực tiếp", "transitive": "Gián tiếp"}, unit="Số query")
    edges = (1, 2, 5, 10)
    freq("Số hàm lỗi phải xét", "Số hàm", bands([len(r["vf_anchors"]) for r in ready], edges), order=band_order(edges), names={"0–1": "1"}, unit="Số query")
    quant("Phân bố", [["Điểm vào mỗi query", [len(r["entry_points"]) for r in ready]], ["Hàm lỗi mỗi query", [len(r["vf_anchors"]) for r in ready]]])
    read("Tập query v16 được dựng lại khi đóng băng dữ liệu đánh giá, vì bước 6 chưa khóa chính thức: 123 query của các repo trùng đường dẫn được đưa vào thay vì bị loại.",
         f"Tổng số cặp (hàm lỗi, query) phải xét là {n(sum(len(r['vf_anchors']) for r in ready))}.")

    # ---------------------------------------------------------------- step 7
    tables, records = collect()
    flat, labelled = tables["queries"], records["labels"]
    step("step07_agent.py", "gán nhãn (agent review)",
         "Agent đi ngược từ hàm lỗi, tìm người gọi từng bước tới khi gặp điểm vào hoặc hết người gọi. Chương trình kiểm từng hàm, từng dòng gọi, và kiểm nhãn âm đã xét hết hàm lỗi.",
         f"{run}step07_agent {work} --packets --all", f"{n(len(ready))} query", f"{n(len(flat))} query có nhãn")
    drops("query", len(ready), [("OUT_OF_SCOPE_PYTHON2", "Mọi đường gọi ứng viên đi qua mã ứng dụng Python 2", "Chỉ xét mã đọc được theo Python 3", len(PYTHON2))], len(flat))
    stats()
    count = Counter(r["label"] for r in flat)
    freq("Nhãn", "Nhãn", count, names={"REACHABLE": "Tới được", "UNREACHABLE_IN_SCOPE": "Không tới được"}, unit="Số query")

    def split(title: str, head: str, value, names: dict = {}, order=None, limit=None) -> None:
        got = defaultdict(Counter)
        for row in flat:
            got[value(row)][row["label"]] += 1
        keys = order or sorted(got, key=lambda k: (-sum(got[k].values()), str(k)))
        say(f"**{title}**")
        table([head, "Query", "Tới được", "Không tới được", "Tỷ lệ tới được"],
              [[str(names.get(k, k)), sum(got[k].values()), got[k]["REACHABLE"], got[k]["UNREACHABLE_IN_SCOPE"], pct(got[k]["REACHABLE"], sum(got[k].values()))] for k in keys[:limit] if k in got])
    split("Theo quan hệ phụ thuộc", "Loại", lambda r: r["dependency_type"], {"direct": "Trực tiếp", "transitive": "Gián tiếp"})
    split("Theo mức nghiêm trọng", "Mức", lambda r: r["severity"], order=SEVERITY)
    split("Theo loại điểm yếu", "Nhóm", lambda r: r["weakness_group"], WEAKNESS)
    split("10 thư viện có nhiều query nhất", "Thư viện", lambda r: r["package"], limit=10)
    found = [r for r in labelled if r["label"] == "REACHABLE"]
    unfound = [r for r in labelled if r["label"] != "REACHABLE"]
    calls = [len(r["path"]) - 1 for r in found]
    quant("Độ dài bằng chứng", [["Số lời gọi trên đường tới được", calls], ["Số bước gián tiếp trên đường", [sum(e["kind"] == "implicit" for e in r["edges"]) for r in found]],
                               ["Số nhánh đã xét ở nhãn không tới được", [len(r["frontier"]) for r in unfound]]])
    edges = (0, 3, 7, 15, 25)
    freq("Độ dài đường gọi", "Số lời gọi", bands(calls, edges), order=band_order(edges), names={"0": "0 (điểm vào chính là hàm lỗi)"}, unit="Số đường")
    facts("Cờ cần chú ý", [["Đường có bước gián tiếp", sum(any(e["kind"] == "implicit" for e in r["edges"]) for r in found)],
                           ["Đường đi ra ngoài phần truy ngược từ hàm lỗi", sum(r["path_in_slice"] is False for r in flat)],
                           ["Nhãn âm nhưng có đường bắt đầu ở nơi luật không coi là điểm vào", sum(r["near_miss"] for r in flat)],
                           ["Hàm lỗi do agent chưa chắc", sum(r["vf_mapping"] == "UNSURE" for r in flat)], ["Advisory còn nhắc hàm lỗi khác", sum(r["vf_concern"] for r in flat)],
                           ["Đường giữ từ v15, chỉ chương trình kiểm lại", sum(r["carried_from_v15"] for r in labelled)]])
    by_package = Counter((r["package"], r["label"]) for r in flat)
    never = [(d, c) for (d, l), c in by_package.most_common() if l != "REACHABLE" and c >= 20 and not by_package[d, "REACHABLE"]]
    fast = "Thư viện có từ 20 query trở lên mà không query nào tới được: " + (", ".join(f"`{d}` ({c})" for d, c in never) or "không có") + ". Nên ưu tiên khi có người duyệt."
    direct, trans = ([r for r in flat if r["dependency_type"] == k] for k in ("direct", "transitive"))
    rate = lambda rows: pct(sum(r["label"] == "REACHABLE" for r in rows), len(rows))
    read(f"Thư viện trực tiếp tới được {rate(direct)}, thư viện gián tiếp chỉ {rate(trans)}.",
         f"{count['UNREACHABLE_IN_SCOPE']} query có cài bản lỗi nhưng không có đường gọi tới hàm lỗi. Nếu nhãn đúng, đây là phần mà công cụ chỉ so phiên bản sẽ báo thừa.",
         fast,
         "Một agent khác gán lại 40 query mà không biết nhãn cũ: khớp 39. Con số này đo độ ổn định, không đo độ đúng.")

    # ---------------------------------------------------------------- package
    repos_final = tables["repositories"]
    step("build_dataset.py", "đóng gói dataset",
         "Ghép mọi đầu ra thành bảng, kiểm chéo từng nhãn với query, tính thống kê và tạo tệp zip. Không sửa nhãn nào.",
         f"{run}build_dataset --out <thư mục trống> --zip <tên>.zip", f"{n(len(flat))} query có nhãn", "Gói dataset và `excluded_queries.csv`")
    say("### Bảng loại", "Không loại thêm. Script dừng nếu có nhãn không khớp bằng chứng.")
    stats()
    facts("Dataset cuối", [["Query", len(flat)], ["Ứng dụng", len(repos_final)], ["CVE", len(tables["cves"])], ["Thư viện có lỗi", len({r["package"] for r in flat})],
                           ["Tới được / không tới được", f"{count['REACHABLE']} / {count['UNREACHABLE_IN_SCOPE']}"], ["Query bị loại, có ghi log", len(tables["excluded_queries"])],
                           ["Điểm vào", len(tables["entry_points"])], ["Lượt thư viện trong các môi trường", len(tables["environment_packages"])]])
    quant("Ứng dụng trong dataset cuối", [["Sao GitHub", [r["stars"] for r in repos_final]], ["Mã Python (byte)", [r["python_bytes"] for r in repos_final]],
                                         ["Thư viện đã cài", [r["installed_packages"] for r in repos_final]], ["Query mỗi ứng dụng", [r["queries"] for r in repos_final]]])

    # ---------------------------------------------------------------- overview, placed before the first step
    say("## Các file không tham gia tạo benchmark", "Chúng chỉ phục vụ đo công cụ hoặc tra cứu, nên không có bảng loại.")
    table(["File", "Việc nó làm", "Ghi chú"], [
        ["`tools/run_scanners.py`", "Bước 4.5: chạy công cụ SCA", "Đã chạy trên v15, không chạy trên v16"],
        ["`step08_*.py`, `tools/pyshare_*.py`", "Chạy và chấm PyShare, PyFlow, PyCG", "Dùng benchmark, không sửa benchmark"],
        ["`step09_lookup.py`", "Tra cứu một CVE hoặc kiểm lại dữ liệu đã khóa", ""],
        ["`export_outputs.py`", "Xuất đầu ra từng bước thành CSV", "Kết quả ở `results/reachability-v16/`"]], 3)
    body, OUT[at_map:] = OUT[at_map:], []
    distinct = lambda rows: (len({str(r["repo_id"]) for r in rows}), len({r["cve_id"] for r in rows}), len({canonicalize_name(r["distribution"]) for r in rows}))
    ids_hit, ids_meta = {r["repo_id"] for r in repos if "repo_id" in r}, {r["repo_id"] for r in good}
    ids_bom = {r["repo_id"] for r in boms if r["status"] in ("PASS", "SBOM_UNAVAILABLE")}
    as_key = {str(i): i for i in dists_repo}
    lib = lambda ids: len(set().union(*(dists_repo[as_key[str(i)]] for i in ids)))
    cve_of = lambda ids: sum(per_dist[d] for d in set().union(*(dists_repo[as_key[str(i)]] for i in ids)))
    after3c = [p for p in pairs if p["status"] == "PASS" and str(p["repo_id"]) in passing]
    say("## Bản đồ các file", "Bước 3a và 3b đếm CVE của những thư viện còn ít nhất một repo; phiên bản lỗi chưa được kiểm ở đó.")
    frame_ok = [r for r in frame if r["status"] == "ELIGIBLE"]
    table(["File", "Cặp hoặc query", "Repo", "CVE", "Thư viện có lỗi"], [
        ["`step01_cves.py`", len(scope), "", len({r["cve_id"] for r in scope}), len({canonicalize_name(r["distribution"]) for r in scope})],
        ["`step02_cve_sample.py`", len(frame_ok), "", len({r["cve_id"] for r in frame_ok}), len(per_dist)],
        ["`step03a_search.py`", "", len(repos), cve_of(ids_hit), lib(ids_hit)],
        ["`step03b_repos.py`", "", len(good), cve_of(ids_meta), lib(ids_meta)],
        ["`step03b_sbom.py`", len(pairs), onward, cve_of(ids_bom), lib(ids_bom)],
        ["`step03c_lockfiles.py`", len(after3c), *distinct(after3c)],
        ["`step04_screen.py`", len([p for p in after3c if str(p["repo_id"]) in inside]), *distinct([p for p in after3c if str(p["repo_id"]) in inside])],
        ["`step04_library.py` và `--freeze`", len(s3), *distinct(s3)],
        ["`step04b_pins.py`", len(before), *distinct(before)],
        ["`step04c_install.py`", len(current), *distinct(current)],
        ["`step06_queries.py`", len(ready), *distinct(ready)],
        ["`step07_agent.py`", len(flat), len(repos_final), len(tables["cves"]), len({r["package"] for r in flat})]])
    OUT.extend(body)
    args.out.write_text("\n".join(OUT).rstrip() + "\n", encoding="utf-8", newline="\n")
    print(args.out, sum(line.startswith("## ") for line in "\n".join(OUT).split("\n")), "sections")


if __name__ == "__main__":
    main()

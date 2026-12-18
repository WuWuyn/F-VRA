"""Tables and figures for the Dataset Characteristics section, drawn from the released datasets only.

  .venv/Scripts/python.exe report/dataset_figures.py

Writes figures/dataset/*.png and data/dataset_tables.md.
"""
from collections import Counter
import csv
import json
from pathlib import Path
from statistics import median

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
DOWN = REPO / "data/dataset/pyshare-reachability-v16"
VF_INPUT = REPO / "data/localization/inputs/vf-input-aa79242b904b7c68"
VF_SOURCE = REPO / "data/seeds/pyshare_cve_vf_benchmark.jsonl"  # the seed of step 1
OUT = HERE / "figures/dataset"
OUT.mkdir(parents=True, exist_ok=True)

# Springer style: black and white, Times New Roman, STIX for mathematics. Parts are told apart by grey level
# and hatching, so the figures stay readable in print.
INK, BAR, GRID = "black", "0.35", "0.88"
FILLS = [("0.25", ""), ("white", "////"), ("0.75", ""), ("white", "....")]  # (face, hatch) of parts 1..4
REST = ("0.85", "")
RAMP = ["0.88", "0.62", "0.38", "0.12"]
WIDTH = 6.3
plt.rcParams.update({
    "font.family": "Times New Roman", "mathtext.fontset": "stix", "font.size": 9, "text.color": INK,
    "axes.edgecolor": INK, "axes.labelcolor": INK, "axes.linewidth": .6, "xtick.color": INK, "ytick.color": INK,
    "xtick.major.width": .6, "ytick.major.width": .6, "xtick.minor.width": .4, "ytick.minor.width": .4,
    "axes.spines.top": False, "axes.spines.right": False, "axes.axisbelow": True, "axes.titlesize": 9,
    "axes.titleweight": "normal", "axes.titlelocation": "left", "grid.color": GRID, "grid.linewidth": .5,
    "legend.frameon": False, "hatch.linewidth": .5, "savefig.dpi": 400})
MUTED = INK


def rows(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def save(figure, name):
    figure.savefig(OUT / f"{name}.png", bbox_inches="tight", pad_inches=.06)
    plt.close(figure)


def pct(part, whole):
    return f"{100 * part / whole:.1f}"


def quantiles(values):
    a = np.array(values, dtype=float)
    return [a.min(), *np.percentile(a, [25, 50, 75, 95]), a.max()]


def donut(axis, title, items, fills, total_label):
    """Ring chart for a composition of at most four parts, labelled with counts and shares."""
    values = [v for _, v in items]
    total = sum(values)
    wedges, _ = axis.pie(values, startangle=90, counterclock=False,
                         wedgeprops={"width": .36, "edgecolor": INK, "linewidth": .6})
    for wedge, (face, hatch) in zip(wedges, fills):
        wedge.set_facecolor(face)
        wedge.set_hatch(hatch)
    axis.text(0, 0, f"{total:,}\n{total_label}", ha="center", va="center", fontsize=8)
    axis.set_title(title, loc="center", fontsize=9)
    lines = [f"{name}  {v:,} ({100 * v / total:.1f}%)" for name, v in items]
    axis.legend(wedges, lines, loc="upper center", bbox_to_anchor=(.5, .02), fontsize=7.5, handlelength=1.4,
                handleheight=1.2, borderaxespad=0)
    axis.set(aspect="equal")


# ------------------------------------------------------------------ load
truth = {json.loads(line)["case_id"]: json.loads(line)
         for line in (VF_INPUT / "ground_truth.jsonl").open(encoding="utf-8")}
source = {}
for line in VF_SOURCE.open(encoding="utf-8"):
    record = json.loads(line)
    source[record["group_id"]] = record
cases = [(truth[key], source[key]) for key in truth]

stats = json.loads((DOWN / "statistics.json").read_text(encoding="utf-8"))
c_queries = stats["counts"]["queries"]
queries = rows(DOWN / "queries.csv")
repos = rows(DOWN / "repositories.csv")
entry = stats["entry_points"]

# ------------------------------------------------------------------ CVE-to-VF numbers
mapping = Counter(src["mapping_type"] for _, src in cases)
evidence = Counter(src.get("ground_truth_evidence") or "unrecorded" for _, src in cases)
roles = Counter(f["role"] for gt, _ in cases for f in gt["vulnerable_functions"])
per_case = [len(gt["vulnerable_functions"]) for gt, _ in cases]
years = Counter((src.get("published_at") or "")[:4] or "unknown" for _, src in cases)
patches = [len(src["patches"]) for _, src in cases]
packages_vf = Counter(key.split("::", 1)[1] for key in truth)
n_cases, n_fn = len(cases), sum(per_case)

# ------------------------------------------------------------------ Figure D1: CVE-to-VF dataset
# D1a: publication year and number of vulnerable functions per group.
figure, (axis, right) = plt.subplots(1, 2, figsize=(WIDTH, 2.4), gridspec_kw={"wspace": .3})
span = [str(y) for y in range(2007, 2027)]
axis.bar(range(len(span)), [years.get(y, 0) for y in span], color=BAR, width=.78)
axis.set_xticks(range(0, len(span), 3), span[::3])
axis.yaxis.grid(True)
axis.set(ylabel="CVE groups", xlabel="Year of publication")
axis.set_title("(a) Publication year")
axis.text(.03, .97, f"{years['unknown']} groups without a date not shown", transform=axis.transAxes,
          fontsize=8, va="top")

axis = right
bins = ["1", "2", "3", "4", "5", "6–10", ">10"]
counted = Counter(str(n) if n <= 5 else "6–10" if n <= 10 else ">10" for n in per_case)
values = [counted[b] for b in bins]
axis.bar(bins, values, color=BAR, width=.78)
for x, v in enumerate(values):
    axis.text(x, v + 15, f"{v:,}", ha="center", fontsize=8)
axis.yaxis.grid(True)
axis.set(ylabel="CVE groups", xlabel="Vulnerable functions per group", ylim=(0, max(values) * 1.1))
axis.set_title("(b) Vulnerable functions per group")
save(figure, "d1a-cve-to-vf-groups")

# D1b: composition of the groups and of the functions.
figure = plt.figure(figsize=(WIDTH, 2.6))
grid = figure.add_gridspec(1, 3, wspace=.6)

parts = [
    ("(a) Mapping type", [("Single VF", mapping["single_vf"] + mapping["patch_variant_duplicate"]),
                          ("Independent VFs", mapping["multiple_independent_vfs"]),
                          ("Multi-function behaviour", mapping["multi_function_behavior"])], "groups"),
    ("(b) Ground-truth evidence", [("Patch verified", evidence["patch_verified"]),
                                   ("Advisory, PoC, maintainer", n_cases - evidence["patch_verified"])], "groups"),
    ("(c) VF role", [("Root-cause VF", roles["root_cause_vf"]),
                     ("Vulnerable usage site", roles["vulnerable_usage_site"])], "functions"),
]
for col, (title, items, unit) in enumerate(parts):
    donut(figure.add_subplot(grid[0, col]), title, items, FILLS, unit)
save(figure, "d1b-cve-to-vf-composition")

# ------------------------------------------------------------------ Figure D2: labels by stratum
by = stats["by"]
weak_names = {"other_weakness": "Other weakness", "resource_consumption": "Resource consumption",
              "access_control": "Access control", "injection": "Injection", "path_resolution": "Path resolution",
              "external_reference": "External reference"}
groups = [
    ("Dependency", [("Direct", by["dependency_type"]["direct"]), ("Transitive", by["dependency_type"]["transitive"])]),
    ("Depth", [("Depth 1", by["dependency_depth"]["1"]), ("Depth 2", by["dependency_depth"]["2"]),
               ("Depth 3", by["dependency_depth"]["3"]), ("Depth unknown", by["dependency_depth"]["unknown"])]),
    ("Severity", [(s.title(), by["severity"][s]) for s in ("CRITICAL", "HIGH", "MODERATE", "LOW")]),
    ("Weakness", [(weak_names[k], v) for k, v in sorted(by["weakness_group"].items(), key=lambda kv: -kv[1]["queries"])]),
    ("Application", [("MCP server", by["mcp_server"]["True"]), ("Other application", by["mcp_server"]["False"])]),
]
top = sorted(by["package"].items(), key=lambda kv: -kv[1]["queries"])[:10]
# D2a: labels, entry points and installed environments.
figure = plt.figure(figsize=(WIDTH, 2.6))
grid = figure.add_gridspec(1, 3, wspace=.45)
install = stats["repositories"]["install_status"]
kinds = entry["types"]
donut(figure.add_subplot(grid[0, 0]), "(a) Labels",
      [("Reachable", stats["labels"]["REACHABLE"]), ("Unreachable in scope", stats["labels"]["UNREACHABLE_IN_SCOPE"])],
      [FILLS[0], REST], "queries")
donut(figure.add_subplot(grid[0, 1]), "(b) Entry-point kind",
      [("Web route or view", kinds["web"]), ("Framework hook", kinds["hook"]), ("Main / script", kinds["main"]),
       ("MCP tool or CLI", kinds["mcp"] + kinds["cli"])], FILLS, "entry points")
donut(figure.add_subplot(grid[0, 2]), "(c) Installed environment",
      [("Complete", install["INSTALLED"]), ("Partial", install["INSTALLED_PARTIAL"])], FILLS, "applications")
save(figure, "d2a-downstream-composition")

# D2b: the ten packages with the most queries.
figure, axis = plt.subplots(figsize=(WIDTH, 2.6))
names = [k for k, _ in top][::-1]
r = [v["REACHABLE"] for _, v in top][::-1]
u = [v["UNREACHABLE_IN_SCOPE"] for _, v in top][::-1]
axis.barh(names, r, color=FILLS[0][0], height=.7, edgecolor=INK, linewidth=.5, label="Reachable")
axis.barh(names, u, left=r, color=REST[0], height=.7, edgecolor=INK, linewidth=.5, label="Unreachable in scope")
for y, (a, b) in enumerate(zip(r, u)):
    axis.text(a + b + 2, y, f"{a + b}  ({100 * a / (a + b):.0f}% reachable)", va="center", fontsize=8)
share = sum(v["queries"] for _, v in top) / c_queries
axis.set_title(f"Ten packages with the most queries ({100 * share:.0f}% of all queries)")
axis.xaxis.grid(True)
axis.set(xlabel="Queries", xlim=(0, 235))
axis.tick_params(axis="y", length=0)
axis.legend(loc="lower right", fontsize=8)
save(figure, "d2b-top-packages")

# ------------------------------------------------------------------ Figure D3: concentration and applications
per_repo = sorted(Counter(q["repo"] for q in queries).values(), reverse=True)
per_cve = sorted(Counter(q["cve_id"] for q in queries).values(), reverse=True)
per_pkg = sorted(Counter(q["package"] for q in queries).values(), reverse=True)
figure = plt.figure(figsize=(WIDTH, 4.6))
grid = figure.add_gridspec(2, 4, height_ratios=[1.15, 1], hspace=.62, wspace=.5)
axis = figure.add_subplot(grid[0, :])
for counts, label, style in ((per_pkg, "Packages", "-"), (per_cve, "CVEs", (0, (5, 2))),
                             (per_repo, "Applications", (0, (1, 1.2)))):
    x = np.arange(0, len(counts) + 1) / len(counts) * 100
    yv = np.concatenate([[0], np.cumsum(counts)]) / sum(counts) * 100
    axis.plot(x, yv, color=INK, lw=1.2, ls=style, label=f"{label} ({len(counts)})")
axis.plot([0, 100], [0, 100], color="0.6", lw=.7)
axis.text(66, 61, "equal share", color="0.4", fontsize=8, rotation=45, transform_rotates_text=True,
          rotation_mode="anchor")
axis.set(xlim=(0, 100), ylim=(0, 100), xlabel="Units, largest first (%)", ylabel="Cumulative share of queries (%)")
axis.grid(True)
axis.legend(loc="lower right", fontsize=7)
axis.set_title("(a) Concentration of queries")
attributes = [
    ("python_bytes", "Python code (KB)", 1 / 1024),
    ("application_ast_nodes", "AST nodes", 1),
    ("installed_packages", "Installed packages", 1),
    ("stars", "GitHub stars (+1)", 1),
]
entry_total = [int(r["entry_points_application"]) + int(r["entry_points_package"]) for r in repos]
cells = [(1, 0), (1, 1), (1, 2), (1, 3)]
panels = attributes[:2] + [("installed_packages", "Installed packages", 1), ("entry", "Entry points", 1)]
letters = "bcde"
for (row, col), (key, name, scale), letter in zip(cells, panels, letters):
    axis = figure.add_subplot(grid[row, col])
    values = np.array(entry_total if key == "entry" else [float(r[key]) * scale for r in repos])
    values = np.maximum(values, 1)
    edges = np.logspace(np.log10(values.min()), np.log10(values.max()), 18)
    axis.hist(values, bins=edges, color=BAR, edgecolor="white", linewidth=.6)
    axis.set_xscale("log")
    m = median(values)
    axis.axvline(m, color=INK, lw=.9, ls=(0, (4, 2)))
    axis.set_ylim(0, axis.get_ylim()[1] * 1.12)
    axis.text(m, axis.get_ylim()[1], f" median\n {m:,.0f}", fontsize=7.5, va="top", linespacing=1.1)
    axis.yaxis.grid(True)
    axis.set(xlabel=name, ylabel="Applications" if col == 0 else None)
    axis.set_title(f"({letter})")
save(figure, "d3-concentration-applications")

# ------------------------------------------------------------------ Figure D4: reference paths
paths = [q for q in queries if q["label"] == "REACHABLE"]
length = np.array([int(q["path_calls"]) for q in paths])
implicit = np.array([int(q["implicit_calls"]) for q in paths])
figure, (left, right) = plt.subplots(1, 2, figsize=(WIDTH, 2.7), gridspec_kw={"width_ratios": [1.7, 1], "wspace": .35})
edges = list(range(0, 32, 2)) + [41]
levels = [(0, 0, "0"), (1, 1, "1"), (2, 2, "2"), (3, 99, "≥3")]
bottom = np.zeros(len(edges) - 1)
for (lo, hi, name), color in zip(levels, RAMP):
    pick = length[(implicit >= lo) & (implicit <= hi)]
    counts, _ = np.histogram(pick, bins=edges)
    left.bar(range(len(counts)), counts, bottom=bottom, color=color, width=.82, edgecolor=INK, linewidth=.4,
             label=name)
    bottom += counts
left.set_xticks(range(len(edges) - 1), [f"{a}–{b - 1}" if b != 41 else f"≥{a}" for a, b in zip(edges, edges[1:])],
                rotation=45, ha="right", fontsize=7)
left.yaxis.grid(True)
left.set(xlabel="Calls on the reference path", ylabel="Reachable queries", ylim=(0, bottom.max() * 1.06))
left.legend(title="Implicit steps", fontsize=7, title_fontsize=7, loc="upper right")
left.set_title(f"(a) Path length (median {median(length):.0f})")
crossed = stats["paths"]["package_folders_crossed"]
keys = ["0", "1", "2", "3", "4", "≥5"]
vals = [crossed.get(k, 0) for k in keys[:-1]] + [sum(v for k, v in crossed.items() if int(k) >= 5)]
right.bar(keys, vals, color=BAR, width=.78)
for x, v in enumerate(vals):
    right.text(x, v + 4, str(v), ha="center", fontsize=8)
right.yaxis.grid(True)
right.set(xlabel="Package boundaries crossed", ylabel="Reachable queries")
right.set_title("(b) Packages traversed")
save(figure, "d4-reference-paths")

# ------------------------------------------------------------------ tables
c = stats["counts"]
lines = []
add = lines.append
add("# Dataset Characteristics: tables\n")
add("Generated by `dataset_figures.py`. Figures are in `figures/dataset/`.\n")

add("## Table A. Overview of the two datasets\n")
add("| Property | CVE-to-VF dataset | Downstream reachability dataset |")
add("|---|---|---|")
add(f"| Unit of analysis | CVE–package group | Application–CVE query |")
add(f"| Units | {n_cases:,} groups | {c['queries']:,} queries |")
add(f"| CVEs | {len({k.split('::')[0] for k in truth}):,} | {c['cves']:,} |")
add(f"| Affected packages | {len(packages_vf):,} | {c['packages']:,} ({c['package_versions']:,} versions) |")
add(f"| Source repositories / applications | {len({src['repo_url'] for _, src in cases}):,} package repositories | {c['repositories']:,} applications |")
add(f"| Vulnerable functions | {n_fn:,} ({roles['root_cause_vf']:,} root cause, {roles['vulnerable_usage_site']:,} usage site) | {c['vulnerable_function_bindings']:,} release bindings ({c['distinct_function_names']:,} distinct names) |")
add(f"| Entry points | – | {c['entry_points']:,} |")
add(f"| Installed environment | – | {c['environment_package_rows']:,} package rows, {c['environment_distinct_wheels']:,} distinct artifacts |")
add(f"| Label | Verified VF set with role, mapping type and evidence | REACHABLE {stats['labels']['REACHABLE']} / UNREACHABLE_IN_SCOPE {stats['labels']['UNREACHABLE_IN_SCOPE']} |")
add(f"| Label evidence | Fix patch, advisory, PoC or maintainer | Call path (positive) or frontier (negative) |")
add(f"| Excluded | – | {sum(stats['excluded'].values())} queries, with reason codes |")
add("")

add("## Table B. Label distribution of the downstream dataset by stratum\n")
add("| Stratum | Group | Queries | Reachable | Reachable (%) |")
add("|---|---|---:|---:|---:|")
for name, items in groups:
    for i, (label, cell) in enumerate(items):
        add(f"| {name if i == 0 else ''} | {label} | {cell['queries']:,} | {cell['REACHABLE']:,} | {100 * cell['reachable_share']:.1f} |")
add(f"| **All** | | **{c['queries']:,}** | **{stats['labels']['REACHABLE']}** | **{pct(stats['labels']['REACHABLE'], c['queries'])}** |")
add("")

add("## Table C. Applications of the downstream dataset (n = 358)\n")
add("| Attribute | Min | P25 | Median | P75 | P95 | Max |")
add("|---|---:|---:|---:|---:|---:|---:|")
series = [("Python code (KB)", [float(r["python_bytes"]) / 1024 for r in repos]),
          ("AST nodes", [float(r["application_ast_nodes"]) for r in repos]),
          ("Installed packages", [float(r["installed_packages"]) for r in repos]),
          ("Packages in the dependency slice", None),
          ("Entry points", entry_total),
          ("Queries per application", per_repo),
          ("GitHub stars", [float(r["stars"]) for r in repos])]
for name, values in series:
    if values is None:
        s = stats["repositories"]["slice_packages"]
        q = [s["min"], s["p25"], s["median"], s["p75"], s["p95"], s["max"]]
    else:
        q = quantiles(values)
    add(f"| {name} | " + " | ".join(f"{v:,.0f}" for v in q) + " |")
r = stats["repositories"]
add(f"\nFrameworks: " + ", ".join(f"{k} {v}" for k, v in list(r["frameworks"].items())[:6]) +
    f"; MCP servers {r['mcp_servers']}. Python versions: " + ", ".join(f"{k} {v}" for k, v in r["python_version"].items()) +
    f". Environments fully installed {r['install_status']['INSTALLED']}, partially {r['install_status']['INSTALLED_PARTIAL']}.\n")

add("## Table D. Entry points by kind and location\n")
add("| Kind | Entry points | Share (%) |")
add("|---|---:|---:|")
total_ep = sum(entry["types"].values())
for k, v in entry["types"].items():
    add(f"| {k} | {v:,} | {pct(v, total_ep)} |")
add(f"| *Location: application code* | {entry['location']['application']:,} | {pct(entry['location']['application'], c['entry_points'])} |")
add(f"| *Location: package code activated by the application* | {entry['location']['package']:,} | {pct(entry['location']['package'], c['entry_points'])} |")
add("")

p = stats["paths"]
add("## Table E. Reference paths of the 480 reachable queries\n")
add("| Property | Value |")
add("|---|---|")
add(f"| Calls per path, median [P25, P75], max | {p['calls']['median']:.0f} [{p['calls']['p25']}, {p['calls']['p75']}], {p['calls']['max']} |")
add(f"| Paths with at least one implicit step | {p['with_implicit']} ({pct(p['with_implicit'], 480)}%) |")
add(f"| Implicit steps among all steps | {p['edge_kinds']['implicit']:,} of {p['edge_kinds']['implicit'] + p['edge_kinds']['call']:,} ({pct(p['edge_kinds']['implicit'], p['edge_kinds']['implicit'] + p['edge_kinds']['call'])}%) |")
add(f"| First call made in application / package code / entry point is the VF | {p['first_call_in']['application']} / {p['first_call_in']['package']} / {p['first_call_in']['entry point is the VF']} |")
add(f"| Paths inside / outside the dependency slice | {p['in_slice']['True']} / {p['in_slice']['False']} |")
add(f"| Most traversed packages | " + ", ".join(f"{k} {v}" for k, v in list(p['top_folders'].items())[:8]) + " |")
add("")

add("## Table F. CVE-to-VF dataset composition\n")
add("| Dimension | Value | Count | Share (%) |")
add("|---|---|---:|---:|")
for i, (k, v) in enumerate(mapping.most_common()):
    add(f"| {'Mapping type' if i == 0 else ''} | {k} | {v:,} | {pct(v, n_cases)} |")
for i, (k, v) in enumerate(evidence.most_common()):
    add(f"| {'Evidence' if i == 0 else ''} | {k} | {v:,} | {pct(v, n_cases)} |")
for i, (k, v) in enumerate(roles.most_common()):
    add(f"| {'VF role' if i == 0 else ''} | {k} | {v:,} | {pct(v, n_fn)} |")
add(f"\nVFs per group: median {median(per_case):.0f}, mean {np.mean(per_case):.2f}, max {max(per_case)}; "
    f"{sum(n > 5 for n in per_case)} groups have more than five. Fix commits per group: median {median(patches):.0f}, "
    f"max {max(patches)}. Top packages: " + ", ".join(f"{k} {v}" for k, v in packages_vf.most_common(6)) + ".")
(HERE / "data/dataset_tables.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
print("done")

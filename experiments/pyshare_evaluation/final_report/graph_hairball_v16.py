"""Draw the whole-environment call graph of one v16 application, with one true witness path.

  uv run --no-project --with igraph --with matplotlib --with numpy python graph_hairball_v16.py [repo] [query-prefix]

Nodes are the functions of the application and of every installed package (stored per-package graphs).
Edges are statically confirmed calls; a call to another package is linked when its dotted target names a
function of that package. Writes figures/dataset/g0-hairball.png and prints the counts for the caption.
"""
import ast
import csv
import gzip
import json
from pathlib import Path
import random
import sys

import igraph
import matplotlib
matplotlib.use("Agg")
from matplotlib.collections import LineCollection  # noqa: E402
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
STORE = REPO / "artifacts/pipeline_runs/pyshare-build/63fca8065776"
RUN = REPO / "artifacts/pipeline_runs/evaluation-v16-20261214"
DATASET = REPO / "artifacts/datasets/pyshare-reachability-v16"
APP = sys.argv[1] if len(sys.argv) > 1 else "chicagopcdc/gearbox-matching"
QUERY = sys.argv[2] if len(sys.argv) > 2 else "dab310d27b"
plt.rcParams.update({"font.family": "Times New Roman", "font.size": 9, "mathtext.fontset": "stix"})
KEEP = {"confirmed_static", "confirmed_type"}


def read(path):
    with gzip.open(path, "rt", encoding="utf-8") as stream:
        return json.load(stream)


project = None
for path in (STORE / "projects").glob("*.json.gz"):
    row = read(path)
    if row["repo"] == APP and (project is None or len(row["wheels"]) > len(project["wheels"])):
        project = row
graphs = [("", project["application"])] + sorted(project["packages"].items())

index, owner, raw = {}, [], []
for root, key in graphs:
    path = STORE / "graphs" / f"{key}.json.gz"
    if not path.is_file():
        continue
    graph = read(path)
    full = (lambda name: name) if not root else (lambda name, root=root: f"{root}.{name}")
    for node in graph["nodes"]:
        name = full(node[0])
        if name not in index:
            index[name] = len(owner)
            owner.append(root)
    for edge in graph["edges"]:
        if edge[4] in KEEP:
            raw.append((full(edge[0]), edge[1] if edge[2] else full(edge[1])))


def find(target):
    """A function of the environment named by a dotted target, or its class constructor."""
    for name in (target, f"{target}.__init__"):
        if name in index:
            return index[name]
    return None


edges = set()
for source, target in raw:
    a, b = index.get(source), find(target)
    if a is not None and b is not None and a != b:
        edges.add((a, b))
edges = sorted(edges)
crossing = sum(owner[a] != owner[b] for a, b in edges)
print(f"{APP}: {len(owner):,} nodes, {len(edges):,} edges ({crossing:,} between packages), "
      f"{len(graphs) - 1} packages")

answer = json.loads((RUN / "eval/final/T1" / f"{APP.replace('/', '__')}.json").read_text(encoding="utf-8"))["answers"]
key = next(k for k in answer if k.startswith(QUERY))
witness = answer[key]["path"]
witness = witness if isinstance(witness, list) else ast.literal_eval(witness)
query = next(row for row in csv.DictReader((DATASET / "queries.csv").open(encoding="utf-8")) if row["query_id"] == key)
steps = [find(step[0]) for step in witness]
print("query", query["cve_id"], query["package"], "label", query["label"], "witness steps", len(witness),
      "found in graph", sum(s is not None for s in steps))
for step in witness:
    print("   ", step[0], step[2])

# Functions with no confirmed call in or out would only form a ring of loose dots: leave them out.
linked = sorted({a for edge in edges for a in edge} | {s for s in steps if s is not None})
renumber = {old: new for new, old in enumerate(linked)}
print(f"drawn: {len(linked):,} functions with at least one call ({len(owner) - len(linked):,} isolated left out)")
owner = [owner[i] for i in linked]
edges = [(renumber[a], renumber[b]) for a, b in edges]
steps = [renumber.get(s) if s is not None else None for s in steps]
random.seed(7)  # DrL is randomised; a fixed seed keeps the drawing the same across runs
graph = igraph.Graph(n=len(owner), edges=edges, directed=False)
layout = np.array(graph.layout_drl().coords)
lo, hi = np.percentile(layout, [.5, 99.5], axis=0)
layout = np.clip(layout, lo, hi)

figure, ax = plt.subplots(figsize=(7.0, 5.6))
ax.add_collection(LineCollection(layout[np.array(edges)], colors="0.4", linewidths=.07, alpha=.35, zorder=1))
package = np.array([root != "" for root in owner])
ax.scatter(*layout[package].T, s=.35, c="0.45", lw=0, zorder=2, rasterized=True)
ax.scatter(*layout[~package].T, s=1.2, c="black", lw=0, zorder=3, rasterized=True)
vulnerable_root = query["package"].replace("-", "_").lower()
target = np.array([root.lower() == vulnerable_root for root in owner])
ax.scatter(*layout[target].T, s=.6, c="0.15", lw=0, zorder=2, rasterized=True)
found = [s for s in steps if s is not None]
if found:
    ax.plot(*layout[found].T, color="black", lw=1.1, zorder=5)
    ax.scatter(*layout[found[:1]].T, s=46, marker="s", facecolor="white", edgecolor="black", lw=1, zorder=6,
               label="entry point")
    ax.scatter(*layout[found[1:-1]].T, s=14, facecolor="white", edgecolor="black", lw=.8, zorder=6,
               label="witness path")
    ax.scatter(*layout[found[-1:]].T, s=90, marker="*", facecolor="black", edgecolor="white", lw=.6, zorder=7,
               label=f"vulnerable function ({query['cve_id']})")
ax.scatter([], [], s=6, c="black", label="application function")
ax.scatter([], [], s=6, c="0.45", label="package function")
ax.legend(loc="upper center", bbox_to_anchor=(.5, -.01), ncol=3, frameon=False, fontsize=8.5, markerscale=1.2)
ax.set_axis_off()
ax.set_aspect("equal")
out = HERE / "figures/dataset/g0-hairball.png"
figure.savefig(out, dpi=400, bbox_inches="tight", pad_inches=.02)
print("wrote", out)
plt.close(figure)

# The witness path for redrawing by hand: step, function, package, edge kind, position in the drawing.
with (HERE / "figures/dataset/g0-witness.csv").open("w", newline="", encoding="utf-8") as stream:
    writer = csv.writer(stream)
    writer.writerow(["step", "function", "package", "edge_kind", "x", "y"])
    for number, (step, node) in enumerate(zip(witness, steps), 1):
        x, y = layout[node] if node is not None else ("", "")
        writer.writerow([number, step[0], owner[node] if node is not None else "", step[2], x, y])

# Second figure: the same graph, with the region of the witness path enlarged on the right.
from matplotlib.patches import ConnectionPatch, Rectangle  # noqa: E402

KINDS = {"constructor": "constructor", "receiver": "receiver", "name": "name", "callback": "callback",
         "decorator": "decorator", "property": "property", "resolved": "resolved"}
PACKAGES = {"": "application", "python_multipart": "python-multipart"}


def short(name):
    parts = name.split(".")
    return ".".join(parts[-2:]) if len(parts) > 2 else name


figure = plt.figure(figsize=(7.2, 4.3))
ax = figure.add_axes([0.0, 0.25, 0.42, 0.75])
ax.add_collection(LineCollection(layout[np.array(edges)], colors="0.4", linewidths=.05, alpha=.3, zorder=1))
ax.scatter(*layout[package].T, s=.18, c="0.5", lw=0, zorder=2, rasterized=True)
ax.scatter(*layout[~package].T, s=.7, c="black", lw=0, zorder=3, rasterized=True)
ax.plot(*layout[found].T, color="black", lw=.9, zorder=5)
ax.scatter(*layout[found[:1]].T, s=26, marker="s", facecolor="white", edgecolor="black", lw=.8, zorder=6)
ax.scatter(*layout[found[1:-1]].T, s=9, facecolor="white", edgecolor="black", lw=.7, zorder=6)
ax.scatter(*layout[found[-1:]].T, s=60, marker="*", facecolor="black", edgecolor="white", lw=.5, zorder=7)
ax.set_aspect("equal")
ax.set_axis_off()
low, high = layout[found].min(axis=0), layout[found].max(axis=0)
pad = .06 * (layout.max(axis=0) - layout.min(axis=0))
low, high = low - pad, high + pad
ax.add_patch(Rectangle(low, *(high - low), fill=False, ec="black", lw=.8, zorder=8))

# The enlarged region is drawn as a graph: the witness path, functions it calls or is called by, and one
# more step out from some of them. Neighbours are sampled; their positions are schematic.
count = len(witness)
path = list(steps)
taken = set(path)
near = {}
for a, b in edges:
    near.setdefault(a, set()).add(b)
    near.setdefault(b, set()).add(a)
rng = np.random.default_rng(7)
t = np.arange(count)
place = [(.07 + .86 * i / (count - 1), .5 + .2 * np.sin(i * 1.1)) for i in t]
shown, links = list(path), []


def sample(node, k):
    choice = sorted(near.get(node, set()) - taken)
    picked = [int(v) for v in rng.choice(choice, size=min(k, len(choice)), replace=False)] if choice else []
    taken.update(picked)
    return picked


for i, node in enumerate(path):
    x, y = place[i]
    up = y > .5 or (abs(y - .5) < .05 and i % 2 == 0)
    first = sample(node, 4)
    for n, v in enumerate(first):
        angle = np.radians(35 + 110 * (n + .5) / max(len(first), 1) + rng.uniform(-8, 8))
        radius = .12 + .04 * (n % 2)
        p = (x + radius * np.cos(angle) * .75, y + (1 if up else -1) * radius * np.sin(angle))
        shown.append(v)
        place.append(p)
        links.append((i, len(shown) - 1))
        for w in sample(v, int(rng.integers(0, 3))):
            spread = angle + np.radians(rng.uniform(-25, 25))
            shown.append(w)
            place.append((p[0] + .07 * np.cos(spread) * .75, p[1] + (1 if up else -1) * .07 * np.sin(spread)))
            links.append((shown.index(v), len(shown) - 1))
place = np.clip(np.array(place), .03, .97)
where = {node: i for i, node in enumerate(shown)}
# Other calls among the drawn functions, besides the ones that placed them.
for a, b in edges:
    if a in where and b in where:
        pair = tuple(sorted((where[a], where[b])))
        if pair not in links and not (pair[0] < count and pair[1] == pair[0] + 1) \
                and np.hypot(*(place[pair[0]] - place[pair[1]])) < .15:
            links.append(pair)
sub = links

zoom = figure.add_axes([0.47, 0.25, 0.53, 0.73])
zoom.set_xlim(0, 1)
zoom.set_ylim(0, 1)
for side in zoom.spines.values():
    side.set_linewidth(.8)
zoom.set_xticks([])
zoom.set_yticks([])
context = sub
if context:
    zoom.add_collection(LineCollection(place[np.array(context)], colors="0.55", linewidths=.4, zorder=1))
neighbour = np.arange(count, len(shown))
in_app = np.array([owner[shown[j]] == "" for j in neighbour], dtype=bool)
zoom.scatter(*place[neighbour[~in_app]].T, s=9, c="0.6", lw=0, zorder=2)
zoom.scatter(*place[neighbour[in_app]].T, s=9, c="black", lw=0, zorder=2)
for i in range(count - 1):
    zoom.annotate("", xy=place[i + 1], xytext=place[i],
                  arrowprops=dict(arrowstyle="-|>", lw=.9, color="black", mutation_scale=7, shrinkA=7, shrinkB=7),
                  zorder=3)
for i in range(count):
    if i == count - 1:
        zoom.scatter(*place[i], s=230, marker="*", facecolor="black", edgecolor="black", zorder=4)
        zoom.text(place[i, 0], place[i, 1] - .075, f"$f_{{{i + 1}}}$", ha="center", va="top", fontsize=7.5)
        continue
    marker = "s" if i == 0 else "o"
    zoom.scatter(*place[i], s=190, marker=marker, facecolor="white", edgecolor="black", lw=.8, zorder=4)
    zoom.text(*place[i], f"$f_{{{i + 1}}}$", ha="center", va="center", fontsize=7, zorder=5)
for corner, target in ((high[1], (0, 1)), (low[1], (0, 0))):
    figure.add_artist(ConnectionPatch(xyA=(high[0], corner), coordsA=ax.transData, xyB=target,
                                      coordsB=zoom.transData, color="black", lw=.5, ls=(0, (3, 2))))
# Key: each function of the path, its package and the kind of call that reaches it.
rows = (count + 2) // 3
for i, step in enumerate(witness):
    column, row = divmod(i, rows)
    kind = "" if i == 0 else f", {KINDS.get(step[2], step[2])}"
    figure.text(.02 + .33 * column, .145 - .028 * row,
                f"$f_{{{i + 1}}}$  {short(step[0])}  ({PACKAGES.get(owner[steps[i]], owner[steps[i]])}{kind})",
                ha="left", va="center", fontsize=6.5)
handles = [ax.scatter([], [], s=26, marker="s", facecolor="white", edgecolor="black", lw=.8, label="entry point"),
           ax.scatter([], [], s=16, facecolor="white", edgecolor="black", lw=.8, label="function on witness path"),
           ax.scatter([], [], s=60, marker="*", facecolor="black", edgecolor="white",
                      label=f"vulnerable function ({query['cve_id']})"),
           ax.scatter([], [], s=6, c="black", label="application function"),
           ax.scatter([], [], s=6, c="0.5", label="package function")]
figure.legend(handles=handles, loc="center", bbox_to_anchor=(.5, .205), ncol=5, frameon=False, fontsize=7,
              handletextpad=.3, columnspacing=1.2)
out = HERE / "figures/dataset/g0-hairball-zoom.png"
figure.savefig(out, dpi=400, bbox_inches="tight", pad_inches=.02)
figure.savefig(out.with_suffix(".svg"), bbox_inches="tight", pad_inches=.02)
print("wrote", out)

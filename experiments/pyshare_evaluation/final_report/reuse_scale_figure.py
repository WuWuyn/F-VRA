"""Figure of data/reuse_scale.json (level 1): reuse as applications are added.

  python experiments/pyshare_evaluation/final_report/reuse_scale_figure.py
"""
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

HERE = Path(__file__).resolve().parent
OUT = HERE / "figures/reuse"
OUT.mkdir(parents=True, exist_ok=True)
plt.rcParams.update({"font.family": "Times New Roman", "mathtext.fontset": "stix", "font.size": 9})
one = json.loads((HERE / "data/reuse_scale.json").read_text(encoding="utf-8"))["level_one"]
n = list(range(1, one["applications"] + 1))

figure, (left, right) = plt.subplots(1, 2, figsize=(6.8, 2.4))
mean, low, high = zip(*one["reused_share_of_references"])
left.plot(n, [100 * v for v in mean], color="black", lw=1)
left.fill_between(n, [100 * v for v in low], [100 * v for v in high], color="0.8", lw=0)
left.set(xlabel="Applications analysed", ylabel="References served from the store (%)", ylim=(0, 100),
         xlim=(0, len(n)), title="(a) Reuse of release facts")
for x in (350,):
    left.axvline(x, color="0.5", lw=.6, ls="--")
    left.annotate(f"{100 * mean[x - 1]:.1f}%", (x, 100 * mean[x - 1]), xytext=(6, -12), textcoords="offset points")
left.annotate(f"{100 * mean[-1]:.1f}%", (len(n), 100 * mean[-1]), xytext=(-28, -12), textcoords="offset points")

for key, label, style in (("hours_alone", "each application alone", "--"), ("hours_shared", "shared store", "-")):
    mean, low, high = zip(*one[key])
    right.plot(n, mean, color="black", lw=1, ls=style, label=label)
    right.fill_between(n, low, high, color="0.85", lw=0)
right.set(xlabel="Applications analysed", ylabel="Fact extraction (hours)", xlim=(0, len(n)), ylim=(0, None),
          title="(b) Cumulative extraction time")
right.legend(frameon=False, loc="upper left")
for axis in (left, right):
    axis.spines[["top", "right"]].set_visible(False)
figure.tight_layout()
figure.savefig(OUT / "reuse-scale.png", dpi=300, bbox_inches="tight", pad_inches=.03)
print("wrote", OUT / "reuse-scale.png")

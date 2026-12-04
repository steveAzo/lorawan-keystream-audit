"""Figures 4, 7 and B.1 in the style of the supervisor's revised figures (Blue revision, 2026-12-02).

Same data and rules as make_figs.fig_trace / fig_airtime (numbers unchanged); only the style differs.
Writes draft/figs/{fig_trace,fig_airtime,fig_observability}.{pdf,svg,png}; PNG at 600 dpi, SVG with glyph outlines.
Run from the repository root: python paper_tools/figs_blue.py [trace|airtime|observability ...]
"""
import os, sys
import numpy as np, pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.dates as mdates

OUT = "draft/figs"
NAVY, BODY, SLATE, GREY = "#16364C", "#283746", "#56758B", "#8299A9"
BLUE, ORANGE, GREEN = "#1764A0", "#D17A21", "#22856E"
plt.rcParams.update({
    "font.family": "DejaVu Sans", "mathtext.fontset": "dejavusans", "font.size": 10.5,
    "axes.labelsize": 11, "xtick.labelsize": 10, "ytick.labelsize": 10, "legend.fontsize": 10,
    "axes.edgecolor": BODY, "axes.labelcolor": "black", "xtick.color": BODY, "ytick.color": BODY,
    "axes.linewidth": 0.9, "axes.spines.top": False, "axes.spines.right": False,
    "axes.grid": True, "grid.color": "#E7EAEE", "grid.linewidth": 0.8, "axes.axisbelow": True,
    "lines.linewidth": 2.0, "legend.frameon": False, "pdf.fonttype": 42, "svg.fonttype": "path",
    "savefig.bbox": "tight", "savefig.pad_inches": 0.05})
WIDTH = 6.5


def save(fig, name):
    for ext in ("pdf", "svg"):
        fig.savefig(f"{OUT}/{name}.{ext}")
    fig.savefig(f"{OUT}/{name}.png", dpi=600)
    plt.close(fig); print("wrote", name)


def trace():
    T = pd.read_csv("results/fig_counter_trace.csv")
    n_all = len(T); T = T[pd.to_datetime(T.t, unit="s") >= pd.Timestamp("2020-04-25")].reset_index(drop=True)   # the 2020 block
    t = pd.to_datetime(T.t, unit="s"); f = T.fcnt.to_numpy()
    fig, ax = plt.subplots(figsize=(WIDTH, 3.3))
    nc = ~T.confirmed.to_numpy()
    d = np.diff(f); nxt = np.r_[d[1:], -1]
    reset = (d < -64) & ~((f[:-1] >= 65536 - 1024) & (f[1:] < 1024)) & (nxt >= 0) & (nxt <= 64)   # rule of Section 3.6
    for i in np.flatnonzero(reset):
        ax.axvline(t.iloc[i + 1], color=BLUE, lw=1.4, ls=(0, (4, 2.5)), zorder=1)
    ax.scatter(t[nc], f[nc], s=9, color=GREY, lw=0, label="Frame", zorder=2)
    ax.scatter(t[~nc], f[~nc], s=16, color=ORANGE, marker="D", lw=0, label="Frame in an evidence-positive triple", zorder=3)
    ax.plot([], [], color=BLUE, lw=1.4, ls=(0, (4, 2.5)), label="Counted counter reset")
    ax.set_ylabel("Frame counter (FCnt)"); ax.set_xlabel("Date (2020 capture block)")
    ax.legend(loc="lower left", bbox_to_anchor=(0, 1.0), ncol=3, fontsize=9.5, handletextpad=0.3, columnspacing=1.2,
              markerscale=1.4)
    ax.set_ylim(bottom=-0.03 * f.max(), top=f.max() * 1.05)
    ax.xaxis.set_major_locator(mdates.MonthLocator()); ax.xaxis.set_major_formatter(mdates.DateFormatter("1 %b"))
    save(fig, "fig_trace")
    with open("results/fig_trace_block.txt", "w", encoding="utf-8") as fh:
        fh.write(f"trace address (results/fig_counter_trace.csv): frames {n_all}; in the 2020 block {len(T)}, of which in confirmed triples "
                 f"{int(T.confirmed.sum())}; before it {n_all - len(T)}; counted resets inside the 2020 block {int(reset.sum())}\n")


def airtime():
    D = pd.read_csv("results/e18_devices.csv"); D = D[D.resets > 0]
    fig, ax = plt.subplots(figsize=(WIDTH, 3.6)); rng = np.random.default_rng(0)
    cols = (("rejoin_up_share", "Join on every\nreboot: request\nonly (uplink)", BLUE, "o"),
            ("rejoin_share", "Join on every\nreboot: request\nand accept", BLUE, "o"),
            ("epoch2_cost", "2-byte epoch\nin every frame", ORANGE, "s"),
            ("iv8_share", "8-byte random\nIV in every frame", ORANGE, "s"))
    for i, (c, lab, col, mk) in enumerate(cols):
        v = 100 * D[c].to_numpy(); xs = i + rng.uniform(-0.2, 0.2, len(v))
        ax.scatter(xs, v, s=11, color=col, alpha=0.5, lw=0, marker=mk, zorder=2)
        med = np.median(v); ax.plot([i - 0.3, i + 0.3], [med, med], color=NAVY, lw=2.4, zorder=3)
        ax.text(i + 0.33, med, f"{med:.2f}%", va="center", fontsize=10, color=NAVY, fontweight="bold")
    ax.set_yscale("log"); ax.set_xticks(range(len(cols))); ax.set_xticklabels([l for _, l, _, _ in cols], fontsize=9.5)
    ax.set_xlim(-0.5, len(cols) - 0.15)
    ax.set_ylabel("Added airtime (% of the\naddress's uplink airtime)"); ax.grid(axis="x", visible=False)
    save(fig, "fig_airtime")


def observability():
    q = np.linspace(0, 1, 401)
    fig, ax = plt.subplots(figsize=(WIDTH, 3.4))
    for r, col, ls in ((2, ORANGE, "--"), (3, BLUE, "-"), (5, GREEN, "-.")):
        p = 1 - (1 - q) ** r - r * q * (1 - q) ** (r - 1)       # Eq. (9)
        ax.plot(q, p, color=col, ls=ls, label=f"{r} transmissions")
    ax.set_xlim(0, 1); ax.set_ylim(0, 1.02)
    ax.set_xlabel("Per-transmission capture probability, q")
    ax.set_ylabel("Probability of observing\nat least two transmissions")
    ax.legend(loc="lower right")
    save(fig, "fig_observability")


if __name__ == "__main__":
    for w in sys.argv[1:] or ["trace", "airtime", "observability"]:
        globals()[w]()

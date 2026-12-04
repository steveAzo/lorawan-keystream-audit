"""Fig. 1, redrawn to match the style of the revised figures (Blue revision, 2026-12-02).

Writes draft/figs/fig_encryption.{pdf,svg} (vector) and fig_encryption.png (600 dpi) for the Word copy.
Run: python paper_tools/fig_encryption_v2.py
"""
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch, Circle

OUT = os.path.join(os.path.dirname(__file__), "..", "draft", "figs")
plt.rcParams.update({"font.family": "DejaVu Sans", "mathtext.fontset": "dejavusans",
                     "svg.fonttype": "none", "pdf.fonttype": 42})

NAVY, BODY, ARROW = "#16364C", "#283746", "#56758B"
SLATE = ("#F3F7FA", "#56758B")
BLUE = ("#E4F0FA", "#1764A0")
GREEN = ("#E6F3ED", "#22856E")
ORANGE = ("#FFF4E4", "#D17A21")
WHITE = ("#FFFFFF", "#56758B")
LW = 1.6

fig = plt.figure(figsize=(7.2, 4.2))
ax = fig.add_axes([0, 0, 1, 1]); ax.set_xlim(0, 144); ax.set_ylim(0, 84); ax.axis("off")


def box(x, y, w, h, title=None, body=None, col=SLATE, r=1.2, tsize=9.2, bsize=8.2, tcol=NAVY, gap=2.6):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle=f"round,pad=0,rounding_size={r}",
                                fc=col[0], ec=col[1], lw=LW, zorder=2))
    cx, cy = x + w / 2, y + h / 2
    if title and body:
        ax.text(cx, cy + gap, title, ha="center", va="center", fontsize=tsize, fontweight="bold", color=tcol, zorder=3)
        ax.text(cx, cy - gap, body, ha="center", va="center", fontsize=bsize, color=BODY, zorder=3, linespacing=1.35)
    elif title:
        ax.text(cx, cy, title, ha="center", va="center", fontsize=tsize, fontweight="bold", color=tcol, zorder=3)


def arrow(p, q, col=ARROW, lw=LW, ls="-", ms=11):
    ax.add_patch(FancyArrowPatch(p, q, arrowstyle="-|>", mutation_scale=ms, lw=lw, color=col,
                                 linestyle=ls, shrinkA=0, shrinkB=0, zorder=1))


# ---- top: the uplink frame -------------------------------------------------------------------
ax.text(2, 80.5, "LoRaWAN 1.0.x data uplink", ha="left", va="center", fontsize=10, fontweight="bold", color=NAVY)
fields = [("MHDR", "1 B", 12, SLATE), ("DevAddr", "4 B", 18, GREEN), ("FCtrl", "1 B", 12, SLATE),
          ("FCnt", "2 B", 13, GREEN), ("FOpts", "0–15 B", 15, SLATE), ("FPort", "1 B", 12, SLATE),
          ("FRMPayload (encrypted)", "$n$ B", 44, BLUE), ("MIC", "4 B", 14, ORANGE)]
x0, y0, h = 2, 55, 10.5
x = x0
centers = {}
for name, size, w, col in fields:
    ax.add_patch(FancyBboxPatch((x, y0), w, h, boxstyle="square,pad=0", fc=col[0], ec=col[1], lw=LW, zorder=2))
    ax.text(x + w / 2, y0 + h / 2 + 2.1, name, ha="center", va="center", fontsize=8.8, fontweight="bold", color=NAVY, zorder=3)
    ax.text(x + w / 2, y0 + h / 2 - 2.5, size, ha="center", va="center", fontsize=8, color=BODY, zorder=3)
    centers[name] = x + w / 2
    x += w
mic_end = x0 + sum(f[2] for f in fields[:-1])
by = 67.5   # MIC coverage bracket
ax.plot([x0, x0, mic_end, mic_end], [by, by + 1.6, by + 1.6, by], color=ORANGE[1], lw=LW, solid_capstyle="butt")
ax.text((x0 + mic_end) / 2, by + 4.2, "covered by the MIC: AES-CMAC with the network session key over $B_0$ and these bytes",
        ha="center", va="center", fontsize=8.2, color="#A85E14")

# ---- bottom: keystream generation and reuse --------------------------------------------------
yt, ym, yb = 40, 26, 11      # row centres: P1 row, key row, P2 row
bh = 10
xo = 78                      # x of the two XOR nodes and of the keystream box centre
box(2, ym - 7.5, 37, 15, "Counter block $\\mathbf{A_i}$",
    "0x01 | 0x00×4 | direction |\nDevAddr | FCnt (32 bit) | 0x00 | $i$", col=GREEN, bsize=7.6, gap=3.6)
box(44, ym - bh / 2, 18, bh, "AES-128", "session key $K$")
box(67, ym - bh / 2, 22, bh, "Keystream $\\mathbf{S_i}$", "block $i$", col=BLUE, tcol=BLUE[1])
for yy in (yt, yb):
    ax.add_patch(Circle((xo, yy), 2.8, fc="white", ec=NAVY, lw=LW, zorder=3))
    ax.text(xo, yy - 0.1, "$\\oplus$", ha="center", va="center", fontsize=15, color=NAVY, zorder=4)
box(46, yt - bh / 2, 21, bh, "Plaintext $\\mathbf{P_1}$", col=WHITE)
box(46, yb - bh / 2, 21, bh, "Plaintext $\\mathbf{P_2}$", col=WHITE)
box(87, yt - bh / 2, 22, bh, "Ciphertext $\\mathbf{C_1}$", col=WHITE)
box(87, yb - bh / 2, 22, bh, "Ciphertext $\\mathbf{C_2}$", col=WHITE)
box(114, 4, 28, 42, col=GREEN)
ax.text(128, 37, "$C_1 \\oplus C_2$\n$= P_1 \\oplus P_2$", ha="center", va="center", fontsize=10.5,
        linespacing=1.5, color=GREEN[1], zorder=3)
ax.text(128, 19.5, "The keystream cancels.\nWhere the plaintexts\nagree, few bits differ\nand the pair is related.\nUnder independent\nkeystreams about half\nthe bits differ.",
        ha="center", va="center", fontsize=7.8, color=BODY, zorder=3, linespacing=1.35)

arrow((39, ym), (44, ym)); arrow((62, ym), (67, ym))
arrow((xo, ym + bh / 2), (xo, yt - 2.8), col=BLUE[1], lw=2.2)
arrow((xo, ym - bh / 2), (xo, yb + 2.8), col=BLUE[1], lw=2.2)
arrow((67, yt), (xo - 2.8, yt)); arrow((67, yb), (xo - 2.8, yb))
arrow((xo + 2.8, yt), (87, yt)); arrow((xo + 2.8, yb), (87, yb))
arrow((109, yt), (114, yt)); arrow((109, yb), (114, yb))
arrow((centers["DevAddr"], y0), (14, ym + 7.5), col=GREEN[1], lw=1.4, ls=(0, (4, 2.5)))
arrow((centers["FCnt"], y0), (32, ym + 7.5), col=GREEN[1], lw=1.4, ls=(0, (4, 2.5)))

ax.text(90.5, ym, "one keystream,\nused twice:\nsame $K$, DevAddr\nand FCnt", ha="left", va="center",
        fontsize=7.8, color=BLUE[1], linespacing=1.3)
ax.text(2.5, 8, "$S_i$ depends only on $K$, the direction,\nDevAddr, the 32-bit counter and $i$;\nnot on the payload or its length.",
        ha="left", va="center", fontsize=7.8, color=BODY, linespacing=1.35)

fig.savefig(os.path.join(OUT, "fig_encryption.pdf"))
with plt.rc_context({"svg.fonttype": "path"}):   # glyphs as outlines: the SVG renders without DejaVu Sans installed
    fig.savefig(os.path.join(OUT, "fig_encryption.svg"))
fig.savefig(os.path.join(OUT, "fig_encryption.png"), dpi=600)
print("wrote fig_encryption.pdf/.svg/.png")

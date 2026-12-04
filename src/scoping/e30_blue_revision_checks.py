"""Checks requested by the supervisor's revision (Blue revision, 2026-12-02).

1. Retention of related-evidence LoED addresses when the study-level Bonferroni denominator includes the
   identical comparisons (6,501,641 non-identical + 152,343 identical = 6,653,984 eligible pairs).
2. The flagged triples with FRMPayload that are neither examined nor unresolved (the 13 in the Fig. 2 caption).

Input: results/e27_triples.parquet (local; holds addresses, never published). Output: results/e30_blue_revision_checks.txt
"""
import os
import numpy as np
import pandas as pd

ROOT = os.path.join(os.path.dirname(__file__), "..", "..")
d = pd.read_parquet(os.path.join(ROOT, "results", "e27_triples.parquet"))
out = []
NONID, IDENT = 6501641, 152343
ALL = NONID + IDENT
out.append(f"eligible pairs >= 600 s, equal length: {ALL} = {NONID} non-identical + {IDENT} identical (results/e21, fig_data.txt)")
rel_addr = set(d.loc[d.rel, "addr"])
out.append(f"addresses with related evidence at tau = 1e-6: {len(rel_addr)}")
best = d[d.rel].groupby("addr")["minlp"].min()     # log10 of the smallest pair p-value per address
for fw in (0.05, 1e-6):
    for den, lab in ((NONID, "non-identical"), (ALL, "all eligible")):
        cut = fw / den
        k = int((best < np.log10(cut)).sum())
        out.append(f"family-wise {fw:g}, denominator {lab} ({den}): tau = {cut:.4e}; addresses retained {k} of {len(best)}")

has_pay = d  # e27_triples holds the 190,847 flagged triples with FRMPayload
rest = d[~d.examined & ~d.unresolved]
out.append("")
out.append(f"flagged triples with FRMPayload: {len(d)}; examined {int(d.examined.sum())}; unresolved {int(d.unresolved.sum())}; neither {len(rest)}")
out.append(f"  neither: with unequal-length frames only ('unequal' > 0): {int((rest.unequal > 0).sum())}; "
           f"tested pairs m == 0: {int((rest.m == 0).sum())}; any identical pair: {int(rest.anyident.sum())}; "
           f"addresses: {rest.addr.nunique()}; confirmed among them: {int(rest.confirmed.sum())}")
out.append(f"  frames per such triple: {sorted(rest.frames.tolist())}")
out.append(f"  max identical gap (h) where present: {sorted(np.round(rest.maxident.dropna() / 3600, 2).tolist())}")
txt = "\n".join(out)
print(txt)
open(os.path.join(ROOT, "results", "e30_blue_revision_checks.txt"), "w", encoding="utf-8").write(txt + "\n")

"""Consistency check of paper/aegis_fl_paper.tex: cite keys, refs/labels, figures, unresolved placeholders."""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
P = os.path.join(ROOT, "paper")
s = open(os.path.join(P, "aegis_fl_paper.tex"), encoding="utf-8").read()
cites = {c.strip() for m in re.findall(r"\\cite\{([^}]*)\}", s) for c in m.split(",")}
bibs = set(re.findall(r"\\bibitem\{([^}]*)\}", s))
print("cited but no bibitem:", sorted(cites - bibs))
print("bibitem never cited:", sorted(bibs - cites))
labs = set(re.findall(r"\\label\{([^}]*)\}", s))
refs = set(re.findall(r"\\ref\{([^}]*)\}", s))
print("refs without label:", sorted(refs - labs))
figs = set(re.findall(r"\\figimg\{([^}]*)\}", s))
print("missing figures:", [f for f in figs if not os.path.exists(os.path.join(P, "figures", f + ".pdf"))
                           and not os.path.exists(os.path.join(P, "figures", f + ".png"))])
tabs = set(re.findall(r"\\input\{([^}]*)\}", s))
print("missing tables:", [t for t in tabs if not os.path.exists(os.path.join(P, t + ".tex"))])
print("unresolved @@:", s.count("@@"))
for k in ("novel", "first ", "state of the art", "state-of-the-art"):
    print(repr(k), [m.start() for m in re.finditer(k, s, flags=re.I)][:5])

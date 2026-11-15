"""paper/aegis_fl_paper_single.tex: the paper with every \\input{tables/...} replaced by the table's text (paste-into-Overleaf version)."""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
P = os.path.join(ROOT, "paper")
t = open(os.path.join(P, "aegis_fl_paper.tex"), encoding="utf-8").read()
pat = re.compile(r"\\input\{(tables/[^}]*)\}")


def rep(m):
    return open(os.path.join(P, m.group(1) + ".tex"), encoding="utf-8").read()


t2 = pat.sub(rep, t)
open(os.path.join(P, "aegis_fl_paper_single.tex"), "w", encoding="utf-8", newline="\n").write(t2)
print(len(t2), "chars;", "inputs left:", len(pat.findall(t2)), "; tables:", t2.count("\\begin{table"))

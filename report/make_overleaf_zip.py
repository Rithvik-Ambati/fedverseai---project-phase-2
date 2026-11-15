"""dist/aegis_fl_paper_overleaf.zip : upload this to Overleaf and compile aegis_fl_paper.tex (pdfLaTeX, twice).
Contains the rendered .tex, the tables it \input's and the PNG figures it uses -- nothing else."""
import os
import re
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
P = os.path.join(ROOT, "paper")
tex = open(os.path.join(P, "aegis_fl_paper.tex"), encoding="utf-8").read()
tabs = sorted(set(re.findall(r"\input\{(tables/[^}]*)\}", tex)))
figs = sorted(set(re.findall(r"\figimg\{([^}]*)\}", tex)))
out = os.path.join(ROOT, "dist", "aegis_fl_paper_overleaf.zip")
os.makedirs(os.path.dirname(out), exist_ok=True)
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    z.write(os.path.join(P, "aegis_fl_paper.tex"), "aegis_fl_paper.tex")
    for t in tabs:
        z.write(os.path.join(P, t + ".tex"), t + ".tex")
    for f in figs:
        z.write(os.path.join(P, "figures", f + ".png"), f"figures/{f}.png")
print(len(tabs), "tables,", len(figs), "figures ->", out, round(os.path.getsize(out) / 1e6, 1), "MB")

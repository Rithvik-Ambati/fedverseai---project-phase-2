"""Idempotent layout fix for every paper/tables/*.tex (run after the table builders).

- integers printed as 8.000000 -> 8; NaN -> --
- tables with >= 7 columns become two-column-wide table* floats; all tabulars are scaled down (never up) to the available width
  with adjustbox so nothing overflows or overlaps its neighbour
"""
import glob
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
T = os.path.join(ROOT, "paper", "tables")

for f in sorted(glob.glob(os.path.join(T, "*.tex"))):
    s = open(f, encoding="utf-8").read()
    # undo an earlier pass
    s = re.sub(r"\\begin\{adjustbox\}\{[^}]*\}\n", "", s)
    s = s.replace("\\end{adjustbox}\n", "")
    s = s.replace("\\begin{table*}[!t]", "\\begin{table}[t]").replace("\\begin{table*}[t]", "\\begin{table}[t]").replace("\\end{table*}", "\\end{table}")
    s = s.replace("\\tiny\n", "\\scriptsize\n")
    # number formatting
    s = re.sub(r"(?<![\d.])(-?\d+)\.0{6}(?![\d])", r"\1", s)
    s = re.sub(r"\bNaN\b", "--", s)
    m = re.search(r"\\begin\{tabular\}\{([^}]*)\}", s)
    ncol = len(re.findall(r"[lrcp]", m.group(1))) if m else 0
    nrow = s.count("\\\\") - 1
    wide = ncol >= 7
    if wide:
        s = s.replace("\\begin{table}[t]", "\\begin{table*}[!t]").replace("\\end{table}", "\\end{table*}")
        if nrow > 45:
            s = s.replace("\\scriptsize\n", "\\tiny\n", 1)
    width = "\\textwidth" if wide else "\\columnwidth"
    s = s.replace("\\begin{tabular}", f"\\begin{{adjustbox}}{{max width={width}}}\n\\begin{{tabular}}", 1)
    s = s.replace("\\end{tabular}", "\\end{tabular}\n\\end{adjustbox}", 1)
    open(f, "w", encoding="utf-8", newline="\n").write(s)
    print(os.path.basename(f), "cols", ncol, "rows", nrow, "table*" if wide else "table")

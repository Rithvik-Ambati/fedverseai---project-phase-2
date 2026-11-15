"""Rebuild everything that depends on results/aegis2: tables, figures, rendered paper, consistency check, Overleaf zip."""
import os
import subprocess
import sys

R = os.path.dirname(os.path.abspath(__file__))
for s in ("build_aegis2_tables.py", "postprocess_tables.py", "make_aegis2_figures.py", "render_paper.py", "check_paper.py", "make_overleaf_zip.py", "make_single_tex.py"):
    print("==", s)
    subprocess.run([sys.executable, "-W", "ignore", os.path.join(R, s)], check=False)

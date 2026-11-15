"""Render paper/aegis_fl_paper.tex from paper/parts/*.tex.in.

Every number in the prose is pulled from results/aegis/*.csv (or chosen_weights.json) through an expression written as
@@V("e1_poisoning","det_ban",scenario="flip100",system="Aegis-FL")@@   -- no result number is typed by hand.

  V   mean of a metric         (fmt= ".2f" default)         PM  mean+/-sd        N  number of distinct seeds
  CNT number of rows           J   value from chosen_weights.json, e.g. J("V4_coord","params","bias")
  SUB mean difference A-B      P   paired Wilcoxon p between two systems (same seeds)
"""
import glob
import json
import os
import re

import numpy as np
import pandas as pd
from scipy.stats import wilcoxon

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
R = os.path.join(ROOT, "results", "aegis")
_cache = {}


R2 = os.path.join(ROOT, "results", "aegis2")


def _df(name):
    """name 'e1_poisoning' -> results/aegis/;  name '2:e11_adaptive_dp' -> results/aegis2/ (Phase 2)."""
    if name not in _cache:
        d, n = (R2, name[2:]) if name.startswith("2:") else (R, name)
        _cache[name] = pd.read_csv(os.path.join(d, n + ".csv"))
    return _cache[name]


def _sel(name, **f):
    d = _df(name)
    for k, v in f.items():
        d = d[d[k] == v]
    return d


def V(name, metric, fmt=".2f", scale=1.0, **f):
    x = _sel(name, **f)[metric].dropna()
    if len(x) == 0:
        raise ValueError(f"no data for {name} {metric} {f}")
    return format(float(x.mean()) * scale, fmt)


def PM(name, metric, fmt=".2f", scale=1.0, **f):
    x = _sel(name, **f)[metric].dropna() * scale
    return f"{x.mean():{fmt}}$\\pm${x.std(ddof=1) if len(x) > 1 else 0:{fmt}}"


def N(name, **f):
    return str(_sel(name, **f).seed.nunique())


def CNT(name, **f):
    return str(len(_sel(name, **f)))


def SUB(name, metric, a, b, key="system", fmt=".2f", **f):
    d = _sel(name, **f)
    return format(float(d[d[key] == a][metric].mean() - d[d[key] == b][metric].mean()), fmt)


def P(name, metric, a, b, key="system", **f):
    d = _sel(name, **f)
    x = d[d[key] == a].set_index("seed")[metric].astype(float)
    y = d[d[key] == b].set_index("seed")[metric].astype(float)
    i = x.index.intersection(y.index)
    diff = (x.loc[i] - y.loc[i]).dropna()
    if len(diff) < 5 or not (diff != 0).any():
        return "1.00"
    p = float(wilcoxon(diff).pvalue)
    return "<0.001" if p < 0.001 else f"{p:.3f}"


def PQ(*a, **k):
    """paired p-value rendered as math: $p<0.001$ or $p=0.184$"""
    x = P(*a, **k)
    return f"${'p' + x if x.startswith('<') else 'p=' + x}$"


def J(*path):
    d = json.load(open(os.path.join(R, "chosen_weights.json")))
    if path and path[0] == "2":
        d, path = json.load(open(os.path.join(R2, "chosen_weights2.json"))), path[1:]
    for k in path:
        d = d[k]
    return d if isinstance(d, str) else (f"{d:g}" if isinstance(d, (int, float)) else str(d))


def F(key, fmt=",.0f"):
    v = json.load(open(os.path.join(R, "facts.json")))[key]
    return format(v, fmt) if isinstance(v, (int, float)) and not isinstance(v, bool) else str(v)


def _seeds(name):
    try:
        d = _df(name)
        return d.seed.nunique() if "seed" in d.columns else len(d)
    except FileNotFoundError:
        return 0


def _conditional(src):
    """%%IF <csv> <min seeds> ... [%%ELSE ...] %%END : keep the first block only if the CSV exists with enough seeds."""
    pat = re.compile(r"%%IF (\S+) (\d+)\n(.*?)(?:%%ELSE\n(.*?))?%%END\n", re.S)

    def f(m):
        ok = _seeds(m.group(1)) >= int(m.group(2))
        return m.group(3) if ok else (m.group(4) or "")
    return pat.sub(f, src)


def render():
    parts = sorted(glob.glob(os.path.join(ROOT, "paper", "parts", "*.tex.in")))
    src = "\n".join(open(p, encoding="utf-8").read() for p in parts)
    bib = open(os.path.join(ROOT, "Claude outputs", "amrita_paper.tex"), encoding="utf-8").read()
    bib = bib[bib.index(r"\bibitem"):bib.index(r"\end{thebibliography}")]
    cited = {c.strip() for m in re.findall(r"\\cite\{([^}]*)\}", src) for c in m.split(",")}
    items = [b for b in re.split(r"(?=\\bibitem\{)", bib) if b.strip()]
    bib = "".join(b for b in items if re.match(r"\\bibitem\{([^}]*)\}", b).group(1) in cited)
    src = src.replace("@@BIBLIO@@", bib)
    src = _conditional(src)
    env = dict(V=V, PM=PM, N=N, CNT=CNT, SUB=SUB, P=P, PQ=PQ, J=J, F=F)

    def sub(m):
        return str(eval(m.group(1), {"__builtins__": {}}, env))
    out = re.sub(r"@@(.+?)@@", sub, src, flags=re.S)
    with open(os.path.join(ROOT, "paper", "aegis_fl_paper.tex"), "w", encoding="utf-8") as fh:
        fh.write(out)
    print("rendered", len(out), "chars from", len(parts), "parts")


if __name__ == "__main__":
    render()

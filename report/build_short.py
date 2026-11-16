"""Build the SHORT (6-7 page) paper next to the long one.  Nothing here touches paper/aegis_fl_paper*.tex.

  python report/build_short.py

writes  paper/short/aegis_fl_short.tex          (\\input tables, figures/ PNGs)
        paper/short/aegis_fl_short_single.tex   (tables inlined: paste into Overleaf)
        paper/short/tables/*.tex, paper/short/figures/*.png
Every number is read from results/aegis*/ through the same helpers as the long paper (render_paper.py).
"""
import glob
import json
import os
import re
import shutil
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import render_paper as rp  # noqa: E402

ROOT = rp.ROOT
S = os.path.join(ROOT, "paper", "short")
TAB = os.path.join(S, "tables")
FIG = os.path.join(S, "figures")
for d in (TAB, FIG):
    os.makedirs(d, exist_ok=True)

BLUE, GREY, ORANGE, TEAL, RED = "#2c5f9e", "#8a8f98", "#e07b00", "#2a9d8f", "#c0392b"
plt.rcParams.update({"font.size": 7, "axes.titlesize": 7.5, "axes.labelsize": 7, "legend.fontsize": 6.2, "xtick.labelsize": 6.3,
                     "ytick.labelsize": 6.3, "axes.spines.top": False, "axes.spines.right": False, "figure.dpi": 200})


def mean(name, metric, **f):
    return float(rp._sel(name, **f)[metric].dropna().mean())


def esc(s):
    return str(s).replace("_", "\\_").replace("%", "\\%")


def wrap_table(body_rows, header, colfmt, caption, label, env="table"):
    lines = [" & ".join(header) + " \\\\", "\\midrule"] + [" & ".join(r) + " \\\\" for r in body_rows]
    star = "*" if env == "table*" else ""
    width = "\\textwidth" if star else "\\columnwidth"
    return ("\\begin{" + env + "}[" + ("!t" if star else "t") + "]\n\\centering\n\\scriptsize\n\\caption{" + caption + "}\n\\label{" + label + "}\n"
            "\\begin{adjustbox}{max width=" + width + "}\n\\begin{tabular}{" + colfmt + "}\n\\toprule\n" + "\n".join(lines) +
            "\n\\bottomrule\n\\end{tabular}\n\\end{adjustbox}\n\\end{" + env + "}\n")


def write(name, s):
    open(os.path.join(TAB, name + ".tex"), "w", encoding="utf-8", newline="\n").write(s)


# ------------------------------------------------------------------ tables
def tables():
    # S1: main detection results (E1)
    rows = []
    for sc, lab in [("flip100", "flip100"), ("flip50", "flip50"), ("flip25", "flip25"), ("signflip1", "sign-flip"), ("replace", "replace")]:
        o = dict(scenario=sc, system="Original")
        a = dict(scenario=sc, system="Aegis-FL")
        rows.append([esc(lab), rp.V("e1_poisoning", "det_ban", ".2f", **o), rp.V("e1_poisoning", "det_ban", ".2f", **a),
                     rp.V("e1_poisoning", "det_flag", ".2f", **a), rp.P("e1_poisoning", "det_ban", "Aegis-FL", "Original", scenario=sc),
                     rp.V("e1_poisoning", "attack_rounds_in_agg", ".1f", **o) + " / " + rp.V("e1_poisoning", "attack_rounds_in_agg", ".1f", **a)])
    rows.append(["honest (FP flag)", "--", "--", rp.V("e1_poisoning", "fp_flag_rate", ".3f", scenario="honest", system="Aegis-FL"), "--", "--"])
    write("s_main", wrap_table(rows, ["scenario", "ban Orig.", "ban Aegis", "flag Aegis", "$p$ (ban)", "poison rnds O/A"], "lrrrrr",
                               "Main detection results (E1): 8 hospitals, 20 paired seeds; ban/flag = fraction of attackers banned/flagged; poison rnds = attacker rounds reaching the aggregate (Original / Aegis-FL).", "tab:main"))

    # S2: audit efficiency (E3), pooled over five attack scenarios, 16 hospitals
    df = rp._df("e3_audit_budget")
    att = df[df.scenario.isin(["flip50", "flip25", "sleeper", "mimic_dyn", "flip100"])]
    ben = df[df.scenario.isin(["honest", "shift"])]
    keep = [("fixed 10% (verify all audited)", "uniform 10\\%"), ("Aegis-FL adaptive, budget 10%", "Aegis-FL 10\\%"),
            ("fixed 25% (verify all audited)", "uniform 25\\%"), ("Aegis-FL adaptive, budget 25%", "Aegis-FL 25\\%"),
            ("fixed 50% (verify all audited)", "uniform 50\\%"), ("fixed 100% (verify all audited)", "uniform 100\\%")]
    rows = []
    for s, lab in keep:
        g, b = att[att.system == s], ben[ben.system == s]
        rows.append([lab, f"{g.det_ban.mean():.2f}", f"{g.audits_per_round.mean():.2f}", f"{g.honest_exposure.mean():.3f}", f"{b.fp_ban.mean():.3f}"])
    write("s_audit", wrap_table(rows, ["policy", "ban", "audits/rnd", "honest exposure", "FP ban"], "lrrrr",
                                "Audit efficiency (E3): 16 hospitals, pooled over flip100/50/25, sleeper and mimic\\_dyn; FP ban on honest and benign-shift runs.", "tab:audit"))

    # S3: visibility
    vis = ("\\begin{table}[t]\n\\centering\\scriptsize\n\\caption{What each party observes: Phase-1 plaintext monitor (P1) versus secret-shared monitor (P2).}\\label{tab:vis}\n"
           "\\begin{tabular}{p{1.25cm}p{2.9cm}p{3.6cm}}\n\\toprule\nparty & P1 & P2\\\\\n\\midrule\n"
           "server & aggregate only & aggregate only\\\\\n"
           "auditor & 5 scalars and a 32-d sketch per hospital & crowd means/variances, one score per hospital, proofs\\\\\n"
           "validator & -- & one random share per value\\\\\n"
           "ledger & commitments, policy, strikes & same, plus proof hashes\\\\\n\\bottomrule\n\\end{tabular}\n\\end{table}\n")
    write("s_vis", vis)



def tables2():
    sysn = [("FedAvg", "FedAvg"), ("Krum", "Krum"), ("Multi-Krum", "Multi-Krum"), ("Coord. median", "coord. median"), ("Trimmed mean", "trimmed mean"),
            ("FLTrust (needs root set)", "FLTrust$^\dagger$"), ("Original (SecAgg+DP+ledger)", "Original platform"), ("Aegis-FL", "Aegis-FL")]
    rows = []
    for k, lab in sysn:
        rows.append([lab, rp.V("e7_baselines", "acc", ".3f", system=k, scenario="honest"), rp.V("e7_baselines", "acc", ".3f", system=k, scenario="flip100"),
                     rp.V("e7_baselines", "acc", ".3f", system=k, scenario="replace"), rp.V("e7_baselines", "asr", ".2f", system=k, scenario="backdoor")])
    write("s_base", wrap_table(rows, ["method", "acc honest", "acc flip100", "acc replace", "backdoor ASR"], "lrrrr",
        "Baselines (E7), 8 hospitals. Krum, median, trimmed mean and FLTrust$^\dagger$ need individual updates and do not run under secure aggregation or DP; FLTrust also needs a clean root set. Higher accuracy and lower ASR are better.", "tab:base"))
    lad = [("A0 original platform", "A0 original"), ("A1 Phase-1 Aegis-FL", "A1 Aegis-FL (Phase 1)"), ("A2 + trigger feature", "A2 + trigger feature"),
           ("A3 + early intervention", "A3 + early intervention"), ("A4 + adaptive DP", "A4 + adaptive DP"), ("A5 + ZK sketch proof", "A5 + ZK sketch proof"),
           ("A6 MPC monitor replaces plaintext detector", "A6 secret-shared monitor")]
    rows = []
    for k, lab in lad:
        r = [lab]
        for sc, m, f in (("flip100", "det_ban", ".2f"), ("backdoor", "det_flag", ".2f"), ("shift", "fp_ban", ".2f"), ("honest", "fp_ban", ".2f"), ("flip100_lie", "det_ban", ".2f")):
            try:
                r.append(rp.V("2:e17_ablation", m, f, system=k, scenario=sc))
            except Exception:
                r.append("--")
        rows.append(r)
    write("s_abl", wrap_table(rows, ["configuration", "flip100 ban", "backdoor flag", "shift FP ban", "honest FP ban", "forged ban"], "lrrrrr",
        "Phase-2 ablation ladder (E17): each row adds one mechanism. Increments are mixed, and the secret-shared monitor has the highest false-ban rate.", "tab:abl"))


def tables3():
    rows = []
    for n in (16, 32):
        for fr in (0.1, 0.2, 0.3, 0.4):
            r = ["%d / %d" % (n, int(fr * 100)) + chr(92) + "%"]
            for sysn in ("Original", "Aegis-FL (no coordination score)", "Aegis-FL"):
                r.append(rp.V("e4_collusion", "det_ban", ".2f", n=n, frac=fr, scenario="collude", system=sysn))
            r.append(rp.V("e4_collusion", "fp_ban", ".3f", n=n, frac=fr, scenario="collude", system="Aegis-FL"))
            rows.append(r)
    write("s_coll", wrap_table(rows, ["hospitals / colluders", "ban Orig.", "ban no-coord.", "ban Aegis", "FP ban Aegis"], "lrrrr",
        "Collusion (E4): fraction of colluders banned. Detection falls with the colluding fraction and collapses at 40\\%; the coordination score adds no benefit.", "tab:coll"))
    rows = []
    for n in (8, 16, 32, 64):
        r = ["%d" % n, rp.V("e8_overhead", "detector_ms_per_round", ".1f", n=n)]
        r.append(rp.V("2:e18_overhead", "ms_per_round", ".1f", kind="mpc", scheme="additive", n=n))
        r.append(rp.V("2:e18_overhead", "kbytes_per_round", ".1f", kind="mpc", scheme="additive", n=n))
        rows.append(r)
    write("s_ovh", wrap_table(rows, ["hospitals", "detector ms/rnd", "MPC ms/rnd", "MPC kB/rnd"], "rrrr",
        "Overhead (computation only, one process, no network latency): plaintext detector (E8) and additive secret-shared monitor (E18).", "tab:ovh"))


def tables4():
    PL, MP = "Phase-1 detector (plaintext summaries)", "MPC monitor (additive, 3 validators)"
    rows = []
    for sc in ("flip100", "signflip1", "replace", "sleeper", "backdoor", "collude"):
        r = [esc(sc)]
        for m in ("precision", "recall", "f1"):
            for sysn in (PL, MP):
                try:
                    r.append(rp.V("2:e12_mpc_monitor", m, ".2f", system=sysn, scenario=sc))
                except Exception:
                    r.append("--")
        rows.append(r)
    write("s_prf", wrap_table(rows, ["scenario", "P plain", "P MPC", "R plain", "R MPC", "F1 plain", "F1 MPC"], "lrrrrrr",
        "Secret-shared (MPC) versus plaintext monitor (E12): precision (P), recall (R) and F1 of per-hospital flags. Recall is similar or higher with the MPC monitor, precision is lower; F1 differences are not significant.", "tab:prf"))

# ------------------------------------------------------------------ figures
def panel_label(ax, t):
    ax.text(-0.02, 1.08, t, transform=ax.transAxes, fontsize=8, fontweight="bold")


def fig_arch():
    from matplotlib.patches import FancyBboxPatch
    fig, ax = plt.subplots(figsize=(7.2, 2.7))
    ax.axis("off")
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 46)

    def box(x, y, w, h, title, body, col, dashed=False):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.2,rounding_size=1.2", fc=col, ec="#222" if dashed else "none",
                                    ls="--" if dashed else "-", lw=0.9 if dashed else 0))
        ax.text(x + w / 2, y + h - 1.8, title, color="white", ha="center", va="top", fontsize=6.6, fontweight="bold")
        ax.text(x + w / 2, y + h - 6.0, body, color="white", ha="center", va="top", fontsize=5.5, linespacing=1.3)

    def arrow(x0, y0, x1, y1, txt=None, tx=None, ty=None, col="#333"):
        ax.annotate("", xy=(x1, y1), xytext=(x0, y0), arrowprops=dict(arrowstyle="-|>", lw=1.0, color=col))
        if txt:
            ax.text(tx, ty, txt, fontsize=5.2, ha="center", va="center", color=col, style="italic",
                    bbox=dict(fc="white", ec="none", pad=0.6))

    box(1, 26, 21, 18, "Hospitals", "train, clip to C\nadd DP noise share\ncommit update\nclaim 6-feature summary", TEAL)
    box(31, 32, 19, 12, "Secure aggregation", "masks + dropout\nrecovery", GREY)
    box(59, 32, 15, 12, "Server", "sees ONLY the\naggregate", "#6c7a89")
    box(80, 6, 19, 38, "Ledger contract", "commitments, beacon\ncommitPolicy\n(before the beacon)\nverifyPolicy: bounds,\nbudget, eps cap\nstrikes and bans\nR\u00e9nyi accountant", RED)
    box(31, 6, 41, 20, "Auditor (Aegis-FL)", "behaviour detector: EWMA baselines with quarantine,\ncrowd offset  ->  risk R and confidence\ntrust states: Trusted / Uncertain / Suspicious\nbudgeted audit controller + semantic verification", ORANGE)
    box(1, 3, 21, 18, "Phase 2 (optional)", "adaptive noise z_t\n3 validators: shared\nmonitor, semi-honest\nZK proof: sketch = Au", BLUE, dashed=True)
    arrow(22, 38, 31, 38, "masked", 26.5, 41)
    arrow(50, 38, 59, 38, "sum", 54.5, 41)
    arrow(74, 38, 80, 38, "agg.", 77, 41)
    arrow(22, 28, 33, 24, "claimed summary", 20.5, 25, "#444")
    arrow(72, 18, 80, 18, "policy", 76, 21, "#444")
    arrow(22, 10, 31, 10, "scores", 26.5, 13, "#444")
    ax.text(50, 1.2, "Audits open the committed update and recompute the claimed summary; the server never sees a summary or an individual update.", ha="center", fontsize=5.3, style="italic")
    fig.savefig(os.path.join(FIG, "S0_arch.png"), bbox_inches="tight", dpi=240)
    plt.close(fig)


def fig_main():
    fig, axs = plt.subplots(1, 3, figsize=(7.2, 2.05), gridspec_kw={"width_ratios": [1.15, 1, 1]})
    # (a) E1 ban rate
    sc = [("flip100", "flip100"), ("flip50", "flip50"), ("flip25", "flip25"), ("signflip1", "sign-flip"), ("replace", "replace")]
    x = np.arange(len(sc))
    for k, (sysn, col) in enumerate((("Original", GREY), ("Aegis-FL", BLUE))):
        y = [mean("e1_poisoning", "det_ban", scenario=s, system=sysn) for s, _ in sc]
        axs[0].bar(x + (k - 0.5) * 0.38, y, 0.38, color=col, label=sysn)
    axs[0].set_xticks(x)
    axs[0].set_xticklabels([l for _, l in sc], rotation=25)
    axs[0].set_ylabel("attackers banned")
    axs[0].set_title("(a) norm-bounded poisoning, 8 hospitals")
    axs[0].legend(frameon=False)
    # (b) E3
    df = rp._df("e3_audit_budget")
    att = df[df.scenario.isin(["flip50", "flip25", "sleeper", "mimic_dyn", "flip100"])]
    for pref, col, mk, lab in (("fixed", GREY, "o", "uniform audits"), ("Aegis-FL adaptive", BLUE, "s", "Aegis-FL (trust-driven)")):
        g = att[att.system.str.startswith(pref)].groupby("system").agg(x=("audits_per_round", "mean"), y=("det_ban", "mean")).sort_values("x")
        axs[1].plot(g.x, g.y, marker=mk, color=col, lw=1.2, ms=3.5, label=lab)
    axs[1].set_xlabel("audits per round (16 hospitals)")
    axs[1].set_ylabel("attackers banned")
    axs[1].set_title("(b) audit efficiency")
    axs[1].legend(frameon=False)
    # (c) E7 backdoor ASR
    d = rp._df("e7_baselines")
    d = d[d.scenario == "backdoor"].groupby("system").asr.mean().sort_values()
    names = {"FLTrust (needs root set)": "FLTrust", "Original (SecAgg+DP+ledger)": "Original", "Coord. median": "median", "Trimmed mean": "trim. mean"}
    cols = [BLUE if s == "Aegis-FL" else GREY for s in d.index]
    axs[2].barh([names.get(s, s) for s in d.index], d.values, color=cols)
    axs[2].set_xlabel("backdoor attack success rate")
    axs[2].set_title("(c) backdoor, vs robust aggregators")
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, "S1_main.png"), bbox_inches="tight", dpi=220)
    plt.close(fig)


def fig_phase2():
    fig, axs = plt.subplots(1, 3, figsize=(7.2, 2.05))
    sc = [("flip100", "flip100"), ("sleeper", "sleeper"), ("drift", "drift"), ("mimic_dyn", "mimic"), ("backdoor", "backdoor"), ("collude", "collude")]
    x = np.arange(len(sc))
    for k, (sysn, col, lab) in enumerate((("Phase-1 detector (plaintext summaries)", GREY, "plaintext"), ("MPC monitor (additive, 3 validators)", BLUE, "secret-shared"))):
        y = [mean("2:e12_mpc_monitor", "det_flag", scenario=s, system=sysn) for s, _ in sc]
        axs[0].bar(x + (k - 0.5) * 0.38, y, 0.38, color=col, label=lab)
    axs[0].set_xticks(x)
    axs[0].set_xticklabels([l for _, l in sc], rotation=30)
    axs[0].set_ylabel("flag rate")
    axs[0].set_title("(a) secret-shared vs plaintext monitor")
    axs[0].legend(frameon=False)
    # (b) noise
    ss = [0.0, 0.05, 0.1, 0.25]
    for pref, col, lab in (("plaintext", GREY, "plaintext"), ("MPC", BLUE, "secret-shared")):
        y = [mean("2:e13_noise_partial_info", "det_flag", scenario="flip100", system=f"{pref}, noise s={s}") for s in ss]
        axs[1].plot(ss, y, marker="o", ms=3.5, lw=1.2, color=col, label=lab)
    axs[1].set_xlabel("noise s on each summary coordinate")
    axs[1].set_ylabel("flip100 flag rate")
    axs[1].set_title("(b) noisy behaviour summaries")
    axs[1].legend(frameon=False)
    # (c) forged
    sc2 = [("flip100_lie", "forged all"), ("flip100_liefeat", "forged features"), ("backdoor_liefeat", "backdoor,\nforged feat.")]
    sy = [("risk-gated verification (Phase 1)", GREY, "risk-gated"), ("+ ZK sketch proof", TEAL, "+ ZK sketch proof"), ("+ ZK sketch proof + verify all audited", BLUE, "+ verify all audited")]
    x = np.arange(len(sc2))
    for k, (sysn, col, lab) in enumerate(sy):
        y = [mean("2:e16_forged_summaries", "det_ban", scenario=s, system=sysn) for s, _ in sc2]
        axs[2].bar(x + (k - 1) * 0.27, y, 0.27, color=col, label=lab)
    axs[2].set_xticks(x)
    axs[2].set_xticklabels([l for _, l in sc2])
    axs[2].set_ylabel("forging attackers banned")
    axs[2].set_title("(c) forged summaries")
    axs[2].set_ylim(0, 1.55)
    axs[2].legend(frameon=False, loc="upper left", fontsize=5.8)
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, "S2_phase2.png"), bbox_inches="tight", dpi=220)
    plt.close(fig)



def fig_extra():
    import ast
    fig, axs = plt.subplots(1, 3, figsize=(7.2, 1.85), gridspec_kw={"width_ratios": [1.0, 1.0, 1.15]})
    d = rp._df("2:e11_adaptive_dp")
    d = d[d.scenario == "honest"]
    for sysn, col, lab in (("Fixed noise", GREY, "fixed noise"), ("Adaptive: backload", BLUE, "adaptive (back-loaded)")):
        cur = np.array([ast.literal_eval(c) for c in d[d.system == sysn].acc_curve], dtype=float)
        m = np.nanmean(cur, axis=0)
        sd = np.nanstd(cur, axis=0, ddof=1) / np.sqrt(cur.shape[0])
        x = np.arange(1, len(m) + 1)
        axs[0].plot(x, m, color=col, lw=1.2, label=lab)
        axs[0].fill_between(x, m - sd, m + sd, color=col, alpha=0.2, lw=0)
    axs[0].set_xlabel("round")
    axs[0].set_ylabel("test accuracy")
    axs[0].set_title("(a) adaptive vs fixed DP noise")
    axs[0].legend(frameon=False, loc="lower right")
    sc = [("flip100", "flip100"), ("flip50", "flip50"), ("flip25", "flip25"), ("signflip1", "sign-flip"), ("replace", "replace")]
    x = np.arange(len(sc))
    t = [mean("e1_poisoning", "ttd_ban", scenario=s_, system="Aegis-FL") for s_, _ in sc]
    ar = [mean("e1_poisoning", "attack_rounds_in_agg", scenario=s_, system="Aegis-FL") for s_, _ in sc]
    ao = [mean("e1_poisoning", "attack_rounds_in_agg", scenario=s_, system="Original") for s_, _ in sc]
    axs[1].bar(x - 0.27, ao, 0.27, color=GREY, label="attacker rounds in aggregate, original")
    axs[1].bar(x, ar, 0.27, color=BLUE, label="attacker rounds in aggregate, Aegis-FL")
    axs[1].bar(x + 0.27, np.nan_to_num(t), 0.27, color=ORANGE, label="rounds until ban (banned runs)")
    axs[1].set_xticks(x)
    axs[1].set_xticklabels([l for _, l in sc], rotation=30)
    axs[1].set_ylabel("rounds")
    axs[1].set_ylim(0, 15)
    axs[1].set_title("(b) detection latency, 8 hospitals")
    axs[1].legend(frameon=False, fontsize=5.0, loc="upper left")
    lk = rp._df("2:e19_leakage")
    names = [("no information (constant predictor)", "no information"), ("features + sketch (Phase-1 channel)", "plaintext\nfeatures+sketch"),
             ("features only", "features only"), ("sketch only", "sketch only"), ("MPC output (one score per hospital)", "secret-shared\noutput")]
    vals = [float(lk[lk.channel == k].r2_test.mean()) for k, _ in names]
    axs[2].barh([l for _, l in names], vals, color=[GREY, BLUE, BLUE, BLUE, TEAL])
    axs[2].axvline(0, color="#222", lw=0.8)
    axs[2].set_xlabel("held-out R$^2$")
    axs[2].set_title("(c) leakage test")
    axs[2].invert_yaxis()
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, "S4_extra.png"), bbox_inches="tight", dpi=220)
    plt.close(fig)

# ------------------------------------------------------------------ render
def render():
    src = open(os.path.join(S, "short.tex.in"), encoding="utf-8").read()
    full = open(os.path.join(ROOT, "paper", "aegis_fl_paper.tex"), encoding="utf-8").read()
    bib = full[full.index("\\begin{thebibliography}"):full.index("\\end{thebibliography}")]
    items = [b for b in re.split(r"(?=\\bibitem\{)", bib) if b.strip().startswith("\\bibitem")]
    cited = {c.strip() for m in re.findall(r"\\cite\{([^}]*)\}", src) for c in m.split(",")}
    keep = [b for b in items if re.match(r"\\bibitem\{([^}]*)\}", b).group(1) in cited]
    miss = cited - {re.match(r"\\bibitem\{([^}]*)\}", b).group(1) for b in items}
    assert not miss, miss
    # keep the numbering order of the long paper
    src = src.replace("@@BIBLIO@@", "".join(keep))
    a = open(os.path.join(ROOT, "paper", "parts", "a_front.tex.in"), encoding="utf-8").read()
    i = a.index("\\author{")
    j = a.index("\\maketitle")
    src = src.replace("@@AUTHORS@@", a[i:j].strip())
    src = rp._conditional(src)

    pc = lambda *a, **k: rp.V(*a, scale=100, fmt=".0f", **k) + "\\%"  # noqa: E731
    env = dict(V=rp.V, PM=rp.PM, N=rp.N, CNT=rp.CNT, SUB=rp.SUB, P=rp.P, PQ=rp.PQ, J=rp.J, F=rp.F, pc=pc)
    out = re.sub(r"@@(.+?)@@", lambda m: str(eval(m.group(1), {"__builtins__": {}}, env)), src, flags=re.S)
    open(os.path.join(S, "aegis_fl_short.tex"), "w", encoding="utf-8", newline="\n").write(out)
    single = re.sub(r"\\input\{(tables/[^}]*)\}", lambda m: open(os.path.join(S, m.group(1) + ".tex"), encoding="utf-8").read(), out)
    open(os.path.join(S, "aegis_fl_short_single.tex"), "w", encoding="utf-8", newline="\n").write(single)
    words = len(re.sub(r"\\[a-zA-Z]+|[{}$%\\]", " ", re.sub(r"\\begin\{thebibliography\}.*", "", single, flags=re.S)).split())
    print("short paper rendered:", len(single), "chars, ~", words, "words (before references);",
          len(keep), "references;", single.count("\\begin{figure"), "figures;", single.count("\\begin{table"), "tables")


if __name__ == "__main__":
    tables()
    tables2()
    tables3()
    tables4()
    fig_arch()
    fig_main()
    fig_phase2()
    fig_extra()
    if os.path.exists(os.path.join(S, "short.tex.in")):
        render()

"""Aegis-FL figures F27+ from results/aegis/*.csv (same look as F01-F26).  Output: report_assets/figures and paper/figures."""
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
R = os.path.join(ROOT, "results", "aegis")
OUTS = [os.path.join(ROOT, "report_assets", "figures"), os.path.join(ROOT, "paper", "figures")]
for o in OUTS:
    os.makedirs(o, exist_ok=True)
NAVY, RED, ORANGE, TEAL, GREY = "#1d3557", "#d62828", "#f77f00", "#2a9d8f", "#8d99ae"
plt.rcParams.update({"font.size": 12, "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True,
                     "grid.alpha": 0.25, "figure.dpi": 110})


def save(fig, name):
    for o in OUTS:
        fig.savefig(os.path.join(o, name + ".png"), bbox_inches="tight", facecolor="white", dpi=200)
        fig.savefig(os.path.join(o, name + ".pdf"), bbox_inches="tight", facecolor="white")
    plt.close(fig)
    print("  ", name)


def load(n):
    p = os.path.join(R, n + ".csv")
    return pd.read_csv(p) if os.path.exists(p) else None


def ci(x):
    x = np.asarray(pd.Series(x).dropna(), dtype=float)
    return (x.mean(), 1.96 * x.std(ddof=1) / np.sqrt(len(x))) if len(x) > 1 else (x.mean() if len(x) else np.nan, 0)


def f27_detection():
    df = load("e1_poisoning")
    if df is None:
        return
    sc = [s for s in ["flip100", "flip50", "flip25", "signflip1", "replace"] if s in set(df.scenario)]
    systems = list(dict.fromkeys(df.system))
    cols = [GREY, ORANGE, TEAL, NAVY]
    fig, ax = plt.subplots(1, 2, figsize=(12, 4.4))
    w = 0.8 / len(systems)
    for j, s in enumerate(systems):
        for k, (m, a) in enumerate([("det_ban", ax[0]), ("acc", ax[1])]):
            vals = [ci(df[(df.scenario == c) & (df.system == s)][m]) for c in sc]
            a.bar(np.arange(len(sc)) + j * w, [v[0] for v in vals], w, yerr=[v[1] for v in vals], color=cols[j % 4], label=s, capsize=2)
    for a, t in zip(ax, ["Attackers banned (fraction)", "Final test accuracy"]):
        a.set_xticks(np.arange(len(sc)) + 0.4 - w / 2)
        a.set_xticklabels(sc, rotation=15)
        a.set_title(t)
    h = df[df.scenario == "honest"]
    if len(h):
        ax[1].axhline(h[h.system == "Original"].acc.mean(), color=NAVY, ls="--", lw=1.2)
    ax[0].legend(fontsize=9)
    fig.suptitle("E1: norm-bounded poisoning (mean, 95% CI over seeds)")
    save(fig, "F27_e1_poisoning_detection")


def f28_budget():
    df = load("e3_audit_budget")
    if df is None:
        return
    att = df[df.scenario.isin(["flip50", "flip25", "sleeper", "mimic_dyn", "flip100"])]
    fig, ax = plt.subplots(1, 2, figsize=(11.5, 4.4))
    for s, g in att.groupby("system"):
        x, y = ci(g.audits_per_round)[0], ci(g.det_ban)[0]
        ex = df[(df.system == s) & df.scenario.isin(["honest", "shift"])].honest_exposure
        kind = "adaptive" if "adaptive" in s else ("fixed audits" if "Aegis" in s else "fixed")
        col = {"adaptive": NAVY, "fixed audits": TEAL, "fixed": ORANGE}[kind]
        ax[0].scatter(x, y, color=col, s=70, label=kind)
        ax[0].annotate(s.split("(")[0].replace("Aegis-FL", "A").replace("budget", "b").replace("fixed", "f")[:22], (x, y), fontsize=7, xytext=(3, 3), textcoords="offset points")
        ax[1].scatter(ci(ex)[0], y, color=col, s=70)
    h, l = ax[0].get_legend_handles_labels()
    u = dict(zip(l, h))
    ax[0].legend(u.values(), u.keys(), fontsize=9)
    ax[0].set_xlabel("audits per round (16 hospitals)")
    ax[0].set_ylabel("attackers banned (fraction)")
    ax[1].set_xlabel("honest-hospital exposure (audits per hospital-round)")
    ax[1].set_ylabel("attackers banned (fraction)")
    fig.suptitle("E3: detection versus audit expenditure and honest exposure")
    save(fig, "F28_e3_audit_budget")


def f29_collusion():
    df = load("e4_collusion")
    if df is None:
        return
    fig, ax = plt.subplots(1, 2, figsize=(11.5, 4.2), sharey=True)
    cols = {"Original": GREY, "Aegis-FL (no coordination score)": TEAL, "Aegis-FL": NAVY}
    for a, n in zip(ax, sorted(df.n.unique())):
        for s, g in df[df.n == n].groupby("system"):
            gg = g.groupby("frac").det_flag.apply(lambda x: ci(x)[0])
            a.plot(gg.index * 100, gg.values, marker="o", color=cols.get(s, NAVY), label=s, lw=2)
        a.set_title(f"{n} hospitals")
        a.set_xlabel("malicious fraction (%)")
    ax[0].set_ylabel("colluders flagged (fraction)")
    ax[0].legend(fontsize=8)
    save(fig, "F29_e4_collusion")


def f30_ablation():
    df = load("e6_ablation")
    if df is None:
        return
    att = df[~df.scenario.isin(["honest", "shift"])]
    ben = df[df.scenario.isin(["honest", "shift"])]
    sy = list(dict.fromkeys(df.system))
    fig, ax = plt.subplots(1, 2, figsize=(12.5, 4.6))
    ax[0].barh(range(len(sy)), [ci(att[att.system == s].det_flag)[0] for s in sy], color=NAVY,
               xerr=[ci(att[att.system == s].det_flag)[1] for s in sy], capsize=2)
    ax[1].barh(range(len(sy)), [ci(ben[ben.system == s].fp_flag_rate)[0] for s in sy], color=RED,
               xerr=[ci(ben[ben.system == s].fp_flag_rate)[1] for s in sy], capsize=2)
    for a, t in zip(ax, ["attackers flagged (fraction)", "benign hospital-rounds flagged (fraction)"]):
        a.set_yticks(range(len(sy)))
        a.set_yticklabels(sy if a is ax[0] else [""] * len(sy), fontsize=9)
        a.invert_yaxis()
        a.set_xlabel(t)
    fig.suptitle("E6: ablation ladder")
    save(fig, "F30_e6_ablation")


def f31_confusion():
    p = os.path.join(R, "e2_confusion.csv")
    if not os.path.exists(p):
        return
    d = pd.read_csv(p).fillna(0)
    d = d[d.n == d.n.max()].drop(columns="n").set_index("klass")
    order = [c for c in ["clean", "uncertain", "suspicious", "banned"] if c in d.columns]
    fig, ax = plt.subplots(figsize=(6.4, 3.8))
    im = ax.imshow(d[order].values, cmap="Blues", vmin=0, vmax=1)
    ax.set_xticks(range(len(order)))
    ax.set_xticklabels(order)
    ax.set_yticks(range(len(d)))
    ax.set_yticklabels(d.index)
    for i in range(len(d)):
        for j in range(len(order)):
            ax.text(j, i, f"{d[order].values[i, j]:.2f}", ha="center", va="center", color="black", fontsize=10)
    ax.grid(False)
    ax.set_title("E2: outcome per hospital class (16 hospitals)")
    save(fig, "F31_e2_confusion")


def f32_baselines():
    df = load("e7_baselines")
    if df is None:
        return
    pv = df.groupby(["system", "scenario"]).acc.mean().unstack()
    fig, ax = plt.subplots(figsize=(9.5, 4.4))
    im = ax.imshow(pv.values, cmap="viridis", vmin=0.5, vmax=0.85, aspect="auto")
    ax.set_xticks(range(pv.shape[1]))
    ax.set_xticklabels(pv.columns, rotation=30, ha="right")
    ax.set_yticks(range(pv.shape[0]))
    ax.set_yticklabels(pv.index, fontsize=9)
    for i in range(pv.shape[0]):
        for j in range(pv.shape[1]):
            ax.text(j, i, f"{pv.values[i, j]:.2f}", ha="center", va="center", color="white", fontsize=8)
    ax.grid(False)
    fig.colorbar(im, label="accuracy")
    ax.set_title("E7: accuracy under attack")
    save(fig, "F32_e7_baselines")


def f33_summary_privacy():
    df = load("e9_summary_privacy")
    if df is None:
        return
    df = df.copy()
    df["s"] = df.system.str.extract(r"s=([0-9.]+)").astype(float)
    fig, ax = plt.subplots(figsize=(6.6, 4.2))
    for sc, col in zip(["flip100", "flip50", "mimic_dyn"], [NAVY, TEAL, ORANGE]):
        g = df[df.scenario == sc].groupby("s").det_flag.apply(lambda x: ci(x)[0])
        ax.plot(g.index, g.values, marker="o", color=col, label=sc, lw=2)
    h = df[df.scenario == "honest"].groupby("s").fp_flag_rate.apply(lambda x: ci(x)[0])
    ax.plot(h.index, h.values, marker="s", color=RED, ls="--", label="honest: false flags")
    ax.set_xscale("symlog", linthresh=0.1)
    ax.set_xlabel("noise std per normalised summary coordinate")
    ax.set_ylabel("fraction")
    ax.legend(fontsize=8)
    ax.set_title("E9: privacy of the behaviour channel vs detection")
    save(fig, "F33_e9_summary_privacy")


def f34_backdoor():
    df = load("e5_backdoor_drift")
    if df is None:
        return
    b = df[df.scenario == "backdoor"]
    fig, ax = plt.subplots(figsize=(6.2, 4))
    sy = list(dict.fromkeys(b.system))
    v = [ci(b[b.system == s].asr) for s in sy]
    ax.bar(range(len(sy)), [x[0] for x in v], yerr=[x[1] for x in v], color=[GREY, ORANGE, NAVY][:len(sy)], capsize=3)
    ax.set_xticks(range(len(sy)))
    ax.set_xticklabels(sy, rotation=15)
    ax.set_ylabel("backdoor attack success rate")
    save(fig, "F34_e5_backdoor_asr")


def f35_architecture():
    fig, ax = plt.subplots(figsize=(11, 3.8))
    ax.axis("off")
    boxes = [(0.02, "Hospital i\ntrain, clip, DP noise\nclaimed summary\n(norm, cosines, dloss, JS, sketch)", TEAL),
             (0.27, "Detector (auditor)\nEWMA + quarantine\noffset vs crowd, coordination\nrisk R, confidence", NAVY),
             (0.52, "Trust + controller\ntrusted / uncertain / suspicious\naudit prob a_i under budget", ORANGE),
             (0.77, "PrivacyLedger\ncommitPolicy before beacon\nverifyPolicy, reportVerification", RED)]
    for x, t, c in boxes:
        ax.text(x, 0.5, t, fontsize=10, color="white", va="center", bbox=dict(boxstyle="round,pad=0.6", fc=c, ec="none"))
    for x in (0.215, 0.465, 0.715):
        ax.annotate("", xy=(x + 0.04, 0.5), xytext=(x, 0.5), arrowprops=dict(arrowstyle="->", lw=2, color="black"))
    ax.text(0.02, 0.08, "The server sees only the aggregate. Summaries go to the auditor, never to the server; audits open the committed update "
            "and recompute the claimed summary.", fontsize=9)
    save(fig, "F35_aegis_architecture")


if __name__ == "__main__":
    for f in (f27_detection, f28_budget, f29_collusion, f30_ablation, f31_confusion, f32_baselines, f33_summary_privacy, f34_backdoor, f35_architecture):
        f()

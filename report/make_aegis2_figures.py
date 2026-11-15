"""Phase-2 figures F36+ from results/aegis2/*.csv.  Output: report_assets/figures and paper/figures (PNG + PDF)."""
import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
R = os.path.join(ROOT, "results", "aegis2")
OUTS = [os.path.join(ROOT, "report_assets", "figures"), os.path.join(ROOT, "paper", "figures")]
for o in OUTS:
    os.makedirs(o, exist_ok=True)
NAVY, RED, ORANGE, TEAL, GREY, PURPLE, GOLD = "#1d3557", "#d62828", "#f77f00", "#2a9d8f", "#8d99ae", "#6a4c93", "#e9c46a"
PAL = [GREY, NAVY, TEAL, ORANGE, PURPLE, RED, GOLD]
plt.rcParams.update({"font.size": 11, "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True,
                     "grid.alpha": 0.25, "figure.dpi": 110})


def save(fig, name):
    for o in OUTS:
        fig.savefig(os.path.join(o, name + ".png"), bbox_inches="tight", facecolor="white", dpi=200)
        fig.savefig(os.path.join(o, name + ".pdf"), bbox_inches="tight", facecolor="white")
    plt.close(fig)
    print("  ", name)


NEED = {"e13_noise_partial_info": 10, "e17_ablation": 10}


def load(n):
    p = os.path.join(R, n + ".csv")
    if not os.path.exists(p):
        return None
    d = pd.read_csv(p)
    if "seed" in d.columns and d.seed.nunique() < NEED.get(n, 20) and not n.startswith("tuning"):
        return None                               # only complete runs are plotted
    return d


def ci(x):
    x = np.asarray(pd.Series(x).dropna(), dtype=float)
    return (x.mean(), 1.96 * x.std(ddof=1) / np.sqrt(len(x))) if len(x) > 1 else (x.mean() if len(x) else np.nan, 0)


def grouped_bars(ax, df, scen, systems, metric, colors=None, labels=None, w=None):
    w = w or 0.8 / len(systems)
    for j, s in enumerate(systems):
        v = [ci(df[(df.scenario == c) & (df.system == s)][metric]) for c in scen]
        ax.bar(np.arange(len(scen)) + j * w, [x[0] for x in v], w, yerr=[x[1] for x in v], capsize=2,
               color=(colors or PAL)[j % 7], label=(labels or {}).get(s, s))
    ax.set_xticks(np.arange(len(scen)) + 0.4 - w / 2)
    ax.set_xticklabels(scen, rotation=25, ha="right")


def curve(df, col):
    return np.mean([json.loads(x) for x in df[col]], axis=0)


# ---------------------------------------------------------------- adaptive DP
def f36_eps_trajectory():
    df = load("e11_adaptive_dp")
    if df is None:
        return
    d = df[df.scenario == "honest"]
    fig, ax = plt.subplots(1, 2, figsize=(11.5, 4.2))
    for j, s in enumerate(["Fixed noise", "Adaptive: backload", "Adaptive: plateau"]):
        g = d[d.system == s]
        e = curve(g, "eps_curve")
        ax[0].plot(range(1, len(e) + 1), e, marker="o", ms=4, lw=2, color=[NAVY, TEAL, ORANGE][j], label=s)
        a = curve(g, "acc_curve")
        ax[1].plot(range(1, len(a) + 1), a, marker="o", ms=4, lw=2, color=[NAVY, TEAL, ORANGE][j], label=s)
    n = d[d.system == "Non-private (reference)"]
    if len(n):
        a = curve(n, "acc_curve")
        ax[1].plot(range(1, len(a) + 1), a, ls="--", color=GREY, lw=2, label="non-private (reference)")
    ax[0].axhline(8, color=RED, ls=":", lw=1.5)
    ax[0].text(1, 8.15, "hard cap", color=RED, fontsize=9)
    ax[0].set(xlabel="round", ylabel="$\\varepsilon$ of the most-spent hospital", title="Privacy expenditure")
    ax[1].set(xlabel="round", ylabel="test accuracy", title="Convergence (mean over seeds)")
    ax[0].legend(fontsize=9)
    ax[1].legend(fontsize=9)
    save(fig, "F36_e11_epsilon_and_convergence")


def f37_adp_attacks():
    df = load("e11_adaptive_dp")
    if df is None:
        return
    sc = ["honest", "flip100", "signflip1", "backdoor"]
    fig, ax = plt.subplots(1, 2, figsize=(11.5, 4.2))
    sy = ["Non-private (reference)", "Fixed noise", "Adaptive: backload", "Adaptive: plateau"]
    grouped_bars(ax[0], df, sc, sy, "acc", [GREY, NAVY, TEAL, ORANGE])
    grouped_bars(ax[1], df, sc, sy[1:], "attack_rounds_in_agg", [NAVY, TEAL, ORANGE])
    ax[0].set(ylabel="final accuracy", ylim=(0.6, 0.9), title="Accuracy under attack")
    ax[1].set(ylabel="attacker rounds reaching the aggregate", title="Exposure to poisoning")
    ax[0].legend(fontsize=8)
    save(fig, "F37_e11_adp_under_attack")


def f38_adp_budget():
    d8, d3 = load("e11_adaptive_dp"), load("e11b_adaptive_dp_eps3")
    if d8 is None or d3 is None:
        return
    d8 = d8[d8.scenario == "honest"]
    fig, ax = plt.subplots(1, 3, figsize=(13, 3.8))
    sy = ["Fixed noise", "Adaptive: backload", "Adaptive: plateau"]
    for a, (m, t) in zip(ax[:2], [("util_mean", "budget used (mean over hospitals)"), ("mia_auc", "membership-inference AUC")]):
        for k, (dd, lab) in enumerate([(d8, "$\\varepsilon$=8"), (d3, "$\\varepsilon$=3")]):
            v = [ci(dd[dd.system == s][m]) for s in sy]
            a.bar(np.arange(3) + k * 0.38, [x[0] for x in v], 0.38, yerr=[x[1] for x in v], capsize=2, color=[NAVY, TEAL][k], label=lab)
        a.set_xticks(np.arange(3) + 0.19)
        a.set_xticklabels(["fixed", "backload", "plateau"])
        a.set_ylabel(t)
    ax[1].axhline(0.5, color=GREY, ls="--")
    ax[0].legend(fontsize=9)
    for k, (dd, lab) in enumerate([(d8, "$\\varepsilon$=8"), (d3, "$\\varepsilon$=3")]):
        v = [ci(dd[dd.system == s].acc) for s in sy]
        ax[2].bar(np.arange(3) + k * 0.38, [x[0] for x in v], 0.38, yerr=[x[1] for x in v], capsize=2, color=[NAVY, TEAL][k])
    ax[2].set_xticks(np.arange(3) + 0.19)
    ax[2].set_xticklabels(["fixed", "backload", "plateau"])
    ax[2].set(ylabel="final accuracy", ylim=(0.6, 0.9))
    save(fig, "F38_e11_budget_mia_accuracy")


def f39_adp_tuning():
    df = load("tuning_adp")
    if df is None:
        return
    fig, ax = plt.subplots(figsize=(8, 4))
    for k, e in enumerate(sorted(df.eps.unique())):
        g = df[df.eps == e].groupby("system", sort=False).acc_last4.apply(lambda x: ci(x)[0])
        ax.plot(range(len(g)), g.values, marker="o", color=[TEAL, NAVY][k], label=f"$\\varepsilon$={e:g}", lw=2)
        ax.set_xticks(range(len(g)))
        ax.set_xticklabels(g.index, rotation=30, ha="right", fontsize=8)
    ax.set_ylabel("accuracy (last 4 rounds), tuning seeds 100--105")
    ax.legend()
    ax.set_title("Choosing the schedule shape on tuning seeds only")
    save(fig, "F39_adp_tuning")


# ---------------------------------------------------------------- MPC monitor
def f40_mpc_detection():
    df = load("e12_mpc_monitor")
    if df is None:
        return
    sc = [s for s in ["flip100", "flip50", "signflip1", "replace", "sleeper", "drift", "mimic_dyn", "collude", "backdoor"] if s in set(df.scenario)]
    sy = list(dict.fromkeys(df.system))
    fig, ax = plt.subplots(1, 2, figsize=(12.5, 4.2))
    grouped_bars(ax[0], df, sc, sy, "det_flag", [NAVY, TEAL, GREY])
    grouped_bars(ax[1], df, sc, sy, "f1", [NAVY, TEAL, GREY])
    ax[0].set(ylabel="attackers flagged (fraction)", title="Detection")
    ax[1].set(ylabel="F1 over hospital-rounds", title="F1")
    ax[0].legend(fontsize=8)
    save(fig, "F40_e12_mpc_vs_plaintext")


def f41_mpc_fp_ttd():
    df = load("e12_mpc_monitor")
    if df is None:
        return
    sy = list(dict.fromkeys(df.system))
    ben = df[df.scenario.isin(["honest", "shift"])]
    att = df[~df.scenario.isin(["honest", "shift"])]
    fig, ax = plt.subplots(1, 3, figsize=(13, 3.8))
    for a, (d, m, t) in zip(ax, [(ben, "fp_flag_rate", "false flags on benign hospitals"), (att, "ttd_flag", "rounds to flag (attackers)"),
                                 (att, "attack_rounds_in_agg", "attack rounds reaching the aggregate")]):
        v = [ci(d[d.system == s][m]) for s in sy]
        a.bar(range(len(sy)), [x[0] for x in v], yerr=[x[1] for x in v], capsize=3, color=[NAVY, TEAL, GREY])
        a.set_xticks(range(len(sy)))
        a.set_xticklabels(["Phase-1\nplaintext", "MPC", "clear\ntwin"], fontsize=9)
        a.set_title(t, fontsize=10)
    save(fig, "F41_e12_fp_ttd_exposure")


def f42_noise_curve():
    df = load("e13_noise_partial_info")
    if df is None:
        return
    d = df[df.system.str.contains("noise")].copy()
    d["s"] = d.system.str.extract(r"s=([0-9.]+)").astype(float)
    d["kind"] = np.where(d.system.str.startswith("MPC"), "MPC monitor", "plaintext (Phase 1)")
    fig, ax = plt.subplots(1, 3, figsize=(13, 3.8))
    for a, (sc, m, t) in zip(ax, [("flip100", "det_flag", "full label flip: flagged"), ("signflip1", "det_flag", "sign flip: flagged"),
                                  ("honest", "fp_flag_rate", "honest: false flags")]):
        for k, col in (("plaintext (Phase 1)", NAVY), ("MPC monitor", TEAL)):
            g = d[(d.scenario == sc) & (d.kind == k)].groupby("s")[m].apply(lambda x: ci(x))
            a.errorbar(g.index, [x[0] for x in g], yerr=[x[1] for x in g], marker="o", color=col, label=k, lw=2, capsize=2)
        a.set_xscale("symlog", linthresh=0.05)
        a.set_xlabel("noise std per summary coordinate")
        a.set_title(t, fontsize=10)
    ax[0].legend(fontsize=8)
    save(fig, "F42_e13_noise_robustness")


def f43_quantisation():
    df = load("e13_noise_partial_info")
    if df is None:
        return
    d = df[df.system.str.contains("quantised")].copy()
    d["bits"] = d.system.str.extract(r"(\d+) bits").astype(int)
    base = df[(df.system == "MPC, noise s=0.0")]
    fig, ax = plt.subplots(figsize=(6.6, 4))
    for sc, col in (("flip100", NAVY), ("signflip1", TEAL)):
        g = d[d.scenario == sc].groupby("bits").det_flag.apply(lambda x: ci(x)[0]).sort_index()
        b = ci(base[base.scenario == sc].det_flag)[0]
        ax.plot(list(g.index) + [8], list(g.values) + [b], marker="o", color=col, lw=2, label=sc)
    h = d[d.scenario == "honest"].groupby("bits").fp_flag_rate.apply(lambda x: ci(x)[0]).sort_index()
    ax.plot(h.index, h.values, marker="s", color=RED, ls="--", label="honest: false flags")
    ax.set(xlabel="bits per summary feature (8 = no quantisation proxy)", ylabel="fraction")
    ax.legend(fontsize=8)
    save(fig, "F43_e13_quantisation")


# ---------------------------------------------------------------- backdoor / collusion / mimicry
def f44_backdoor():
    df = load("e14_backdoor")
    if df is None:
        return
    sy = list(dict.fromkeys(df.system))
    fig, ax = plt.subplots(1, 4, figsize=(15, 3.8))
    for a, (m, t) in zip(ax, [("asr", "backdoor success rate"), ("det_flag", "flagged"), ("ttd_ban", "rounds to ban"),
                              ("attack_rounds_in_agg", "backdoor rounds reaching aggregate")]):
        for k, sc in enumerate(["backdoor", "backdoor_liefeat"]):
            v = [ci(df[(df.system == s) & (df.scenario == sc)][m]) for s in sy]
            a.bar(np.arange(len(sy)) + k * 0.4, [x[0] for x in v], 0.4, yerr=[x[1] for x in v], capsize=2, color=[NAVY, ORANGE][k],
                  label=sc)
        a.set_xticks(np.arange(len(sy)) + 0.2)
        a.set_xticklabels(["original", "Phase-1", "+trig", "+trig\n+early"], fontsize=8)
        a.set_title(t, fontsize=10)
    ax[0].legend(fontsize=8)
    save(fig, "F44_e14_backdoor")


def f45_collusion_sweep():
    df = load("e15_collusion_early")
    if df is None:
        return
    d = df[df.scenario.str.startswith("collude")].copy()
    d["frac"] = (d.n_attackers / d.n).round(2)
    fig, ax = plt.subplots(2, 2, figsize=(11, 6.5), sharex=True)
    for i, sc in enumerate(["collude", "collude_alt"]):
        for j, (m, t) in enumerate([("det_ban", "colluders banned"), ("attack_rounds_in_agg", "attack rounds reaching the aggregate")]):
            for s, col in (("Phase-1 Aegis-FL", NAVY), ("+ early intervention", ORANGE)):
                g = d[(d.scenario == sc) & (d.system == s)].groupby("frac")[m].apply(lambda x: ci(x))
                ax[i, j].errorbar(g.index * 100, [x[0] for x in g], yerr=[x[1] for x in g], marker="o", color=col, label=s, lw=2, capsize=2)
            ax[i, j].set_title(f"{sc}: {t}", fontsize=10)
    for a in ax[1]:
        a.set_xlabel("colluding fraction (%) of 16 hospitals")
    ax[0, 0].legend(fontsize=8)
    save(fig, "F45_e15_collusion_early_intervention")


def f46_mimicry():
    df = load("e15b_mimicry_early")
    if df is None:
        return
    sc = ["flip100", "mimic_dyn", "mimic_full"]
    sy = list(dict.fromkeys(df.system))
    fig, ax = plt.subplots(1, 3, figsize=(12.5, 3.8))
    for a, (m, t) in zip(ax, [("det_flag", "flagged"), ("attack_rounds_in_agg", "attack rounds reaching aggregate"), ("acc", "accuracy")]):
        grouped_bars(a, df, sc, sy, m, [NAVY, ORANGE])
        a.set_title(t, fontsize=10)
    ax[0].legend(fontsize=8)
    save(fig, "F46_e15b_mimicry")


def f47_forged():
    df = load("e16_forged_summaries")
    if df is None:
        return
    sc = ["flip100", "flip100_lie", "flip100_liefeat", "backdoor_liefeat"]
    sy = list(dict.fromkeys(df.system))
    fig, ax = plt.subplots(1, 2, figsize=(12.5, 4.2))
    grouped_bars(ax[0], df, sc, sy, "det_ban", [GREY, NAVY, TEAL, ORANGE])
    grouped_bars(ax[1], df, sc, sy, "attack_rounds_in_agg", [GREY, NAVY, TEAL, ORANGE])
    ax[0].set(ylabel="attacker banned (fraction)", title="Forged summaries: detection")
    ax[1].set(ylabel="attack rounds reaching the aggregate", title="Exposure")
    ax[0].legend(fontsize=7)
    save(fig, "F47_e16_forged_summaries")


# ---------------------------------------------------------------- ablation / overhead / leakage
def f48_ablation():
    df = load("e17_ablation")
    if df is None:
        return
    att = df[~df.scenario.isin(["honest", "shift"])]
    ben = df[df.scenario.isin(["honest", "shift"])]
    sy = list(dict.fromkeys(df.system))
    fig, ax = plt.subplots(1, 3, figsize=(15, 4.2))
    for a, (d, m, t, col) in zip(ax, [(att, "det_ban", "attackers banned", NAVY), (att, "attack_rounds_in_agg", "attack rounds reaching aggregate", TEAL),
                                      (ben, "fp_flag_rate", "false flags (benign)", RED)]):
        v = [ci(d[d.system == s][m]) for s in sy]
        a.barh(range(len(sy)), [x[0] for x in v], xerr=[x[1] for x in v], color=col, capsize=2)
        a.set_yticks(range(len(sy)))
        a.set_yticklabels([s[:34] for s in sy] if a is ax[0] else [""] * len(sy), fontsize=8)
        a.invert_yaxis()
        a.set_xlabel(t)
    save(fig, "F48_e17_ablation_ladder")


def f49_ablation_heat():
    df = load("e17_ablation")
    if df is None:
        return
    pv = df.groupby(["system", "scenario"]).det_ban.mean().unstack()
    pv = pv[[c for c in pv.columns if c not in ("honest", "shift")]]
    pv = pv.loc[list(dict.fromkeys(df.system))]
    fig, ax = plt.subplots(figsize=(10.5, 4.3))
    im = ax.imshow(pv.values, cmap="Blues", vmin=0, vmax=1, aspect="auto")
    ax.set_xticks(range(pv.shape[1]))
    ax.set_xticklabels(pv.columns, rotation=30, ha="right")
    ax.set_yticks(range(pv.shape[0]))
    ax.set_yticklabels([s[:38] for s in pv.index], fontsize=8)
    for i in range(pv.shape[0]):
        for j in range(pv.shape[1]):
            ax.text(j, i, f"{pv.values[i, j]:.2f}", ha="center", va="center", fontsize=8, color="white" if pv.values[i, j] > 0.55 else "black")
    ax.grid(False)
    fig.colorbar(im, label="attacker banned (fraction)")
    ax.set_title("E17: ban rate per mechanism and attack")
    save(fig, "F49_e17_ban_heatmap")


def f50_overhead():
    df = load("e18_overhead")
    if df is None:
        return
    m = df[df.kind == "mpc"]
    z = df[df.kind == "zk_sketch"]
    fig, ax = plt.subplots(1, 3, figsize=(14, 3.9))
    for s, col in (("additive", NAVY), ("shamir", TEAL)):
        g = m[m.scheme == s]
        ax[0].plot(g.n, g.ms_per_round, marker="o", color=col, lw=2, label=s)
        ax[1].plot(g.n, g.kbytes_per_round, marker="o", color=col, lw=2, label=s)
    ax[0].set(xlabel="hospitals", ylabel="ms per round", title="MPC monitor: computation", xscale="log", yscale="log")
    ax[1].set(xlabel="hospitals", ylabel="kB per round", title="MPC monitor: communication", xscale="log", yscale="log")
    ax[0].legend(fontsize=8)
    for rows, col in ((8, NAVY), (32, ORANGE)):
        g = z[z.sketch_rows == rows]
        ax[2].plot(g.d, g.prove_ms, marker="o", color=col, lw=2, label=f"prove, {rows} rows")
        ax[2].plot(g.d, g.verify_ms, marker="s", ls="--", color=col, lw=2, label=f"verify, {rows} rows")
    ax[2].set(xlabel="model size d", ylabel="ms per hospital", title="Sketch proof", xscale="log", yscale="log")
    ax[2].legend(fontsize=7)
    save(fig, "F50_e18_overheads")


def f51_leakage():
    df = load("e19_leakage")
    if df is None:
        return
    fig, ax = plt.subplots(figsize=(8, 3.8))
    cols = [GREY, RED, ORANGE, GOLD, TEAL][:len(df)]
    ax.barh(range(len(df)), df.r2_test, color=cols)
    ax.set_yticks(range(len(df)))
    ax.set_yticklabels(df.channel, fontsize=8)
    ax.invert_yaxis()
    ax.axvline(0, color="k", lw=1)
    ax.set_xlabel("held-out $R^2$ predicting a hospital's private label prior")
    save(fig, "F51_e19_leakage")


def f52_mpc_tuning():
    df = load("tuning2_grid")
    if df is None:
        return
    m = df[df.detector == "mpc"]
    pv = m.groupby(["w_X", "bias"]).J.max().unstack()
    fig, ax = plt.subplots(figsize=(6.6, 3.8))
    im = ax.imshow(pv.values, cmap="viridis", aspect="auto")
    ax.set_xticks(range(pv.shape[1]))
    ax.set_xticklabels(pv.columns)
    ax.set_yticks(range(pv.shape[0]))
    ax.set_yticklabels(pv.index)
    ax.set(xlabel="bias", ylabel="weight on crowd score")
    ax.grid(False)
    fig.colorbar(im, label="tuning objective J (best over w_H)")
    save(fig, "F52_mpc_tuning_grid")


def f53_architecture2():
    fig, ax = plt.subplots(figsize=(12, 5))
    ax.axis("off")
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    boxes = [(0.01, 0.62, 0.2, 0.3, "Hospitals (i)\ntrain, clip, add DP noise\nschedule noise $z_t$ is public\nshare summary to validators\nprove sketch (ZK)", TEAL),
             (0.27, 0.62, 0.2, 0.3, "3 validators (semi-honest)\nhold additive / Shamir shares\ncompute crowd mean, variance,\nscore $M_i$ with Beaver triples", NAVY),
             (0.53, 0.62, 0.2, 0.3, "Auditor\nsees: crowd aggregates, one score\nper hospital, proofs.\nTrust states, audit policy,\nsemantic verification at audit", ORANGE),
             (0.79, 0.62, 0.2, 0.3, "Ledger / PrivacyLedger\ncommits policy before beacon\nstrict $\\varepsilon$ cap at admission\nstrikes, reputation, ban", RED),
             (0.01, 0.12, 0.3, 0.3, "Server\nsees ONLY the secure-aggregated\nsum. Never a summary, a sketch,\nor an individual update.", GREY),
             (0.37, 0.12, 0.3, 0.3, "Adaptive DP controller (public)\n$z_t$ from round index, remaining\nRDP mass, loss of the released\nmodel on public validation data", PURPLE),
             (0.73, 0.12, 0.26, 0.3, "NOT protected / NOT proved\nbehaviour channel is not DP;\nvalidators are not malicious-secure;\nproof says nothing on benignity", "#555555")]
    for x, y, w, h, t, c in boxes:
        ax.add_patch(plt.Rectangle((x, y), w, h, color=c, alpha=0.95))
        ax.text(x + w / 2, y + h / 2, t, color="white", ha="center", va="center", fontsize=8.5)
    for x0, x1 in ((0.21, 0.27), (0.47, 0.53), (0.73, 0.79)):
        ax.annotate("", xy=(x1, 0.77), xytext=(x0, 0.77), arrowprops=dict(arrowstyle="->", lw=2))
    ax.annotate("", xy=(0.12, 0.42), xytext=(0.12, 0.62), arrowprops=dict(arrowstyle="->", lw=2, color="#444"))
    ax.annotate("", xy=(0.45, 0.62), xytext=(0.5, 0.42), arrowprops=dict(arrowstyle="<-", lw=2, color="#444"))
    save(fig, "F53_phase2_architecture")


if __name__ == "__main__":
    for f in (f36_eps_trajectory, f37_adp_attacks, f38_adp_budget, f39_adp_tuning, f40_mpc_detection, f41_mpc_fp_ttd, f42_noise_curve,
              f43_quantisation, f44_backdoor, f45_collusion_sweep, f46_mimicry, f47_forged, f48_ablation, f49_ablation_heat,
              f50_overhead, f51_leakage, f52_mpc_tuning, f53_architecture2):
        try:
            f()
        except Exception as e:                       # keep going: report which figure failed
            print("  FAILED", f.__name__, repr(e)[:150])

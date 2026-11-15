"""Aegis-FL experiments E1..E10.   usage:  python experiments/aegis/run.py e1 e3 ...   (add --quick for 2 seeds)

Test seeds are 0..19 (aegis.scenarios.TEST_SEEDS); the tuning seeds 100..105 are never used here.
Every experiment writes one raw CSV into results/aegis/ with one row per run.
"""
import itertools
import sys

import numpy as np
import pandas as pd

import common as C
from aegis.fltrust import run_fltrust
from aegis.scenarios import ATTACK_START, TEST_SEEDS, scenario

QUICK = "--quick" in sys.argv
SEEDS = TEST_SEEDS[:2] if QUICK else TEST_SEEDS
ZK_SEEDS = SEEDS[:2] if QUICK else SEEDS[:6]


def jobs_for(scens, systems, n=8, seeds=None, extra=None, opts=None, tag=None, seed_limit=None):
    """systems: {name: kwargs-dict}.  Returns job tuples for C.pmap."""
    out = []
    for sc, (sn, sk), s in itertools.product(scens, systems.items(), seeds or SEEDS):
        if seed_limit and sn in seed_limit and s not in seed_limit[sn]:
            continue
        kw = C.base_cfg(n=n, seed=s, **{**sk, **(extra or {})})
        out.append(({"system": sn, **(tag or {})}, sc, n, kw, dict(opts or {})))
    return out


def summarise(df, by, cols):
    return df.groupby(by)[cols].mean().round(3).to_string()


# ------------------------------------------------------------------ E1 norm-bounded poisoning
def e1():
    sysd = {k: v() for k, v in C.SYSTEMS.items()}
    scens = ["honest", "shift", "flip100", "flip50", "flip25", "signflip1", "replace"]
    df = pd.DataFrame(C.pmap(jobs_for(scens, sysd, seed_limit={"+ ZK norm proof": ZK_SEEDS})))
    C.save(df, "e1_poisoning")
    print(summarise(df, ["scenario", "system"], ["acc", "det_flag", "det_ban", "ttd_flag", "fp_flag_rate", "fp_ban", "audits_per_round", "attack_rounds_in_agg"]))


# ------------------------------------------------------------------ E2 heterogeneity / false positives
def e2():
    sysd = {"Aegis-FL": C.full_kw()}
    rows = []
    for n in (8, 16):
        jobs = jobs_for(["honest", "shift", "flip100", "sleeper", "mimic_full"], sysd, n=n, extra={"dirichlet_alpha": 0.3},
                        opts={"keep_log": True})
        rows += C.pmap(jobs)
    per_h = []
    for r in rows:
        spec = scenario(r["scenario"], r["n"])
        by = {}
        for x in r["_alog"]:
            by.setdefault(x["cid"], []).append(x)
        for cid, rr in by.items():
            kind = spec[cid][0] if cid in spec else "honest_noniid"
            if r["scenario"] == "honest":
                kind = "honest_noniid"
            per_h.append({"n": r["n"], "seed": r["seed"], "cid": cid, "klass": kind,
                          "ever_unc": int(any(x["state"] in ("uncertain", "suspicious") for x in rr)),
                          "ever_sus": int(any(x["state"] == "suspicious" for x in rr)),
                          "banned": int(any(x["banned"] for x in rr)),
                          "rounds_sus": float(np.mean([x["state"] == "suspicious" for x in rr])),
                          "exposure": float(np.mean([x["audited"] for x in rr]))})
    ph = pd.DataFrame(per_h)
    ph["outcome"] = np.where(ph.banned == 1, "banned", np.where(ph.ever_sus == 1, "suspicious", np.where(ph.ever_unc == 1, "uncertain", "clean")))
    ph = ph[(ph.klass != "honest_noniid") | True]
    # in attack scenarios only the attacker / shift hospital is of interest; the others are 'honest_noniid' too
    C.save(ph, "e2_per_hospital")
    conf = ph.groupby(["n", "klass", "outcome"]).size().unstack(fill_value=0)
    conf = conf.div(conf.sum(1), axis=0).round(3)
    conf.to_csv(C.OUT + "/e2_confusion.csv")
    print(conf.to_string())
    C.save(pd.DataFrame(rows), "e2_runs")


# ------------------------------------------------------------------ E3 adaptive vs fixed audits
def e3():
    sysd = {}
    for a in (0.1, 0.25, 0.5, 1.0):
        sysd[f"fixed {int(a * 100)}% (verify all audited)"] = dict(aegis=False, verify_scope="all", audit_rate=a)
    for b in (0.1, 0.25, 0.5):
        sysd[f"Aegis-FL adaptive, budget {int(b * 100)}%"] = C.full_kw(budget=b)
        sysd[f"Aegis-FL fixed audits {int(b * 100)}%"] = C.aegis_kw("V4_coord", trust_simple=False, audit_rate=b,
                                                                  trust={k: C.chosen().get("trust", {}).get(k) for k in ("th_unc", "th_sus", "m_sus") if k in C.chosen().get("trust", {})})
    scens = ["honest", "shift", "flip100", "flip50", "flip25", "sleeper", "mimic_dyn"]
    df = pd.DataFrame(C.pmap(jobs_for(scens, sysd, n=16)))
    C.save(df, "e3_audit_budget")
    print(summarise(df, ["scenario", "system"], ["det_ban", "det_flag", "ttd_ban", "audits_per_round", "honest_exposure", "fp_ban", "acc"]))


# ------------------------------------------------------------------ E4 collusion
def e4():
    sysd = {"Original": dict(aegis=False),
            "Aegis-FL (no coordination score)": {**C.full_kw(), "variant": "V3_semantic", "det": C.aegis_kw("V3_semantic")["det"]},
            "Aegis-FL": C.full_kw()}
    rows = []
    for n in (16, 32):
        for frac in (0.1, 0.2, 0.3, 0.4):
            for sc in ("collude", "collude_alt"):
                jobs = jobs_for([sc], sysd, n=n, tag={"frac": frac}, opts={"frac": frac})
                rows += C.pmap(jobs)
    df = pd.DataFrame(rows)
    C.save(df, "e4_collusion")
    print(summarise(df, ["n", "scenario", "frac", "system"], ["det_flag", "det_ban", "fp_flag_rate", "fp_ban", "acc"]))


# ------------------------------------------------------------------ E5 backdoor and gradual drift
def e5():
    sysd = {k: v() for k, v in C.SYSTEMS.items() if "ZK" not in k}
    df = pd.DataFrame(C.pmap(jobs_for(["honest", "backdoor", "drift"], sysd)))
    C.save(df, "e5_backdoor_drift")
    print(summarise(df, ["scenario", "system"], ["acc", "asr", "clean_fp", "det_flag", "det_ban", "ttd_flag", "attack_rounds_in_agg"]))


# ------------------------------------------------------------------ E6 ablation
def ladder():
    t = {k: C.chosen().get("trust", {})[k] for k in ("th_unc", "th_sus", "m_sus") if k in C.chosen().get("trust", {})}
    nq = C.full_kw()
    nq["det"] = {**nq["det"], "quarantine": False}
    return {"V0 original": dict(aegis=False),
            "V1 +temporal": C.aegis_kw("V1_temporal"),
            "V2 +heterogeneity": C.aegis_kw("V2_hetero"),
            "V3 +semantic": C.aegis_kw("V3_semantic"),
            "V4 +coordination": C.aegis_kw("V4_coord"),
            "V5 +trust states": C.aegis_kw("V4_coord", trust_simple=False, trust=t),
            "V6 +adaptive audit (full)": C.full_kw(),
            "full, history -> crowd thresholds": C.full_kw(variant="NOHIST", det=C.aegis_kw("NOHIST")["det"]),
            "full, no quarantine buffer": nq}


def e6():
    scens = ["honest", "shift", "flip100", "flip50", "flip25", "sleeper", "drift", "mimic_dyn", "collude", "backdoor"]
    df = pd.DataFrame(C.pmap(jobs_for(scens, ladder())))
    C.save(df, "e6_ablation")
    print(summarise(df, ["system"], ["det_flag", "det_ban", "ttd_flag", "fp_flag_rate", "fp_ban", "audits_per_round", "acc"]))


# ------------------------------------------------------------------ E7 baselines
def e7():
    robust = {"FedAvg": dict(aggregator="mean"), "Krum": dict(aggregator="krum"), "Multi-Krum": dict(aggregator="multikrum"),
              "Coord. median": dict(aggregator="median"), "Trimmed mean": dict(aggregator="trimmed")}
    scens = ["honest", "flip100", "flip50", "flip25", "signflip1", "replace", "backdoor", "collude", "mimic_dyn"]
    rows = []
    for sn, sk in robust.items():
        jobs = []
        for sc, s in itertools.product(scens, SEEDS):
            spec = scenario(sc, 8)
            nb = len([c for c, (k, _) in spec.items() if k not in ("shift", "honest")]) or 1
            kw = C.base_cfg(n=8, seed=s, dp="none", ledger=False, secagg=False, byz_f=nb, **sk)
            jobs.append(({"system": sn}, sc, 8, kw, {}))
        rows += C.pmap(jobs)
    rows += C.pmap(jobs_for(scens, {"Original (SecAgg+DP+ledger)": dict(aegis=False), "Aegis-FL": C.full_kw()}))
    # FLTrust: faithful re-implementation, needs a clean root set at the server (the public validation carve-out)
    for sc, s in itertools.product(scens, SEEDS):
        spec = scenario(sc, 8)
        kw = C.base_cfg(n=8, seed=s, adv=spec)
        out = run_fltrust(kw)
        rows.append({"system": "FLTrust (needs root set)", "scenario": sc, "n": 8, "seed": s, **out})
    df = pd.DataFrame(rows)
    C.save(df, "e7_baselines")
    print(df.groupby(["scenario", "system"]).acc.mean().unstack().round(3).to_string())


# ------------------------------------------------------------------ E8 overhead
def e8():
    rows = []
    for n in (8, 16, 32, 64):
        jobs = jobs_for(["flip100"], {"Aegis-FL": C.full_kw()}, n=n, seeds=SEEDS[:3])
        for r in C.pmap(jobs):
            k = min(14, 32)
            r["summary_bytes_per_hospital_round"] = 8 * (5 + k)       # 5 float64 features + k float64 sketch coords
            rows.append(r)
    df = pd.DataFrame(rows)
    C.save(df, "e8_overhead")
    print(summarise(df, ["n"], ["detector_ms_per_round", "wall_s", "summary_bytes_per_hospital_round"]))


# ------------------------------------------------------------------ E9 privacy of the behaviour channel
def e9():
    sysd = {f"summary noise s={s}": C.full_kw(summary_noise=s) for s in (0.0, 0.1, 0.25, 0.5, 1.0, 2.0)}
    df = pd.DataFrame(C.pmap(jobs_for(["honest", "flip100", "flip50", "mimic_dyn"], sysd)))
    C.save(df, "e9_summary_privacy")
    print(summarise(df, ["scenario", "system"], ["det_flag", "det_ban", "fp_flag_rate", "fp_ban", "acc"]))


# ------------------------------------------------------------------ E10 summary forgery
def e10():
    sysd = {"verify only risk-gated hospitals": C.full_kw(), "verify every audited hospital": C.full_kw(verify_scope="all")}
    df = pd.DataFrame(C.pmap(jobs_for(["flip100", "flip100_lie"], sysd)))
    C.save(df, "e10_summary_forgery")
    print(summarise(df, ["scenario", "system"], ["det_flag", "det_ban", "ttd_ban", "attack_rounds_in_agg", "acc"]))


EXPS = {f"e{i}": f for i, f in enumerate([None, e1, e2, e3, e4, e5, e6, e7, e8, e9, e10]) if f}

if __name__ == "__main__":
    names = [a for a in sys.argv[1:] if not a.startswith("--")] or list(EXPS)
    for nme in names:
        print("=====", nme)
        EXPS[nme]()

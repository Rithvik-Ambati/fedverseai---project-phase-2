"""Aegis-FL phase-2 experiments E11-E19.  Raw CSV -> results/aegis2/.   usage: python run2.py e11 [e12 ...] [--quick]
Test seeds 0-19 (E13 and E17 use 0-9, stated in their captions).  Tuning seeds 100-105 are used only by tune_adp.py / tune2.py."""
import json
import os
import sys
import time

import numpy as np
import pandas as pd

import common2 as C
import common as C1  # noqa: E402  (common2 puts experiments/aegis on the path)

QUICK = "--quick" in sys.argv
SEEDS = [0, 1] if QUICK else C.TEST_SEEDS
SEEDS10 = [0, 1] if QUICK else list(range(10))


def ch2():
    return json.load(open(os.path.join(C.OUT, "chosen_weights2.json")))


BACKLOAD = dict(adp="backload", adp_kw=dict(p=1.0))
PLATEAU = dict(adp="plateau", adp_kw=dict(p=1.0, kappa=1.0))


def p1(**over):
    """The Phase-1 full system (detector V4, 3-state trust, adaptive audit) exactly as chosen in Phase 1."""
    return C1.full_kw(**over)


def v5(**over):
    w = ch2()["V5_trig"]["params"]
    kw = p1(variant="V5_trig", **over)
    kw["det"] = {k: w[k] for k in ("w", "bias")}
    kw["extra_feat"] = True
    return kw


def mpc(detector="mpc", **extra):
    kw = p1()
    kw.update(detector=detector, det=ch2()["mpc"]["params"], **extra)
    return kw


def jobs_for(systems, scenarios, seeds, n=8, extra_tag=None, **opts):
    jobs = []
    for sname, kwf in systems.items():
        for sc in scenarios:
            for s in seeds:
                kw = C.cfg_kw(n=n, seed=s, **kwf())
                o = dict(opts)
                if isinstance(sc, tuple):
                    o["frac"] = sc[1]
                jobs.append(({"system": sname, **(extra_tag or {})}, sc[0] if isinstance(sc, tuple) else sc, n, kw, o))
    return jobs


def run(name, jobs):
    t0 = time.time()
    df = pd.DataFrame(C.pmap2(jobs))
    C.save2(df, name)
    print(f"{name}: {len(df)} runs in {time.time() - t0:.0f}s")
    return df


def e11():
    sysm = {"Non-private (reference)": lambda: dict(p1(), dp="none", eps_max=float("inf")),
            "Fixed noise": lambda: p1(),
            "Adaptive: backload": lambda: dict(p1(), **BACKLOAD),
            "Adaptive: plateau": lambda: dict(p1(), **PLATEAU)}
    run("e11_adaptive_dp", jobs_for(sysm, ["honest", "flip100", "signflip1", "backdoor"], SEEDS, extra_tag={"eps": 8.0}, mia=True))
    jobs = []
    for sname, kwf in sysm.items():
        if "Non-private" in sname:
            continue
        for s in SEEDS:
            jobs.append(({"system": sname, "eps": 3.0}, "honest", 8, C.cfg_kw(n=8, seed=s, eps=3.0, **kwf()), {"mia": True}))
    run("e11b_adaptive_dp_eps3", jobs)


def e12():
    sysm = {"Phase-1 detector (plaintext summaries)": lambda: p1(),
            "MPC monitor (additive, 3 validators)": lambda: mpc(),
            "Same maths, no MPC (reference)": lambda: mpc("mpc_plain")}
    sc = ["honest", "shift", "flip100", "flip50", "signflip1", "replace", "sleeper", "drift", "mimic_dyn", "collude", "backdoor"]
    run("e12_mpc_monitor", jobs_for(sysm, sc, SEEDS))
    sh = {"MPC monitor (Shamir 2-of-3)": lambda: mpc(mpc_kw=dict(scheme="shamir", k=3, t=2))}
    run("e12b_mpc_shamir", jobs_for(sh, ["honest", "flip100", "collude"], SEEDS))


def e13():
    sysm = {}
    for s in (0.0, 0.05, 0.1, 0.25):
        sysm[f"plaintext, noise s={s}"] = (lambda s=s: dict(p1(), summary_noise=s))
        sysm[f"MPC, noise s={s}"] = (lambda s=s: dict(mpc(), summary_noise=s))
    for b in (6, 4, 3, 2):
        sysm[f"MPC, quantised {b} bits"] = (lambda b=b: mpc(mpc_kw=dict(quant_bits=b)))
    run("e13_noise_partial_info", jobs_for(sysm, ["honest", "flip100", "signflip1"], SEEDS10))


def e14():
    sysm = {"Original": lambda: dict(aegis=False),
            "Phase-1 Aegis-FL": lambda: p1(),
            "+ trigger feature": lambda: v5(),
            "+ trigger + early intervention": lambda: dict(v5(), unc_audit=1.0)}
    run("e14_backdoor", jobs_for(sysm, ["honest", "backdoor", "backdoor_liefeat"], SEEDS))


def e15():
    sysm = {"Phase-1 Aegis-FL": lambda: p1(), "+ early intervention": lambda: dict(p1(), unc_audit=1.0)}
    sc = [("collude", f) for f in (0.1, 0.2, 0.3, 0.4)] + [("collude_alt", f) for f in (0.1, 0.2, 0.3, 0.4)] + [("honest", None), ("shift", None)]
    run("e15_collusion_early", jobs_for(sysm, sc, SEEDS, n=16))
    run("e15b_mimicry_early", jobs_for(sysm, ["honest", "shift", "flip100", "mimic_dyn", "mimic_full"], SEEDS))


def e16():
    sysm = {"risk-gated verification (Phase 1)": lambda: p1(),
            "verify every audited hospital": lambda: p1(verify_scope="all"),
            "+ ZK sketch proof": lambda: dict(p1(), zk_sketch=True),
            "+ ZK sketch proof + verify all audited": lambda: dict(p1(verify_scope="all"), zk_sketch=True)}
    run("e16_forged_summaries", jobs_for(sysm, ["honest", "flip100", "flip100_lie", "flip100_liefeat", "backdoor_liefeat"], SEEDS))


def e17():
    sysm = {"A0 original platform": lambda: dict(aegis=False),
            "A1 Phase-1 Aegis-FL": lambda: p1(),
            "A2 + trigger feature": lambda: v5(),
            "A3 + early intervention": lambda: dict(v5(), unc_audit=1.0),
            "A4 + adaptive DP": lambda: dict(v5(), unc_audit=1.0, **BACKLOAD),
            "A5 + ZK sketch proof": lambda: dict(v5(), unc_audit=1.0, zk_sketch=True, **BACKLOAD),
            "A6 MPC monitor replaces plaintext detector": lambda: dict(mpc(), unc_audit=1.0, zk_sketch=True, **BACKLOAD)}
    sc = ["honest", "shift", "flip100", "flip50", "signflip1", "replace", "sleeper", "mimic_dyn", "collude", "backdoor", "flip100_lie"]
    run("e17_ablation", jobs_for(sysm, sc, SEEDS10))


def e18():
    """Overheads: MPC monitor vs federation size (real protocol runs), ZK sketch proof vs model size (real proofs)."""
    import random

    from aegis import zkbeh
    from aegis.mpc import FEATS, MPC, prepare, round_stats
    from fedsec.federation import encode
    from fedsec.pedersen import get_group
    rows = []
    rng = np.random.RandomState(0)
    for n in (8, 16, 32, 64):
        for scheme in ("additive", "shamir"):
            vals = {c: prepare({k: float(rng.rand() * 0.5) for k in FEATS}) for c in range(n)}
            m = MPC(k=3, t=2, scheme=scheme, seed=1)
            t0 = time.perf_counter()
            for _ in range(5):
                round_stats(vals, m)
            dt = (time.perf_counter() - t0) / 5
            rows.append({"kind": "mpc", "scheme": scheme, "n": n, "ms_per_round": 1000 * dt,
                         "kbytes_per_round": 8 * m.stats["elements"] / 5 / 1000, "openings": m.stats["openings"] // 5,
                         "mults": m.stats["mults"] // 5})
    G = get_group()
    for d in (14, 64, 256):
        for mrows in (8, 32):
            rr = random.Random(d)
            u = encode(rng.normal(0, 0.1, d), G.q)
            A = zkbeh.quantise_matrix(rng.normal(0, 1 / np.sqrt(mrows), (mrows, d)))
            r = rr.randrange(G.q)
            ts, tv = [], []
            for _ in range(3):
                t0 = time.perf_counter()
                s, pf = zkbeh.prove(u, r, A, b"e18", G, rr)
                ts.append(time.perf_counter() - t0)
                t0 = time.perf_counter()
                ok = zkbeh.verify(pf, A, s, b"e18", G)
                tv.append(time.perf_counter() - t0)
                assert ok
            rows.append({"kind": "zk_sketch", "d": d, "sketch_rows": mrows, "prove_ms": 1000 * np.median(ts),
                         "verify_ms": 1000 * np.median(tv), "proof_bytes": zkbeh.proof_size_bytes(pf, G)})
    C.save2(pd.DataFrame(rows), "e18_overhead")


def e19():
    """Behavioural information leakage: how well can a passive observer of each channel predict a hospital's private label
    prior (ridge regression; train seeds 0-9, test seeds 10-19; Dirichlet(0.5) label skew gives the hospitals different priors)?"""
    from sklearn.linear_model import Ridge

    from aegis.mpc import plain_stats, prepare
    seeds = [0, 1, 10, 11] if QUICK else list(range(20))
    jobs = []
    for s in seeds:
        kw = dict(p1(), record_stream=True, dirichlet_alpha=0.5)
        jobs.append(({"system": "plaintext"}, "honest", 8, C.cfg_kw(n=8, seed=s, **kw), {"leak": True}))
    df = pd.DataFrame(C.pmap2(jobs))
    names = ["norm", "cos_prev", "cos_agg", "dloss", "js"]
    X = {"features + sketch (Phase-1 channel)": [], "features only": [], "sketch only": [], "MPC output (one score per hospital)": []}
    Y, S = [], []
    for _, r in df.iterrows():
        d = json.loads(r.leak_json)
        for st in d["stream"]:
            fv = st["feats"]
            vals = {int(c): prepare(dict(zip(names, v[:5]))) for c, v in fv.items()}
            M = plain_stats(vals)["M"] if len(vals) >= 4 else {c: 0.0 for c in vals}
            for c in fv:
                x = np.nan_to_num(np.array(fv[c][:5], dtype=float))
                sk = np.array(st["sk"][c], dtype=float)
                X["features + sketch (Phase-1 channel)"].append(np.r_[x, sk])
                X["features only"].append(x)
                X["sketch only"].append(sk)
                X["MPC output (one score per hospital)"].append([M[int(c)]])
                Y.append(d["prior"][c])
                S.append(int(r.seed))
    Y, S = np.array(Y), np.array(S)
    tr, te = (S < 10, S >= 10) if not QUICK else (S < 5, S >= 5)
    rows = [{"channel": "no information (constant predictor)", "r2_test": 0.0, "n_test": int(te.sum())}]
    for k, v in X.items():
        A = np.array(v)
        mu, sd = A[tr].mean(0), A[tr].std(0) + 1e-9
        pred = Ridge(alpha=1.0).fit((A[tr] - mu) / sd, Y[tr]).predict((A[te] - mu) / sd)
        rows.append({"channel": k, "r2_test": float(1 - ((Y[te] - pred) ** 2).sum() / ((Y[te] - Y[te].mean()) ** 2).sum()),
                     "n_test": int(te.sum())})
    C.save2(pd.DataFrame(rows), "e19_leakage")
    print(pd.DataFrame(rows))


ALL = dict(e11=e11, e12=e12, e13=e13, e14=e14, e15=e15, e16=e16, e17=e17, e18=e18, e19=e19)

if __name__ == "__main__":
    names = [a for a in sys.argv[1:] if not a.startswith("--")] or list(ALL)
    for n in names:
        print("==", n)
        ALL[n]()

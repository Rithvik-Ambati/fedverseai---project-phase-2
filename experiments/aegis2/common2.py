"""Shared helpers for the Aegis-FL phase-2 experiments.  Raw CSV/JSON go to results/aegis2/ (phase-1 results/aegis/ is never written)."""
import json
import os
import sys
import time
from concurrent.futures import ProcessPoolExecutor

import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "experiments", "aegis"))
OUT = os.path.join(ROOT, "results", "aegis2")
os.makedirs(OUT, exist_ok=True)

from aegis.adapter import AegisConfig, AegisFederation      # noqa: E402
from aegis.metrics import run_metrics                       # noqa: E402
from aegis.scenarios import ATTACK_START, TEST_SEEDS, TUNE_SEEDS, scenario   # noqa: E402
from fedsec.accountant import noise_for_eps                 # noqa: E402

T_DEFAULT, EPS_TARGET = 14, 8.0


def phase1_kw():
    """The full Phase-1 system exactly as chosen on tuning seeds (experiments/aegis/common.py)."""
    import common as C1
    return C1.full_kw()


def cfg_kw(n=8, T=T_DEFAULT, seed=0, eps=EPS_TARGET, **kw):
    d = dict(rounds=T, n_clients=n, dp="distributed", z=noise_for_eps(eps, T), secagg=False, ledger=True,
             audit_rate=0.25, seed=seed, eps_max=eps, adp_eps=eps)
    d.update(kw)
    return d


def prf(alog, B_ids):
    """hospital-round precision / recall / F1 of 'suspicious or banned' against ground-truth attacking."""
    tp = fp = fn = 0
    for r in alog:
        pred = r["state"] == "suspicious" or r["banned"]
        t = r["truth_attack"]
        tp += pred and t
        fp += pred and not t
        fn += (not pred) and t
    p = tp / (tp + fp) if tp + fp else np.nan
    rc = tp / (tp + fn) if tp + fn else np.nan
    f1 = 2 * p * rc / (p + rc) if p == p and rc == rc and (p + rc) > 0 else np.nan
    return p, rc, f1, tp, fp, fn


def run_job2(job):
    tag, scen, n, kw, opts = job
    start = opts.get("start", ATTACK_START)
    spec = scenario(scen, n, start=start, frac=opts.get("frac"))
    cfg = AegisConfig(**{**kw, "adv": spec})
    t0 = time.time()
    f = AegisFederation(cfg)
    res = f.run()
    row = dict(tag)
    row.update(scenario=scen, n=n, seed=cfg.seed)
    row.update(run_metrics(res, spec, n, start))
    acc = [h.get("acc", np.nan) for h in res["history"]]
    row["acc_curve"] = json.dumps([round(a, 4) for a in acc])
    row["acc_last4"] = float(np.mean(acc[-4:]))
    row["acc_auc"] = float(np.mean(acc))                          # area under the accuracy-vs-round curve
    row["stability"] = float(np.std(np.diff(acc[len(acc) // 2:])))  # round-to-round volatility, second half
    sp = [h.get("eps_max_spent", np.nan) for h in res["history"]]
    row["eps_max"] = float(max(res["eps"].values()))
    row["eps_mean"] = float(np.mean(list(res["eps"].values())))
    row["eps_budget"] = cfg.eps_max
    row["util_max"] = row["eps_max"] / cfg.eps_max if np.isfinite(cfg.eps_max) else np.nan
    row["util_mean"] = row["eps_mean"] / cfg.eps_max if np.isfinite(cfg.eps_max) else np.nan
    row["refused_hospital_rounds"] = int(sum(len(h.get("refused", {})) for h in res["history"]))
    row["eps_curve"] = json.dumps([round(x, 3) for x in sp])
    lg = res["aegis"]["adp_log"]
    if lg:
        row["z_first"], row["z_last"] = lg[0]["z"], lg[-1]["z"]
    else:
        row["z_first"] = row["z_last"] = cfg.z if cfg.dp != "none" else 0.0
    p, rc, f1, tp, fp, fn = prf(res["aegis"]["alog"], None)
    row.update(precision=p, recall=rc, f1=f1, tp=tp, fp=fp, fn=fn)
    row["wall_s"] = time.time() - t0
    row["detector_ms_per_round"] = 1000 * f.timers.get("aegis_detector", 0.0) / cfg.rounds
    row["comm_bytes"] = int(sum(res.get("bytes", {}).values()))
    if opts.get("mia"):
        row["mia_auc"] = mia_auc(res, f)
    if opts.get("leak"):
        row["leak_json"] = json.dumps({"prior": {int(c.cid): float(np.mean(c.ytr)) for c in f.clients},
                                       "stream": [{"round": st["round"],
                                                   "feats": {int(c): [float(v) for v in d.values()] for c, d in st["feats"].items()},
                                                   "sk": {int(c): [float(x) for x in v] for c, v in st["sk"].items()}}
                                                  for st in res["aegis"]["stream"]]})
    for k, v in (opts.get("extra") or {}).items():
        row[k] = v(res, f) if callable(v) else v
    return row


def mia_auc(res, f, m=400):
    """Black-box loss-threshold membership inference (members: pooled hospital training rows; non-members: test rows)."""
    from sklearn.metrics import roc_auc_score

    from fedsec.model import per_sample_loss, set_flat
    set_flat(f.mon_model, f.w)
    rng = np.random.RandomState(0)
    Xm = np.vstack([c.Xtr for c in f.clients])
    ym = np.concatenate([c.ytr for c in f.clients])
    i = rng.permutation(len(ym))[:m]
    j = rng.permutation(len(f.yte))[:m]
    lm = per_sample_loss(f.mon_model, Xm[i], ym[i])
    ln = per_sample_loss(f.mon_model, f.Xte[j], f.yte[j])
    k = min(len(lm), len(ln))
    return float(roc_auc_score(np.r_[np.ones(k), np.zeros(k)], -np.r_[lm[:k], ln[:k]]))


def pmap2(jobs, workers=None):
    workers = workers or max(1, (os.cpu_count() or 2) - 1)
    out = []
    with ProcessPoolExecutor(workers) as ex:
        for i, r in enumerate(ex.map(run_job2, jobs, chunksize=1), 1):
            out.append(r)
            print(f"\r  {i}/{len(jobs)} runs", end="", flush=True)
    print()
    return out


def save2(df, name):
    path = os.path.join(OUT, f"{name}.csv")
    df.to_csv(path, index=False)
    print("  ->", path)
    return path

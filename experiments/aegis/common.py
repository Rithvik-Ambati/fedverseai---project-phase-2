"""Shared helpers for the Aegis-FL experiments (every script in this folder writes raw CSV/JSON to results/aegis/)."""
import json
import os
import sys
import time
from concurrent.futures import ProcessPoolExecutor

import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
OUT = os.path.join(ROOT, "results", "aegis")
os.makedirs(OUT, exist_ok=True)

from aegis.adapter import AegisConfig, AegisFederation          # noqa: E402
from aegis.metrics import run_metrics                           # noqa: E402
from aegis.scenarios import ATTACK_START, scenario              # noqa: E402
from fedsec.accountant import noise_for_eps                     # noqa: E402

T_DEFAULT = 14
EPS_TARGET = 8


def base_cfg(n=8, T=T_DEFAULT, seed=0, **kw):
    d = dict(rounds=T, n_clients=n, dp="distributed", z=noise_for_eps(EPS_TARGET, T), secagg=False, ledger=True,
             audit_rate=0.25, seed=seed)
    d.update(kw)
    return d


def run_job(job):
    """job = (tag, scenario_name, n, cfg_kwargs, opts).  Returns one metrics row (+ optional stream)."""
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
    row["wall_s"] = time.time() - t0
    row["detector_ms_per_round"] = 1000 * f.timers.get("aegis_detector", 0.0) / cfg.rounds
    if opts.get("keep_stream"):
        row["_stream"] = res["aegis"]["stream"]
        row["_spec"] = spec
    if opts.get("keep_log"):
        row["_alog"] = res["aegis"]["alog"]
    return row


def pmap(jobs, workers=None):
    workers = workers or max(1, (os.cpu_count() or 2) - 1)
    out = []
    with ProcessPoolExecutor(workers) as ex:
        for i, r in enumerate(ex.map(run_job, jobs, chunksize=1), 1):
            out.append(r)
            print(f"\r  {i}/{len(jobs)} runs", end="", flush=True)
    print()
    return out


def save(df, name):
    df = df.drop(columns=[c for c in df.columns if c.startswith("_")], errors="ignore")
    path = os.path.join(OUT, f"{name}.csv")
    df.to_csv(path, index=False)
    print("  ->", path)
    return path


def dump_json(obj, name):
    path = os.path.join(OUT, name)
    with open(path, "w") as fh:
        json.dump(obj, fh, indent=2, default=str)
    return path


def ms(df, by, cols):
    g = df.groupby(by)[cols]
    m, s = g.mean(), g.std().fillna(0.0)
    out = m.copy().astype(object)
    for c in cols:
        out[c] = [f"{a:.3f}+/-{b:.3f}" for a, b in zip(m[c], s[c])]
    return out


# ------------------------------------------------------------------ system presets (weights come from tuning seeds)
def chosen():
    path = os.path.join(OUT, "chosen_weights.json")
    return json.load(open(path)) if os.path.exists(path) else {}


def k_sem_chosen(max_false_fail=0.01):
    """Smallest semantic-verification threshold whose benign false-fail rate on the TUNING seeds is <= 1 %."""
    p = os.path.join(OUT, "semantic_calibration.csv")
    if not os.path.exists(p):
        return 4.0
    sem = pd.read_csv(p)
    ok = sem[sem.benign_false_fail <= max_false_fail]
    return float(ok.k_sem.min()) if len(ok) else float(sem.k_sem.max())


def aegis_kw(variant="V4_coord", **over):
    ch = chosen().get(variant, {}).get("params", {})
    det = {k: ch[k] for k in ("w", "bias", "temp", "cap") if k in ch}
    tr = chosen().get("trust", {})
    kw = dict(aegis=True, variant=variant, det=det, k_sem=k_sem_chosen(), trust_simple=True, verify_scope="gated",
              audit_policy="fixed", act=True)
    kw.update(over)
    return kw


def full_kw(budget=0.25, variant="V4_coord", **over):
    """The full Aegis-FL configuration (V6): V4 detector + 3-state trust + adaptive audit at the given budget."""
    tr = chosen().get("trust", {})
    t = {k: tr[k] for k in ("th_unc", "th_sus", "m_sus") if k in tr}
    return aegis_kw(variant, trust_simple=False, trust=t, audit_policy="adaptive", audit_budget=budget,
                    audit_rate=budget, **over)


SYSTEMS = {
    "Original": lambda: dict(aegis=False),
    "+ validation gate": lambda: dict(aegis=False, val_gate=True),
    "+ ZK norm proof": lambda: dict(aegis=False, norm_proof="zk"),
    "Aegis-FL": lambda: full_kw(),
}

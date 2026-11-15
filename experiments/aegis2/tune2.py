"""Phase-2 tuning on TUNING seeds 100-105 only:  (a) V5_trig detector weights (backdoor feature)  (b) MPC-detector weights.
Streams are monitor-only recordings (extra_feat=True).  -> results/aegis2/chosen_weights2.json, tuning2_grid.csv"""
import json
import pickle
from itertools import product

import pandas as pd

import common2 as C
from aegis.mpc import MPCDetector
from aegis.tune import score_runs, tune_variant

TUNE_SCEN = ["honest", "shift", "flip100", "flip50", "sleeper", "drift", "signflip1", "replace", "backdoor", "mimic_dyn", "collude"]


def record(n=8):
    jobs = []
    for s in C.TUNE_SEEDS:
        for sc in TUNE_SCEN:
            kw = C.cfg_kw(n=n, seed=s, aegis=True, act=False, verify_scope="none", record_stream=True, extra_feat=True)
            jobs.append(({"phase": "tune2"}, sc, n, kw, {"keep_stream": True}))
    import common as C1
    rows = C1.pmap([(t, sc, nn, kw, o) for t, sc, nn, kw, o in jobs])
    return [{"stream": r["_stream"], "spec": r["_spec"], "scenario": r["scenario"], "seed": r["seed"]} for r in rows]


if __name__ == "__main__":
    runs = record()
    with open(f"{C.OUT}/tuning2_streams_n8.pkl", "wb") as fh:
        pickle.dump(runs, fh)
    chosen, grid = {}, []
    best, score, log = tune_variant(runs, "V5_trig")
    chosen["V5_trig"] = {"params": best.as_dict(), "score": score}
    grid += [dict(r, detector="V5_trig") for r in log]
    print("V5_trig", {k: round(v, 3) for k, v in score.items()}, best.bias, best.w)
    # MPC detector: grid over (bias, w_X, w_H)
    fac = lambda p: MPCDetector(p, use_mpc=False)     # identical maths to the protocol (tested equal); grid is fast
    bestm, bs = None, None
    for b, wx, wh in product((1.5, 2.0, 2.5, 3.0, 4.0, 5.0), (0.5, 1.0, 1.5, 2.0), (0.0, 0.5, 1.0, 1.5)):
        p = dict(bias=b, w_X=wx, w_H=wh)
        sc = score_runs(runs, p, simple=True, factory=fac)
        grid.append({"detector": "mpc", "bias": b, "w_X": wx, "w_H": wh, **sc})
        if bs is None or sc["J"] > bs["J"] + 1e-9:
            bestm, bs = p, sc
    chosen["mpc"] = {"params": bestm, "score": bs}
    print("MPC", bestm, {k: round(v, 3) for k, v in bs.items()})
    C.save2(pd.DataFrame(grid), "tuning2_grid")
    json.dump(chosen, open(f"{C.OUT}/chosen_weights2.json", "w"), indent=2)

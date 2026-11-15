"""STEP 2/3 tuning: record monitor-only feature streams on TUNING seeds and choose detector weights offline.

Writes results/aegis/tuning_grid.csv, chosen_weights.json, semantic_calibration.csv.  Never touches the test seeds.
"""
import itertools
import pickle
import sys

import pandas as pd

import common as C
from aegis.scenarios import TUNE_SEEDS
from aegis.tune import semantic_calibration, tune_variant

TUNE_SCEN = ["honest", "shift", "flip100", "flip50", "sleeper", "drift", "signflip1", "replace", "backdoor", "mimic_dyn", "collude"]


def record(n=8, seeds=TUNE_SEEDS):
    jobs = []
    for s in seeds:
        for sc in TUNE_SCEN:
            kw = C.base_cfg(n=n, seed=s, aegis=True, act=False, verify_scope="none", record_stream=True)
            jobs.append(({"phase": "tune"}, sc, n, kw, {"keep_stream": True}))
    rows = C.pmap(jobs)
    return [{"stream": r["_stream"], "spec": r["_spec"], "scenario": r["scenario"], "seed": r["seed"]} for r in rows]


if __name__ == "__main__":
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 8
    runs = record(n)
    with open(f"{C.OUT}/tuning_streams_n{n}.pkl", "wb") as fh:
        pickle.dump(runs, fh)
    sem = pd.DataFrame(semantic_calibration(runs))
    C.save(sem, "semantic_calibration")
    print(sem.to_string(index=False))
    chosen, grid = {}, []
    for variant in ["V1_temporal", "V2_hetero", "V3_semantic", "V4_coord", "NOHIST"]:
        best, score, log = tune_variant(runs, variant)
        chosen[variant] = {"params": best.as_dict(), "score": score, "tuning_seeds": TUNE_SEEDS, "scenarios": TUNE_SCEN}
        grid += log
        print(variant, {k: round(v, 3) for k, v in score.items()}, "bias", best.bias, best.w)
    C.save(pd.DataFrame(grid), "tuning_grid")
    C.dump_json(chosen, "chosen_weights.json")

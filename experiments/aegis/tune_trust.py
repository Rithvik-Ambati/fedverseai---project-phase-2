"""Tune the 3-state trust thresholds (and quarantine ablation) on the saved TUNING streams (never on test seeds)."""
import itertools
import json
import pickle
import sys

import pandas as pd

import common as C
from aegis.detector import DetectorParams
from aegis.trust import TrustParams
from aegis.tune import score_runs

if __name__ == "__main__":
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 8
    runs = pickle.load(open(f"{C.OUT}/tuning_streams_n{n}.pkl", "rb"))
    ch = json.load(open(f"{C.OUT}/chosen_weights.json"))
    p = ch["V4_coord"]["params"]
    det = DetectorParams(comps=p["comps"], w=p["w"], bias=p["bias"], temp=p["temp"], cap=p["cap"])
    rows, best, best_s = [], None, None
    for th_unc, th_sus, m_sus in itertools.product((0.25, 0.35, 0.45), (0.5, 0.6, 0.7), (1, 2, 3)):
        if th_unc >= th_sus:
            continue
        tp = TrustParams(th_unc=th_unc, th_sus=th_sus, m_sus=m_sus)
        s = score_runs(runs, det, tp, simple=False)
        rows.append({"th_unc": th_unc, "th_sus": th_sus, "m_sus": m_sus, **s})
        if best is None or s["J"] > best_s["J"] + 1e-9:
            best, best_s = tp, s
    C.save(pd.DataFrame(rows), "tuning_trust_grid")
    ch["trust"] = {"th_unc": best.th_unc, "th_sus": best.th_sus, "m_sus": best.m_sus, "score": best_s}
    C.dump_json(ch, "chosen_weights.json")
    print("chosen trust", ch["trust"])

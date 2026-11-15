"""Offline detector tuning on recorded feature streams from TUNING seeds (disjoint from the test seeds).

Streams come from monitor-only runs (nothing acts on the detector, so attackers keep attacking and the stream does not
depend on the detector's parameters).  `replay` pushes a stream through Detector + Trust exactly as the federation
does, so the replayed states equal the states a live run would have produced up to the first action.
"""
import itertools
from copy import deepcopy

import numpy as np

from .detector import Detector, DetectorParams, VARIANTS
from .trust import SUSPICIOUS, Trust, TrustParams


def replay(stream, spec, params, trust_params=None, simple=True, factory=None):
    det = factory(params) if factory else Detector(deepcopy(params))
    tr = Trust(trust_params or TrustParams(), simple=simple)
    rows = []
    for step in stream:
        r = step["round"]
        out = det.step(r, step["feats"], step["sk"])
        for c in out:
            tr.update(c, out[c]["R"], out[c]["conf"])
            rows.append({"round": r, "cid": c, "R": out[c]["R"], "conf": out[c]["conf"], "state": tr.state[c],
                         "truth": step["truth"][c]})
        det.commit(tr.trusted_flags(list(out)))
    return rows


def score_runs(runs, params, trust_params=None, simple=True, lam=2.0, factory=None):
    """runs: list of dict(stream, spec, scenario).  Returns objective J and its parts."""
    tp, quick, fp_n, fp_d = [], [], 0, 0
    for run in runs:
        rows = replay(run["stream"], run["spec"], params, trust_params, simple, factory)
        att = {c for c, (k, _) in run["spec"].items() if k not in ("shift", "honest")}
        for c in att:
            rr = [x for x in rows if x["cid"] == c]
            first = min([x["round"] for x in rr if x["truth"]], default=None)
            if first is None:
                continue
            f = [x["round"] for x in rr if x["round"] >= first and x["state"] == SUSPICIOUS]
            tp.append(bool(f))
            quick.append(bool(f) and min(f) - first <= 3)
        for x in rows:
            if x["cid"] not in att:
                fp_d += 1
                fp_n += x["state"] == SUSPICIOUS
    tpr = float(np.mean(tp)) if tp else 0.0
    q = float(np.mean(quick)) if quick else 0.0
    fpr = fp_n / max(1, fp_d)
    return {"J": 0.5 * tpr + 0.5 * q - lam * fpr, "tpr": tpr, "tpr_within3": q, "fpr": fpr}


def tune_variant(runs, variant, trust_simple=True, biases=(1.0, 1.5, 2.0, 3.0, 4.0, 5.0, 6.0), wgrid=(0.5, 1.0, 1.5), passes=2):
    """Coordinate descent over (bias, per-family weights)."""
    comps = dict(VARIANTS[variant])
    best = DetectorParams(comps=comps, w={c: 1.0 for c in comps}, bias=3.0)
    best_s = score_runs(runs, best, simple=trust_simple)
    log = [{"variant": variant, "bias": best.bias, **{f"w_{c}": best.w[c] for c in comps}, **best_s}]
    for _ in range(passes):
        for b in biases:
            cand = deepcopy(best)
            cand.bias = b
            s = score_runs(runs, cand, simple=trust_simple)
            log.append({"variant": variant, "bias": b, **{f"w_{c}": cand.w[c] for c in comps}, **s})
            if s["J"] > best_s["J"] + 1e-9:
                best, best_s = cand, s
        for c in comps:
            for w in wgrid:
                cand = deepcopy(best)
                cand.w[c] = w
                s = score_runs(runs, cand, simple=trust_simple)
                log.append({"variant": variant, "bias": cand.bias, **{f"w_{k}": cand.w[k] for k in comps}, **s})
                if s["J"] > best_s["J"] + 1e-9:
                    best, best_s = cand, s
    return best, best_s, log


def semantic_calibration(runs, ks=(2, 3, 4, 5, 6, 8, 10), floor=0.01):
    """Leave-one-out z of the claimed dloss, per hospital-round; false-fail rate on benign vs hit rate on attackers."""
    out = []
    for k in ks:
        fa, fa_n, hit, hit_n = 0, 0, 0, 0
        for run in runs:
            att = {c for c, (kk, _) in run["spec"].items() if kk not in ("shift", "honest")}
            for step in run["stream"]:
                d = {c: step["feats"][c]["dloss"] for c in step["feats"]}
                for c, v in d.items():
                    ref = np.array([x for o, x in d.items() if o != c])
                    m = float(np.median(ref))
                    s = max(1.4826 * float(np.median(np.abs(ref - m))), floor)
                    fail = v > 0 and v - m > k * s
                    if c in att and step["truth"][c]:
                        hit_n += 1
                        hit += fail
                    elif c not in att:
                        fa_n += 1
                        fa += fail
        out.append({"k_sem": k, "benign_false_fail": fa / max(1, fa_n), "attacker_hit": hit / max(1, hit_n)})
    return out

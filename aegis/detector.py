"""Heterogeneity-adjusted behavioural risk detector.

Per round and hospital i, from the claimed behaviour summary (aegis.behaviour) it builds up to three score families:

  T  temporal      z of the RAW feature against hospital i's own EWMA baseline
  H  heterogeneity z of the OFFSET  d_i = f_i - median_j f_j  against hospital i's own baseline of that offset.
                   A hospital that has always been different has a stable offset and is NOT suspicious by itself;
                   a hospital whose offset suddenly moves is.
  X  cross-section z of f_i against the robust crowd (median / MAD) with no history at all.  It is the only family
                   that can see a hospital that was malicious from round 0; it is used for the semantic features
                   (and for the coordination feature), whose adverse direction is absolute (loss goes UP).

and a coordination feature  q_i = mean of the top-m windowed cosine similarities between the *residual* updates
(update minus the coordinate-wise median update, taken on a public random sketch) of i and the other hospitals.
Colluders push the same off-consensus direction, so their residuals align; independent honest hospitals do not.

Output per hospital: risk R in [0,1] = sigmoid((sum_c w_c s_c - bias) / temp)   (s_c = capped max adverse z in family c)
and a confidence in [0,1] (baseline maturity x agreement between the active families).
Weights/bias are NOT hand set: aegis/tune.py chooses them on tuning seeds disjoint from the test seeds.
"""
from collections import deque
from dataclasses import dataclass, field

import numpy as np

from .baseline import EWMABaseline
from .behaviour import ADVERSE, DYN, SEM, cosine

ADVERSE = dict(ADVERSE, coord=+1, trig=+1)
ABS_FLOOR = {"norm": 0.05, "cos_prev": 0.10, "cos_agg": 0.10, "dloss": 0.01, "js": 0.003, "coord": 0.15, "trig": 0.02}

# ablation ladder (each rung adds one mechanism); "NOHIST" replaces per-hospital history by crowd-only thresholds
VARIANTS = {
    "V1_temporal": {"T": DYN},
    "V2_hetero": {"H": DYN},
    "V3_semantic": {"H": DYN + SEM, "X": SEM},
    "V4_coord": {"H": DYN + SEM + ["coord"], "X": SEM + ["coord"]},
    "V5_trig": {"H": DYN + SEM + ["coord", "trig"], "X": SEM + ["coord", "trig"]},
    "NOHIST": {"X": DYN + SEM + ["coord"]},
}


@dataclass
class DetectorParams:
    comps: dict = field(default_factory=lambda: dict(VARIANTS["V4_coord"]))
    w: dict = field(default_factory=lambda: {"T": 1.0, "H": 1.0, "X": 1.0})
    bias: float = 3.0
    temp: float = 0.8
    cap: float = 8.0
    warmup: int = 3
    alpha: float = 0.3
    quarantine: bool = True
    coord_window: int = 3
    coord_top: int = 2
    min_crowd: int = 4

    def as_dict(self):
        return {"comps": self.comps, "w": self.w, "bias": self.bias, "temp": self.temp, "cap": self.cap,
                "warmup": self.warmup, "alpha": self.alpha, "quarantine": self.quarantine,
                "coord_window": self.coord_window, "coord_top": self.coord_top}


def _adverse(feature, z):
    a = ADVERSE[feature]
    return abs(z) if a == 0 else max(0.0, a * z)


class Detector:
    def __init__(self, params: DetectorParams = None):
        self.p = params or DetectorParams()
        self.feats = sorted({f for fs in self.p.comps.values() for f in fs}, key=lambda s: (s == "coord", s))
        self.base_raw, self.base_off = {}, {}
        self.sk_hist = {}                     # cid -> deque of residual sketches (one per round)
        self._pending = {}

    # ---------------------------------------------------------------- coordination feature
    def _coord(self, sketches):
        ids = sorted(sketches)
        S = np.stack([sketches[c] for c in ids])
        res = S - np.median(S, axis=0)
        for c, r in zip(ids, res):
            self.sk_hist.setdefault(c, deque(maxlen=self.p.coord_window)).append((self._round, r))
        out = {}
        for c in ids:
            sims = []
            for o in ids:
                if o == c:
                    continue
                vs = []
                for (t1, r1) in self.sk_hist[c]:
                    for (t2, r2) in self.sk_hist[o]:
                        if t1 == t2:
                            cs = cosine(r1, r2)
                            if not np.isnan(cs):
                                vs.append(cs)
                if vs:
                    sims.append(float(np.mean(vs)))
            out[c] = float(np.mean(sorted(sims)[-self.p.coord_top:])) if sims else np.nan
        return out

    # ---------------------------------------------------------------- one round
    def step(self, rnd, feats, sketches=None):
        """feats: cid -> {feature: value}; sketches: cid -> sketch vector.  Returns cid -> dict(R, conf, comps, z)."""
        p = self.p
        self._round = rnd
        ids = sorted(feats)
        F = {c: dict(feats[c]) for c in ids}
        if "coord" in self.feats and sketches is not None and len(ids) >= 3:
            q = self._coord({c: sketches[c] for c in ids})
            for c in ids:
                F[c]["coord"] = q[c]
        else:
            for c in ids:
                F[c]["coord"] = np.nan
        # crowd statistics
        med, sig = {}, {}
        for k in self.feats:
            xs = np.array([F[c].get(k, np.nan) for c in ids], dtype=float)
            xs = xs[~np.isnan(xs)]
            if len(xs) >= p.min_crowd:
                med[k] = float(np.median(xs))
                sig[k] = max(1.4826 * float(np.median(np.abs(xs - med[k]))), ABS_FLOOR[k])
            else:
                med[k], sig[k] = np.nan, ABS_FLOOR[k]
        floor = {k: max(ABS_FLOOR[k], 0.5 * sig[k]) for k in self.feats}
        out = {}
        self._pending = {}
        for c in ids:
            raw = {k: F[c].get(k, np.nan) for k in self.feats}
            off = {k: (raw[k] - med[k]) if not np.isnan(med[k]) and not np.isnan(raw[k]) else np.nan for k in self.feats}
            self._pending[c] = (raw, off)
            br = self.base_raw.setdefault(c, EWMABaseline(self.feats, p.warmup, p.alpha, p.quarantine))
            bo = self.base_off.setdefault(c, EWMABaseline(self.feats, p.warmup, p.alpha, p.quarantine))
            zT = br.zscores(raw, floor)
            zH = bo.zscores(off, floor)
            zX = {k: ((raw[k] - med[k]) / sig[k]) if not (np.isnan(raw[k]) or np.isnan(med[k])) else np.nan for k in self.feats}
            zs = {"T": zT, "H": zH, "X": zX}
            comp_s = {}
            for name, fl in p.comps.items():
                vals = [_adverse(k, zs[name][k]) for k in fl if not np.isnan(zs[name][k])]
                comp_s[name] = min(p.cap, max(vals)) if vals else 0.0
            S = sum(p.w.get(n, 1.0) * s for n, s in comp_s.items())
            R = float(1.0 / (1.0 + np.exp(-(S - p.bias) / p.temp)))
            mats = ([bo.maturity()] if "H" in p.comps else []) + ([br.maturity()] if "T" in p.comps else [])
            mat = min(mats) if mats else 1.0
            flags = np.array([s > 2.0 for s in comp_s.values()], dtype=float)
            agree = float(flags.mean() if R > 0.5 else (1 - flags).mean()) if len(flags) else 1.0
            out[c] = {"R": R, "conf": float(mat * (0.5 + 0.5 * agree)), "comps": comp_s, "S": S,
                      "z": {n: {k: (None if np.isnan(v) else float(v)) for k, v in zs[n].items()} for n in zs if n in p.comps}}
        return out

    def commit(self, trusted):
        """trusted: cid -> bool.  Only trusted observations update the baselines (quarantine buffer)."""
        for c, (raw, off) in self._pending.items():
            ok = bool(trusted.get(c, True))
            self.base_raw[c].update(raw, ok)
            self.base_off[c].update(off, ok)

"""Privacy-preserving behavioural monitoring prototype (Aegis-FL phase 2).

WHAT THIS IS.  A small, real secret-sharing protocol among k validators (default 3).  Every hospital secret-shares its
behaviour summary (5 clipped scalars) to the validators; the validators compute, on shares only,
    1. the crowd mean of each feature                (linear: local additions, one opening of the SUM),
    2. each hospital's squared deviation from it     (one Beaver-triple multiplication per value),
    3. the crowd variance of each feature            (opening of the SUM of squared deviations),
    4. one weighted score  M_i = sum_f d_if^2 / sigma_f^2  per hospital (public-constant multiplication, then opening).
Opened values: the crowd means and variances (aggregates), the Beaver masks e, f (uniformly random: reveal nothing) and one
scalar M_i per hospital.  NOT opened: any individual feature value, and the 32-d sketch never leaves the hospital.

Sharing schemes: "additive" (k-of-k; privacy against any k-1 colluding validators, no dropout tolerance) and "shamir"
(t-of-k threshold; tolerates k-t unavailable validators; privacy against t-1 colluding validators).  Beaver multiplication
needs only linearity, so the same code serves both.

WHAT THIS IS NOT.  It is NOT malicious-secure MPC: validators are semi-honest (they follow the protocol and may pool their
views); a validator that deviates corrupts the output undetected.  The offline phase (Beaver triples) uses a trusted dealer
(a stand-in for OT/HE triple generation).  A hospital may still share a FALSE value: sharing hides values, it does not make
them true (see aegis.zkbeh for the one property we can prove).  The revealed score M_i leaks one scalar per hospital per
round to whoever sees the output.  No claim of differential privacy is made for the MPC channel.
"""
import random
import time
from copy import deepcopy

import numpy as np

from .baseline import EWMABaseline
from .behaviour import ADVERSE, DYN, SEM

P = (1 << 61) - 1                 # Mersenne prime field
SCALE = 1 << 14                   # fixed point for feature values
WSCALE = 1 << 16                  # fixed point for the public 1/sigma^2 weights
FEATS = DYN + SEM
CLIP = {"norm": (0.0, 1.5), "cos_prev": (-1.0, 1.0), "cos_agg": (-1.0, 1.0), "dloss": (-0.5, 0.5), "js": (0.0, 0.1)}
DEFAULT = {"norm": 1.0, "cos_prev": 0.5, "cos_agg": 0.5, "dloss": 0.0, "js": 0.0}     # public stand-ins for "undefined"
FLOOR = {"norm": 0.05, "cos_prev": 0.10, "cos_agg": 0.10, "dloss": 0.01, "js": 0.003}


def fp(x):
    return int(round(x * SCALE)) % P


def unfp(v, scale=SCALE):
    v = int(v) % P
    return (v - P if v > P // 2 else v) / scale


class MPC:
    def __init__(self, k=3, t=2, scheme="additive", seed=0):
        assert scheme in ("additive", "shamir") and k >= 2
        self.k, self.t, self.scheme = k, (k if scheme == "additive" else t), scheme
        self.rng = random.Random(seed)
        self.stats = {"elements": 0, "openings": 0, "mults": 0, "shares_in": 0}

    # ---- sharing
    def share(self, x):
        x %= P
        if self.scheme == "additive":
            s = [self.rng.randrange(P) for _ in range(self.k - 1)]
            return s + [(x - sum(s)) % P]
        co = [x] + [self.rng.randrange(P) for _ in range(self.t - 1)]
        return [sum(c * pow(j, i, P) for i, c in enumerate(co)) % P for j in range(1, self.k + 1)]

    def reconstruct(self, sh, parties=None):
        if self.scheme == "additive":
            if parties is not None and len(parties) != self.k:
                raise ValueError("additive sharing needs all validators")
            return sum(sh) % P
        parties = list(range(self.k)) if parties is None else list(parties)
        if len(parties) < self.t:
            raise ValueError("fewer than t validators")
        parties = parties[:self.t]
        tot = 0
        for a in parties:
            num = den = 1
            for b in parties:
                if a != b:
                    num = num * (-(b + 1)) % P
                    den = den * ((a + 1) - (b + 1)) % P
            tot += sh[a] * num * pow(den, -1, P)
        return tot % P

    def open(self, sh, parties=None):
        self.stats["openings"] += 1
        self.stats["elements"] += self.k
        return self.reconstruct(sh, parties)

    # ---- linear operations on shares (local, no communication)
    def add(self, a, b):
        return [(x + y) % P for x, y in zip(a, b)]

    def sub(self, a, b):
        return [(x - y) % P for x, y in zip(a, b)]

    def add_pub(self, a, c):
        if self.scheme == "additive":
            return [(a[0] + c) % P] + list(a[1:])
        return [(x + c) % P for x in a]

    def mul_pub(self, a, c):
        return [x * c % P for x in a]

    def sum(self, shs):
        out = shs[0]
        for s in shs[1:]:
            out = self.add(out, s)
        return out

    # ---- Beaver multiplication (trusted-dealer offline phase)
    def _triple(self):
        a, b = self.rng.randrange(P), self.rng.randrange(P)
        return self.share(a), self.share(b), self.share(a * b % P)

    def mul(self, x, y, parties=None):
        a, b, c = self._triple()
        e = self.open(self.sub(x, a), parties)
        f = self.open(self.sub(y, b), parties)
        z = self.add(c, self.add(self.mul_pub(b, e), self.mul_pub(a, f)))
        self.stats["mults"] += 1
        return self.add_pub(z, e * f % P)


def prepare(feats):
    """Public clipping + stand-ins: bounds any hospital's influence on the crowd statistics."""
    out = {}
    for k in FEATS:
        v = feats.get(k, np.nan)
        lo, hi = CLIP[k]
        out[k] = DEFAULT[k] if v is None or np.isnan(v) else float(min(hi, max(lo, v)))
    return out


def quantise(x, bits):
    """Public coarse quantisation (partial information): `bits` bits over each feature's clipping range."""
    out = {}
    for k, v in x.items():
        lo, hi = CLIP[k]
        L = (1 << bits) - 1
        out[k] = lo + round((v - lo) / (hi - lo) * L) / L * (hi - lo)
    return out


def round_stats(vals, mpc: MPC, parties=None):
    """vals: cid -> {feature: float}.  Runs the protocol; returns crowd mean, std and the per-hospital score M_i (float)."""
    ids = sorted(vals)
    n = len(ids)
    sh = {c: {k: mpc.share(fp(vals[c][k])) for k in FEATS} for c in ids}
    mpc.stats["shares_in"] += n * len(FEATS) * mpc.k
    mpc.stats["elements"] += n * len(FEATS) * mpc.k
    mu, mu_int = {}, {}
    for k in FEATS:
        s = mpc.open(mpc.sum([sh[c][k] for c in ids]), parties)
        mu_int[k] = int(round(unfp(s) / n * SCALE)) % P            # public fixed-point mean
        mu[k] = unfp(mu_int[k])
    D = {}
    for c in ids:
        for k in FEATS:
            d = mpc.add_pub(sh[c][k], (-mu_int[k]) % P)            # shares of x - mu (signed)
            D[c, k] = mpc.mul(d, d, parties)                       # shares of (x - mu)^2, scale SCALE^2
    sig = {}
    for k in FEATS:
        v = unfp(mpc.open(mpc.sum([D[c, k] for c in ids]), parties), SCALE * SCALE) / n
        sig[k] = max(float(np.sqrt(max(v, 0.0))), FLOOR[k])
    W = {k: int(round(WSCALE / sig[k] ** 2)) for k in FEATS}
    M = {}
    for c in ids:
        tot = mpc.sum([mpc.mul_pub(D[c, k], W[k]) for k in FEATS])
        M[c] = unfp(mpc.open(tot, parties), SCALE * SCALE * WSCALE)
    return {"mu": mu, "sigma": sig, "M": M}


def plain_stats(vals):
    """The same quantities in clear floating point (reference for the equivalence test and the 'no-MPC' comparison)."""
    ids = sorted(vals)
    n = len(ids)
    mu = {k: float(np.mean([vals[c][k] for c in ids])) for k in FEATS}
    sig = {k: max(float(np.sqrt(np.mean([(vals[c][k] - mu[k]) ** 2 for c in ids]))), FLOOR[k]) for k in FEATS}
    M = {c: float(sum((vals[c][k] - mu[k]) ** 2 / sig[k] ** 2 for k in FEATS)) for c in ids}
    return {"mu": mu, "sigma": sig, "M": M}


class MPCDetector:
    """Drop-in for aegis.detector.Detector (same step / commit interface), but its only inputs are the five clipped scalars,
    and only crowd aggregates and one score per hospital are ever revealed.  Two families on the revealed score:
        X  crowd offset:   s = sqrt(M_i / F)  (RMS standardised deviation, two-sided)
        H  own history:    adverse z of s against the hospital's own EWMA baseline of s (quarantined).
    """

    def __init__(self, params=None, use_mpc=True, scheme="additive", k=3, t=2, seed=0, quant_bits=None, feats=None):
        p = dict(w_X=1.0, w_H=1.0, bias=3.0, temp=0.8, cap=8.0, gain=1.0, warmup=3, alpha=0.3, min_crowd=4)
        p.update(params or {})
        self.p, self.use_mpc, self.quant_bits = p, use_mpc, quant_bits
        self.mpc = MPC(k=k, t=t, scheme=scheme, seed=seed)
        self.base = {}
        self._pending = {}
        self.time_s = 0.0

    def step(self, rnd, feats, sketches=None):
        p = self.p
        ids = sorted(feats)
        vals = {c: prepare(feats[c]) for c in ids}
        if self.quant_bits:
            vals = {c: quantise(v, self.quant_bits) for c, v in vals.items()}
        t0 = time.perf_counter()
        if len(ids) >= p["min_crowd"]:
            st = round_stats(vals, self.mpc) if self.use_mpc else plain_stats(vals)
        else:
            st = {"M": {c: 0.0 for c in ids}}
        self.time_s += time.perf_counter() - t0
        out, F = {}, len(FEATS)
        self._pending = {}
        for c in ids:
            s = float(np.sqrt(max(st["M"][c], 0.0) / F)) * p["gain"]
            self._pending[c] = {"s": s}
            b = self.base.setdefault(c, EWMABaseline(["s"], p["warmup"], p["alpha"], True))
            zH = b.zscores({"s": s}, {"s": 0.25})["s"]
            sX = min(p["cap"], s)
            sH = 0.0 if zH is None or np.isnan(zH) else min(p["cap"], max(0.0, zH))
            S = p["w_X"] * sX + p["w_H"] * sH
            R = float(1.0 / (1.0 + np.exp(-(S - p["bias"]) / p["temp"])))
            flags = np.array([sX > 2.0, sH > 2.0], dtype=float)
            agree = float(flags.mean() if R > 0.5 else (1 - flags).mean())
            out[c] = {"R": R, "conf": float(b.maturity() * (0.5 + 0.5 * agree)), "comps": {"X": sX, "H": sH}, "S": S}
        return out

    def commit(self, trusted):
        for c, obs in self._pending.items():
            self.base[c].update(obs, bool(trusted.get(c, True)))

    # overhead accounting (field elements are 8 bytes)
    def cost(self):
        return {"bytes": 8 * self.mpc.stats["elements"], **self.mpc.stats, "seconds": self.time_s}

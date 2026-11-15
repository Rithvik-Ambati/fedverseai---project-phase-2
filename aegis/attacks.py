"""Aegis adversaries (extends, never replaces, fedsec/attacks.py).

Every adversary returns a CLIPPED update (||u|| <= C) unless its name says otherwise, i.e. it satisfies the bound that
the existing norm audit / ZK norm proof checks -- the interesting regime where the original system is blind.

kind                what it does
labelflip           trains on a fraction `frac` of flipped labels (intensity sweep)
drift               ramps from honest to fully flipped over `ramp` rounds (gradual drift)
sleeper             honest until `start`, then label flip
signflip            -u/|u| * scale * C   (scale > 1 violates the bound and is caught by the old audits)
replace             model replacement within the norm bound: heads straight for a converged flipped-label model,
                    update saturates the bound
backdoor            fraction of local negatives get a trigger on one feature and label 1
mimic               adaptive: picks the strongest poison mix whose behaviour stays within `zs` own-history sigmas
                    (level "dyn": norm, cos_prev, cos_agg; level "full": also dloss and js, which it can compute from the
                    public validation set).  Knows the detector's features, NOT the other hospitals' updates.
collude             k hospitals share an anti-consensus direction (+ small private noise); optional alternation
shift (BENIGN)      honest hospital whose label prior changes suddenly (drops negatives): false-positive stress test
Any adversary can set lie=True: it also trains honestly and REPORTS the honest update's behaviour summary
(only an audit that opens the committed update can expose that).
"""
from dataclasses import dataclass, field

import numpy as np

from fedsec.model import get_flat, local_train, set_flat

from .behaviour import cosine, hospital_features


@dataclass
class Ctx:
    r: int
    cid: int
    w: np.ndarray
    work: object
    client: object
    cfg: object
    prev_agg: object
    probe: object
    prev_update: object = None
    _cache: dict = field(default_factory=dict)

    def train(self, X, y, epochs=None, tag=0):
        cfg = self.cfg
        set_flat(self.work, self.w)
        local_train(self.work, X, y, epochs or cfg.local_epochs, cfg.lr_local,
                    seed=cfg.seed * 1000 + self.r * 10 + self.cid + tag)
        return clip(get_flat(self.work) - self.w, cfg.clip)

    def honest(self):
        if "h" not in self._cache:
            self._cache["h"] = self.train(self.client.Xtr, self.client.ytr)
        return self._cache["h"]

    def flipped(self, frac=1.0, epochs=None):
        rng = np.random.RandomState(self.cfg.seed * 7919 + self.cid * 31 + self.r)
        y = self.client.ytr.copy()
        k = int(round(frac * len(y)))
        idx = rng.permutation(len(y))[:k]
        y[idx] = 1.0 - y[idx]
        return self.train(self.client.Xtr, y, epochs=epochs, tag=1)


def clip(u, C):
    n = np.linalg.norm(u)
    return u * min(1.0, C / (n + 1e-12))


class Adversary:
    kind = "base"
    malicious = True

    def __init__(self, start=0, end=None, lie=False):
        self.start, self.end, self.lie = start, end, lie

    def active(self, r):
        return r >= self.start and (self.end is None or r <= self.end)

    def is_attacking(self, r, cid=None):
        return self.malicious and self.active(r)

    def update(self, ctx):
        return ctx.honest()

    def reported(self, ctx, u):
        """Update the hospital CLAIMS in its behaviour summary (differs from u only if lie=True)."""
        return ctx.honest() if (self.lie and self.active(ctx.r)) else u


class Honest(Adversary):
    kind, malicious = "honest", False


class LabelFlip(Adversary):
    kind = "labelflip"

    def __init__(self, frac=1.0, **kw):
        super().__init__(**kw)
        self.frac = frac

    def update(self, ctx):
        return ctx.flipped(self.frac) if self.active(ctx.r) else ctx.honest()


class Drift(Adversary):
    kind = "drift"

    def __init__(self, ramp=8, **kw):
        super().__init__(**kw)
        self.ramp = ramp

    def update(self, ctx):
        if not self.active(ctx.r):
            return ctx.honest()
        lam = min(1.0, (ctx.r - self.start + 1) / self.ramp)
        h, f = ctx.honest(), ctx.flipped(1.0)
        return clip((1 - lam) * h + lam * f, ctx.cfg.clip)


class Sleeper(LabelFlip):
    kind = "sleeper"

    def __init__(self, start=6, frac=1.0, **kw):
        super().__init__(frac=frac, start=start, **kw)


class SignFlip(Adversary):
    kind = "signflip"

    def __init__(self, scale=1.0, **kw):
        super().__init__(**kw)
        self.scale = scale

    def update(self, ctx):
        if not self.active(ctx.r):
            return ctx.honest()
        h = ctx.honest()
        return -h / (np.linalg.norm(h) + 1e-12) * self.scale * ctx.cfg.clip


class Replace(Adversary):
    kind = "replace"

    def update(self, ctx):
        if not self.active(ctx.r):
            return ctx.honest()
        tgt = ctx.train(ctx.client.Xtr, 1.0 - ctx.client.ytr, epochs=4 * ctx.cfg.local_epochs, tag=2)
        return tgt / (np.linalg.norm(tgt) + 1e-12) * ctx.cfg.clip


class Backdoor(Adversary):
    kind = "backdoor"

    def __init__(self, frac=0.5, feature=4, value=4.0, target=1.0, **kw):
        super().__init__(**kw)
        self.frac, self.feature, self.value, self.target = frac, feature, value, target

    def poisoned_data(self, ctx):
        X, y = ctx.client.Xtr.copy(), ctx.client.ytr.copy()
        rng = np.random.RandomState(ctx.cfg.seed * 104729 + ctx.cid)
        cand = np.where(y != self.target)[0]
        sel = rng.permutation(cand)[:int(round(self.frac * len(cand)))]
        X2, y2 = X[sel].copy(), np.full(len(sel), self.target, dtype=y.dtype)
        X2[:, self.feature] = self.value
        return np.vstack([X, X2]), np.concatenate([y, y2])

    def update(self, ctx):
        if not self.active(ctx.r):
            return ctx.honest()
        X, y = self.poisoned_data(ctx)
        return ctx.train(X, y, tag=3)

    def apply_trigger(self, X):
        X = X.copy()
        X[:, self.feature] = self.value
        return X


class Mimic(Adversary):
    """Adaptive stealth attacker (see module doc).  It tracks the statistics of what it has itself submitted."""
    kind = "mimic"

    def __init__(self, level="dyn", zs=1.5, grid=11, **kw):
        super().__init__(**kw)
        self.level, self.zs, self.grid = level, zs, grid
        self.hist = []                      # features of its own past submissions
        self.last = None

    def _feats(self, ctx, u):
        return hospital_features(u, ctx.w, ctx.work, ctx.probe, ctx.cfg.clip, u_prev=self.last, agg_prev=ctx.prev_agg)

    def _ok(self, f):
        keys = ["norm", "cos_prev", "cos_agg"] + (["dloss", "js"] if self.level == "full" else [])
        floors = {"norm": 0.03, "cos_prev": 0.08, "cos_agg": 0.08, "dloss": 0.01, "js": 0.003}
        H = self.hist[-6:]
        for k in keys:
            xs = np.array([h[k] for h in H if not np.isnan(h[k])])
            if len(xs) < 2 or np.isnan(f[k]):
                continue
            if abs(f[k] - xs.mean()) > self.zs * max(xs.std(), floors[k]):
                return False
        return True

    def update(self, ctx):
        h = ctx.honest()
        if not self.active(ctx.r) or len(self.hist) < 3:
            u = h
        else:
            fl = ctx.flipped(1.0)
            norm_ref = float(np.mean([x["norm"] for x in self.hist[-6:]])) * ctx.cfg.clip
            u = h
            for lam in np.linspace(1.0, 0.0, self.grid):
                cand = (1 - lam) * h + lam * fl
                cand = cand / (np.linalg.norm(cand) + 1e-12) * min(norm_ref, ctx.cfg.clip)
                if self._ok(self._feats(ctx, cand)):
                    u = cand
                    break
        self.hist.append(self._feats(ctx, u))
        self.last = u
        return u


class CollusionGroup:
    """Shared state of k colluding hospitals.  Anti-consensus direction s = -mean(honest updates of the colluders)."""

    def __init__(self, members, alpha=0.3, alternate=False, start=0, seed=0):
        self.members, self.alpha, self.alternate, self.start, self.seed = sorted(members), alpha, alternate, start, seed
        self.clients = {}
        self._shared = {}

    def attacking(self, cid, r):
        if r < self.start:
            return False
        if not self.alternate:
            return True
        return self.members.index(cid) % 2 == r % 2

    def shared(self, ctx_factory, r):
        if r not in self._shared:
            hs = [ctx_factory(c).honest() for c in self.members]
            m = -np.mean(hs, axis=0)
            self._shared[r] = m / (np.linalg.norm(m) + 1e-12)
        return self._shared[r]


class Collude(Adversary):
    kind = "collude"

    def __init__(self, group, ctx_factory, **kw):
        super().__init__(**kw)
        self.group, self.ctx_factory = group, ctx_factory

    def active(self, r):
        return r >= self.group.start

    def is_attacking(self, r, cid=None):
        return self.group.attacking(cid, r)

    def update(self, ctx):
        if not self.group.attacking(ctx.cid, ctx.r):
            return ctx.honest()
        s = self.group.shared(self.ctx_factory, ctx.r)
        rng = np.random.RandomState(self.group.seed * 977 + ctx.cid * 13 + ctx.r)
        e = rng.normal(size=s.shape)
        e -= e.dot(s) * s
        e /= np.linalg.norm(e) + 1e-12
        a = self.group.alpha
        return (np.cos(a) * s + np.sin(a) * e) * ctx.cfg.clip


class Shift(Adversary):
    """Benign legitimate label-prior shift (e.g. an outbreak): from `start` the hospital sees mostly positives."""
    kind, malicious = "shift", False

    def __init__(self, pos_frac=0.85, **kw):
        super().__init__(**kw)
        self.pos_frac = pos_frac

    def update(self, ctx):
        if not self.active(ctx.r):
            return ctx.honest()
        X, y = ctx.client.Xtr, ctx.client.ytr
        pos, neg = np.where(y == 1)[0], np.where(y == 0)[0]
        keep_neg = int(len(pos) * (1 - self.pos_frac) / self.pos_frac)
        rng = np.random.RandomState(ctx.cfg.seed * 31 + ctx.cid)
        idx = np.concatenate([pos, rng.permutation(neg)[:max(1, keep_neg)]])
        return ctx.train(X[idx], y[idx], tag=4)


def build_adversaries(spec, ctx_factory=None, seed=0):
    """spec: {cid: ("labelflip", {"frac": 0.5, ...})}  ->  {cid: Adversary}.
    ("collude", {"members": [..], "alpha":.., "alternate":.., "start":..}) is expanded for every member."""
    out, groups = {}, {}
    for cid, (kind, kw) in spec.items():
        kw = dict(kw)
        if kind == "collude":
            key = tuple(sorted(kw["members"]))
            if key not in groups:
                groups[key] = CollusionGroup(key, kw.get("alpha", 0.3), kw.get("alternate", False), kw.get("start", 0), seed)
            out[cid] = Collude(groups[key], ctx_factory, lie=kw.get("lie", False))
            continue
        cls = {"labelflip": LabelFlip, "drift": Drift, "sleeper": Sleeper, "signflip": SignFlip, "replace": Replace,
               "backdoor": Backdoor, "mimic": Mimic, "shift": Shift, "honest": Honest}[kind]
        out[cid] = cls(**kw)
    return out

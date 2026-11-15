"""Hospital-specific EWMA baselines with a quarantine buffer.

Each hospital keeps its own mean/variance per feature.  Initialisation is robust (median / MAD of the first
`warmup` trusted observations).  After that the baseline is an exponentially weighted moving average.

QUARANTINE: an observation made in a round the trust layer did not rate Trusted is *not* allowed to update the
baseline (it goes to a counter only).  This stops a sleeper from slowly dragging its own baseline toward the attack
(`quarantine=False` is kept as an ablation).
"""
import numpy as np


class EWMABaseline:
    def __init__(self, names, warmup=3, alpha=0.3, quarantine=True):
        self.names, self.warmup, self.alpha, self.quarantine = list(names), warmup, alpha, quarantine
        self.buf = []
        self.mu = None
        self.var = None
        self.n_trusted = 0
        self.n_quarantined = 0

    @property
    def ready(self):
        return self.mu is not None

    def maturity(self):
        return min(1.0, self.n_trusted / float(self.warmup + 3))

    def zscores(self, obs, floor):
        """obs, floor: dicts name -> float.  Returns dict name -> z (nan when not defined)."""
        out = {}
        for k in self.names:
            v = obs.get(k, np.nan)
            if not self.ready or v is None or np.isnan(v) or np.isnan(self.mu[k]):
                out[k] = np.nan
                continue
            sd = max(np.sqrt(self.var[k]), floor.get(k, 0.0))
            out[k] = (v - self.mu[k]) / max(sd, 1e-9)
        return out

    def update(self, obs, trusted=True):
        if not trusted and self.quarantine:
            self.n_quarantined += 1
            return
        self.n_trusted += 1
        if not self.ready:
            self.buf.append({k: obs.get(k, np.nan) for k in self.names})
            if len(self.buf) >= self.warmup:
                self.mu, self.var = {}, {}
                for k in self.names:
                    xs = np.array([b[k] for b in self.buf], dtype=float)
                    xs = xs[~np.isnan(xs)]
                    if len(xs) == 0:
                        self.mu[k], self.var[k] = np.nan, 0.0
                    else:
                        m = float(np.median(xs))
                        self.mu[k] = m
                        self.var[k] = (1.4826 * float(np.median(np.abs(xs - m)))) ** 2
            return
        a = self.alpha
        for k in self.names:
            v = obs.get(k, np.nan)
            if v is None or np.isnan(v):
                continue
            if np.isnan(self.mu[k]):
                self.mu[k], self.var[k] = v, 0.0
                continue
            diff = v - self.mu[k]
            self.mu[k] += a * diff
            self.var[k] = (1 - a) * (self.var[k] + a * diff * diff)

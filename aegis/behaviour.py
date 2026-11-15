"""Per-hospital behavioural features (computed hospital-side from the CLIPPED, noise-free local update).

feature        meaning                                                         adverse direction
norm           ||u||_2 / C  (clipped update norm, fraction of the bound)         two-sided
cos_prev       cosine to the hospital's own previous update                     drop
cos_agg        cosine to the previous committed aggregate direction             drop
dloss          change of public-validation loss if u is applied to the model    increase
js             mean Jensen-Shannon divergence of the predictions on a public     increase (movement)
               synthetic probe set, before vs after applying u

The probe set is label-free Gaussian noise in the standardised feature space (public, fixed seed), so evaluating
it reveals nothing about any hospital's data.  `dloss` uses the server-held public validation set that the original
system already uses for its validation gate.
"""
import numpy as np

from fedsec.model import per_sample_loss, predict_logits, set_flat

FEATURES = ["norm", "cos_prev", "cos_agg", "dloss", "js"]
ADVERSE = {"norm": 0, "cos_prev": -1, "cos_agg": -1, "dloss": +1, "js": +1}   # 0 => two-sided
DYN = ["norm", "cos_prev", "cos_agg"]
SEM = ["dloss", "js"]


def cosine(a, b):
    na, nb = np.linalg.norm(a), np.linalg.norm(b)
    if na < 1e-12 or nb < 1e-12:
        return np.nan
    return float(np.dot(a, b) / (na * nb))


def _sig(z):
    return 1.0 / (1.0 + np.exp(-z))


def js_bernoulli(p, q, eps=1e-9):
    """Mean Jensen-Shannon divergence between element-wise Bernoulli(p) and Bernoulli(q) (natural log, <= ln 2)."""
    p, q = np.clip(p, eps, 1 - eps), np.clip(q, eps, 1 - eps)
    m = 0.5 * (p + q)

    def kl(a, b):
        return a * np.log(a / b) + (1 - a) * np.log((1 - a) / (1 - b))
    return float(np.mean(0.5 * kl(p, m) + 0.5 * kl(q, m)))


class Probe:
    """Public evaluation material: validation set + synthetic probe inputs + the JL sketch matrix."""

    def __init__(self, Xva, yva, n_in, d, seed=0, n_probe=64, sketch_dim=32):
        self.Xva, self.yva = Xva, yva
        rng = np.random.RandomState(12345 + seed)
        self.Xp = rng.normal(0.0, 1.0, size=(n_probe, n_in))
        k = min(d, sketch_dim)
        self.P = rng.normal(0.0, 1.0 / np.sqrt(k), size=(k, d))   # public random projection (Johnson-Lindenstrauss)
        # trigger-scan probes: the public probe set with ONE input feature j pushed to +TRIG (backdoor-trigger sensitivity)
        self.Xt = []
        for j in range(n_in):
            X = self.Xp.copy()
            X[:, j] = TRIG
            self.Xt.append(X)

    def val_loss(self, model, w):
        set_flat(model, w)
        return float(per_sample_loss(model, self.Xva, self.yva).mean())

    def probs(self, model, w):
        set_flat(model, w)
        return _sig(predict_logits(model, self.Xp))


TRIG = 4.0


def _trig_probs(model, probe, w):
    set_flat(model, w)
    return np.array([float(_sig(predict_logits(model, X)).mean()) for X in probe.Xt])


def hospital_features(u, w, model, probe, clip, u_prev=None, agg_prev=None, base_loss=None, base_p=None, base_trig=None):
    """Features of one update u applied at global model w."""
    if base_loss is None:
        base_loss = probe.val_loss(model, w)
    if base_p is None:
        base_p = probe.probs(model, w)
    f = {
        "norm": float(np.linalg.norm(u) / max(clip, 1e-12)),
        "cos_prev": cosine(u, u_prev) if u_prev is not None else np.nan,
        "cos_agg": cosine(u, agg_prev) if agg_prev is not None else np.nan,
        "dloss": probe.val_loss(model, w + u) - base_loss,
        "js": js_bernoulli(base_p, probe.probs(model, w + u)),
    }
    if base_trig is not None:
        # backdoor-trigger sensitivity: largest shift (over input features j) of the mean prediction on probes with
        # feature j pushed to +4, caused by applying u, in excess of the typical shift over all features
        sh = np.abs(_trig_probs(model, probe, w + u) - base_trig)
        f["trig"] = float(sh.max() - np.median(sh))
    return f


def sketch(probe, u):
    return probe.P @ u

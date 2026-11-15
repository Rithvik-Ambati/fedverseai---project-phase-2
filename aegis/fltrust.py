"""FLTrust (Cao et al., NDSS 2021), implemented faithfully as a comparison baseline.

ASSUMPTION (different from our system): the server owns a small clean ROOT dataset and computes a root update g0 on it
every round.  Here the root set is the same 8 % public validation carve-out that Aegis-FL's semantic verification uses,
so both systems get exactly the same public data.  FLTrust needs the server to see every individual update (no secure
aggregation) and has no differential privacy; both are properties of the original method.

  TS_i = ReLU(cos(g_i, g0));   g~_i = ||g0|| / ||g_i|| * g_i;   g = sum_i TS_i g~_i / sum_i TS_i;   w <- w + g
"""
from types import SimpleNamespace

import numpy as np

from fedsec.model import evaluate, predict_logits, set_flat

from . import attacks as A
from .adapter import AegisConfig, AegisFederation
from .behaviour import cosine


def run_fltrust(cfg_kwargs):
    kw = dict(cfg_kwargs)
    kw.update(aegis=False, ledger=False, dp="none", secagg=False)
    f = AegisFederation(AegisConfig(**kw))
    cfg = f.cfg
    root = SimpleNamespace(Xtr=f.Xva, ytr=f.yva)
    scores = []
    for r in range(cfg.rounds):
        f._round, f._w_pre = r, f.w.copy()
        ups = {}
        for c in f.clients:
            ctx = f._ctx(c.cid, r)
            adv = f.adv.get(c.cid)
            ups[c.cid] = adv.update(ctx) if adv else ctx.honest()
        g0 = A.Ctx(r, 10_000, f.w.copy(), f.work, root, cfg, None, f.probe).honest()
        ts, g = {}, np.zeros_like(g0)
        for cid, u in ups.items():
            cs = cosine(u, g0)
            ts[cid] = max(0.0, 0.0 if np.isnan(cs) else cs)
            g += ts[cid] * np.linalg.norm(g0) / (np.linalg.norm(u) + 1e-12) * u
        tot = sum(ts.values())
        if tot > 0:
            f.w = f.w + g / tot
        set_flat(f.model, f.w)
        scores.append(ts)
    m = evaluate(f.model, f.Xte, f.yte)
    out = {"acc": m["acc"], "auc": m["auc"]}
    bd = [a for a in f.adv.values() if a.kind == "backdoor"]
    if bd:
        Xneg = f.Xte[f.yte == 0]
        out["asr"] = float((predict_logits(f.model, bd[0].apply_trigger(Xneg)) > 0).mean())
        out["clean_fp"] = float((predict_logits(f.model, Xneg) > 0).mean())
    return out

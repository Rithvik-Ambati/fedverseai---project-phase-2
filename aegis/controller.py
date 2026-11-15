"""Audit controller: per-hospital audit probability a_i = f(risk, confidence) under a total budget.

The policy for round r is computed from information available at the END of round r-1, hashed, and (on chain) committed
BEFORE the round's commitments are posted; the audit draw itself still uses the post-commitment public beacon, so the
policy fixes *probabilities*, never *outcomes*.

  a_i = a_min + (a_max - a_min) * R_i^gamma * (0.5 + 0.5 * conf_i)          (risk-proportional)
  SUSPICIOUS hospitals are forced to a_i = 1 (verification pending)
  the total  sum_i a_i  is rescaled with a common shift (water-filling) to EXACTLY  budget * n  when possible, so that an
  adaptive policy and a fixed-rate comparator spend the same number of expected audits.

The comparator `fixed_policy` gives every hospital the same probability.
"""
import hashlib
import json

import numpy as np

from .trust import SUSPICIOUS


def fixed_policy(cids, rate):
    return {c: float(rate) for c in cids}


def adaptive_policy(cids, risk, conf, states, budget, a_min=0.02, a_max=0.9, gamma=1.0):
    n = len(cids)
    forced = {c for c in cids if states.get(c) == SUSPICIOUS}
    base = {}
    for c in cids:
        R, k = risk.get(c, 0.0), conf.get(c, 0.0)
        base[c] = a_min + (a_max - a_min) * (R ** gamma) * (0.5 + 0.5 * k)
    target = budget * n - len(forced)                      # expected audits left after forced verifications
    free = [c for c in cids if c not in forced]
    out = {c: 1.0 for c in forced}
    if free:
        target = max(target, 0.0)
        lo, hi = -1.0, 1.0
        for _ in range(60):                                # bisection on the common shift lambda
            lam = 0.5 * (lo + hi)
            s = sum(min(a_max, max(a_min, base[c] + lam)) for c in free)
            lo, hi = (lam, hi) if s < target else (lo, lam)
        lam = 0.5 * (lo + hi)
        for c in free:
            out[c] = float(min(a_max, max(a_min, base[c] + lam)))
    return out


def policy_hash(rnd, probs, states, eps_spend=0.0, model_hash=""):
    """P = H(round, risk-state, policy, eps-spend, model-hash) -- the record the contract extension commits."""
    body = {"round": rnd, "states": {str(k): states.get(k) for k in sorted(probs)},
            "policy": {str(k): round(probs[k], 6) for k in sorted(probs)}, "eps": round(eps_spend, 9), "model": model_hash}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()

"""STEP 4 measurement: gas and latency of the Aegis-FL policy calls on the real EVM chain(s).

Same federation, seed and attacker with and without the policy contract calls; gas comes from the EVM receipts
(EVMChain.tx_log), latency is wall-clock per round.  Writes results/aegis/chain_policy.csv  (one row per method per backend)
and chain_policy_rounds.csv (per-round latency).   usage: python chain_policy.py [evm] [besu]
"""
import sys
import time
from collections import defaultdict

import pandas as pd

import common as C
from aegis.adapter import AegisConfig, AegisFederation
from aegis.scenarios import scenario

POLICY_METHODS = ["setPolicyBounds", "commitPolicy", "recordRisk", "quarantineHospital", "restoreHospital", "allocateAudit",
                  "reportVerification", "verifyPolicy", "chargeBehaviour"]


def one(chain, with_policy, rounds=8, n=8, seed=0):
    kw = C.base_cfg(n=n, T=rounds, seed=seed, chain=chain, adv=scenario("flip100", n))
    if with_policy:
        kw.update(C.full_kw(), chain_policy=True)
    else:
        kw.update(aegis=False)
    f = AegisFederation(AegisConfig(**kw))
    t0 = time.time()
    res = f.run()
    wall = time.time() - t0
    calls = defaultdict(lambda: [0, 0])
    for tx in f.contract.tx_log:
        calls[tx["method"]][0] += 1
        calls[tx["method"]][1] += tx["gas"]
    checks = getattr(f, "policy_checks", [])
    return f, res, wall, calls, checks


if __name__ == "__main__":
    backends = sys.argv[1:] or ["evm"]
    rows, rounds_rows = [], []
    for chain in backends:
        try:
            _, rb, wb, cb, _ = one(chain, False)
            f, rp, wp, cp, checks = one(chain, True)
        except Exception as e:                     # e.g. Besu not available on this machine
            print("backend", chain, "failed:", repr(e)[:200])
            continue
        R = 8
        tot_b = sum(g for _, g in cb.values())
        tot_p = sum(g for _, g in cp.values())
        for m in POLICY_METHODS:
            if m in cp:
                c, g = cp[m]
                rows.append({"backend": chain, "method": m, "calls": c, "gas_total": g, "gas_per_call": round(g / c),
                             "gas_per_round": round(g / R)})
        rows.append({"backend": chain, "method": "TOTAL base platform (no policy)", "calls": sum(c for c, _ in cb.values()),
                     "gas_total": tot_b, "gas_per_call": "", "gas_per_round": round(tot_b / R)})
        rows.append({"backend": chain, "method": "TOTAL with policy contract", "calls": sum(c for c, _ in cp.values()),
                     "gas_total": tot_p, "gas_per_call": "", "gas_per_round": round(tot_p / R)})
        rounds_rows.append({"backend": chain, "wall_s_base": wb, "wall_s_policy": wp, "ms_per_round_base": 1000 * wb / R,
                            "ms_per_round_policy": 1000 * wp / R, "policy_checks_ok": sum(1 for c in checks if c[1]),
                            "policy_checks": len(checks), "banned_base": len(rb["banned"]), "banned_policy": len(rp["banned"])})
        print(chain, "done", rounds_rows[-1])
    C.save(pd.DataFrame(rows), "chain_policy")
    C.save(pd.DataFrame(rounds_rows), "chain_policy_rounds")

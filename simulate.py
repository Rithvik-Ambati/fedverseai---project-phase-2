"""One-command simulation of Aegis-FL on the secure federated learning platform.

    python simulate.py                                   # flip100 attacker, 8 hospitals: Original vs Aegis-FL vs Aegis-FL Phase 2
    python simulate.py --attack backdoor --hospitals 16
    python simulate.py --attack honest                   # no attacker: shows the false-positive side
    python simulate.py --system aegis2 --monitor mpc     # Phase 2 with the secret-shared (3-validator) monitor
    python simulate.py --list                            # list the attack scenarios

Each run trains a model over UCI Heart Disease split across hospitals, with distributed DP, commitments and the (simulated)
ledger. It prints, per round, the trust state of every attacker, and at the end a summary per system. The detector, trust
and audit parameters are the tuned ones stored in results/aegis/chosen_weights.json and results/aegis2/chosen_weights2.json.
"""
import argparse
import os
import sys
import time
import warnings

warnings.filterwarnings("ignore")
ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "experiments", "aegis"))
sys.path.insert(0, os.path.join(ROOT, "experiments", "aegis2"))

import numpy as np                                                     # noqa: E402

import common as C1                                                    # noqa: E402
import common2 as C2                                                   # noqa: E402
from aegis.adapter import AegisConfig, AegisFederation                 # noqa: E402
from aegis.metrics import run_metrics                                  # noqa: E402
from aegis.scenarios import ATTACK_START, attacker_ids, scenario       # noqa: E402

SCENARIOS = ["honest", "shift", "flip100", "flip50", "flip25", "signflip1", "replace", "sleeper", "drift", "backdoor",
             "mimic_dyn", "collude", "collude_alt", "flip100_lie", "flip100_liefeat", "backdoor_liefeat"]


def _ch2():
    import json
    return json.load(open(os.path.join(ROOT, "results", "aegis2", "chosen_weights2.json")))


def systems(monitor):
    p1 = C1.full_kw()                                       # Phase-1 Aegis-FL exactly as tuned
    w = _ch2()
    p2 = C1.full_kw(variant="V5_trig")                      # Phase 2: trigger feature + early intervention + adaptive DP + ZK sketch proof
    p2["det"] = {k: w["V5_trig"]["params"][k] for k in ("w", "bias")}
    p2.update(extra_feat=True, unc_audit=1.0, zk_sketch=True, adp="backload", adp_kw=dict(p=1.0))
    if monitor == "mpc":
        p2.update(detector="mpc", det=w["mpc"]["params"])
    return {"original": ("Original platform (SecAgg + DP + ledger)", dict(aegis=False)),
            "aegis": ("Aegis-FL (Phase 1)", p1),
            "aegis2": ("Aegis-FL Phase 2" + (" (secret-shared monitor)" if monitor == "mpc" else ""), p2)}


SHORT = {"trusted": "T", "uncertain": "U", "suspicious": "S", "": "."}


def run_one(label, kw, args):
    spec = scenario(args.attack, args.hospitals)
    cfg = AegisConfig(**{**C2.cfg_kw(n=args.hospitals, T=args.rounds, seed=args.seed, eps=args.eps, **kw), "adv": spec})
    t0 = time.time()
    fed = AegisFederation(cfg)
    res = fed.run()
    m = run_metrics(res, spec, args.hospitals, ATTACK_START)
    m["wall_s"] = time.time() - t0
    m["eps_max"] = float(max(res["eps"].values()))
    print(f"\n=== {label} ===")
    alog = res["aegis"]["alog"]
    A = attacker_ids(spec)
    if not kw.get("aegis", False):
        print("  no behaviour monitor in this system: an in-bound attacker is never flagged or banned")
    elif alog and A:
        print("trust state of each attacker per round (T trusted, U uncertain, S suspicious, X banned, * audited, ! failed verification)")
        print("  round      : " + " ".join(f"{r:<2}" for r in range(args.rounds)))
        for c in A:
            row = [r for r in alog if r["cid"] == c]
            cells = []
            for r in row:
                s = "X" if r["banned"] else SHORT.get(r["state"], "?")
                s += "!" if r["audit_failed"] else ("*" if r["audited"] else " ")
                cells.append(s)
            print(f"  hospital {c:>2}: " + " ".join(cells))
        print(f"  (attack starts in round {ATTACK_START})")
    else:
        print("  no attacker in this scenario")
    return m


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--attack", default="flip100", choices=SCENARIOS)
    ap.add_argument("--hospitals", type=int, default=8)
    ap.add_argument("--rounds", type=int, default=14)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--eps", type=float, default=8.0, help="privacy budget per hospital (default 8)")
    ap.add_argument("--system", default="all", choices=["all", "original", "aegis", "aegis2"])
    ap.add_argument("--monitor", default="plaintext", choices=["plaintext", "mpc"], help="Phase-2 monitor")
    ap.add_argument("--list", action="store_true", help="list the attack scenarios and exit")
    args = ap.parse_args()
    if args.list:
        print("\n".join(SCENARIOS))
        return
    S = systems(args.monitor)
    keys = list(S) if args.system == "all" else [args.system]
    print(f"Simulation: attack={args.attack}, hospitals={args.hospitals}, rounds={args.rounds}, seed={args.seed}, eps budget={args.eps}")
    rows = [(S[k][0], run_one(S[k][0], S[k][1], args)) for k in keys]
    print("\n=== summary ===")
    hdr = f"{'system':<52}{'accuracy':>9}{'att. flagged':>13}{'att. banned':>12}{'honest FP flag':>15}{'audits/rnd':>11}{'max eps':>8}{'time s':>7}"
    print(hdr)
    print("-" * len(hdr))
    f = lambda v, p=2: "--" if v is None or (isinstance(v, float) and np.isnan(v)) else f"{v:.{p}f}"  # noqa: E731
    for name, m in rows:
        print(f"{name:<52}{f(m.get('acc'), 3):>9}{f(m.get('det_flag')):>13}{f(m.get('det_ban')):>12}{f(m.get('fp_flag_rate'), 3):>15}"
              f"{f(m.get('audits_per_round')):>11}{f(m.get('eps_max')):>8}{f(m.get('wall_s'), 1):>7}")
    print("\nOne seed is one sample: the reported results average 20 seeds (experiments/aegis*/run*.py).")
    print("max eps can sit slightly above the budget after a ban: the distributed noise is then shared by fewer hospitals (a stated limitation).")


if __name__ == "__main__":
    main()

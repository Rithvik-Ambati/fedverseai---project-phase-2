"""Engine for the Aegis-FL demo: run one scenario on one system, reduce the result to plain JSON, cache it.

    python aegis_demo.py            # (re)build the cache of preset runs used by demo_studio.py (about 10 minutes)
    python aegis_demo.py --quick    # only the four headline presets
"""
import json
import math
import os
import sys
import time
import types

import numpy as np

import simulate as S                                                      # also puts experiments/ on sys.path
import common2 as C2                                                      # noqa: E402
from aegis.adapter import AegisConfig, AegisFederation                    # noqa: E402
from aegis.metrics import run_metrics                                     # noqa: E402
from aegis.scenarios import ATTACK_START, attacker_ids, scenario          # noqa: E402

ROOT = os.path.dirname(os.path.abspath(__file__))
CACHE = os.path.join(ROOT, "results", "demo_cache")
SYSTEM_NAMES = {"original": "Base platform", "aegis": "Aegis-FL", "aegis2": "Aegis-FL+"}
ROUNDS, EPS = 14, 8.0

# what each scenario is, and what the honest reading of the result is (from results/aegis*/HEADLINES*.md)
SCENARIO_INFO = {
    "honest": ("No attacker", "Every hospital is honest, but they hold different patients (non-IID).",
               "The false-positive side: Aegis-FL should not ban anyone. A hospital may briefly look 'uncertain'."),
    "flip100": ("Label-flip, 100%", "One hospital flips every label (sick <-> healthy) but clips its update, so it stays inside the norm bound.",
                "THE headline case. The base platform never notices. Aegis-FL flags it, audits it and bans it (35% of runs; Aegis-FL+ bans it earlier)."),
    "flip50": ("Label-flip, 50%", "Half of the attacker's labels are flipped.", "Detected less often than 100% (30% banned in the report)."),
    "flip25": ("Label-flip, 25%", "A quarter of the labels are flipped.",
               "Not significantly detected (p = 0.32). Honest negative result."),
    "signflip1": ("Sign-flip", "The attacker sends the negative of its honest update, same size.", "Banned significantly more often than the base platform."),
    "signflip10": ("Sign-flip x10", "The attacker sends a reversed update 10 times too large.", "Caught even by the base platform (norm bound)."),
    "replace": ("Model replacement", "A model-replacement attack.", "Banned significantly more often than the base platform."),
    "sleeper": ("Sleeper", "Behaves honestly, then attacks from round 8.", "Tests that trust can drop later: the hospital looks fine until it changes behaviour."),
    "drift": ("Slow drift", "The attacker moves away from honest behaviour gradually over 8 rounds.", "Tests whether a baseline can be slowly taught a bad normal (quarantine freezes it once a hospital looks suspicious)."),
    "shift": ("Benign shift", "An honest hospital whose patient mix suddenly changes (not an attack).", "Not an attack. It is often marked 'uncertain' and was banned in 5% of runs at 16 hospitals: low, not zero."),
    "backdoor": ("Backdoor", "The attacker plants a trigger: inputs with the trigger get a wrong label, the rest look normal.",
                 "NOT mitigated (attack success 0.38 vs 0.37 for the base platform). Robust aggregators do better but need plaintext updates."),
    "mimic_dyn": ("Mimicry", "The attacker copies the honest crowd's behaviour while still poisoning.", "NOT detected (about 5% flagged). Honest negative result."),
    "mimic_full": ("Mimicry (full)", "A stronger mimic.", "Not part of the headline results; mimicry in general is not detected."),
    "collude": ("Collusion (25%)", "A quarter of the hospitals poison together.", "Detection falls as colluders grow and collapses at 40%."),
    "collude_alt": ("Collusion, alternating", "Colluders take turns attacking.", "Aegis-FL+ (early intervention) helps here: ban rate 0.16 -> 0.39 (p < 0.001)."),
    "flip100_lie": ("Label-flip + forged summary", "The attacker also lies about its behaviour summary.", "Aegis-FL does NOT catch it (risk-gated verification: 0% banned). Aegis-FL+ with the ZK sketch proof bans it (100%)."),
    "flip100_liefeat": ("Label-flip + forged features", "The attacker forges the nonlinear features of the summary.", "The ZK proof covers the linear sketch only, so forged nonlinear features slip through (0% banned even with it). Verifying every audited hospital catches 90%."),
    "backdoor_liefeat": ("Backdoor + forged features", "A backdoor with forged summary features.", "Same limit: the proof does not cover forged nonlinear features."),
}
PRESETS = ["flip100", "honest", "backdoor", "collude", "mimic_dyn", "flip100_lie"]


def _py(o):
    """numpy / nan -> JSON-safe python."""
    if isinstance(o, dict):
        return {str(k): _py(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [_py(v) for v in o]
    if isinstance(o, (np.floating, float)):
        v = float(o)
        return None if math.isnan(v) or math.isinf(v) else v
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, (np.bool_,)):
        return bool(o)
    if isinstance(o, (str, int, bool)) or o is None:
        return o
    return str(o)


def cache_file(scenario_name, n, seed, system, monitor):
    mon = "mpc" if (monitor == "mpc" and system == "aegis2") else "plain"
    return os.path.join(CACHE, f"{scenario_name}_n{n}_s{seed}_{system}_{mon}.json")


def run_system(scenario_name, n=8, seed=0, system="aegis2", monitor="plaintext", rounds=ROUNDS, eps=EPS):
    spec = scenario(scenario_name, n)
    label, kw = S.systems(monitor)[system]
    cfg = AegisConfig(**{**C2.cfg_kw(n=n, T=rounds, seed=seed, eps=eps, **kw), "adv": spec})
    t0 = time.time()
    res = AegisFederation(cfg).run()
    m = run_metrics(res, spec, n, ATTACK_START)
    ag = res["aegis"]
    out = {
        "scenario": scenario_name, "n": n, "seed": seed, "system": system, "label": label, "rounds": rounds,
        "attack_start": ATTACK_START, "attackers": attacker_ids(spec),
        "acc": [h["acc"] for h in res["history"]],
        "grid": [{k: r.get(k) for k in ("round", "cid", "R", "conf", "state", "audited", "audit_failed", "banned", "in_aggregate",
                                        "truth_attack", "kind", "p_audit", "f_norm", "f_cos_prev", "f_cos_agg", "f_dloss", "f_js", "f_trig")}
                 for r in ag["alog"]],
        "events": res["events"], "eps": res["eps"], "banned": res["banned"],
        "policy": [{"round": p["round"], "hash": p["hash"]} for p in ag["policy_log"]],
        "adp": ag.get("adp_log"), "mpc_cost": ag.get("mpc_cost"),
        "metrics": {k: v for k, v in m.items() if isinstance(v, (int, float, np.floating, np.integer)) or v is None},
        "eps_max": float(max(res["eps"].values())), "wall_s": time.time() - t0,
    }
    return _py(out)


def get(scenario_name, n=8, seed=0, system="aegis2", monitor="plaintext", allow_live=True):
    """cached run if present (instant), else run live (about 15-40 s) and cache it."""
    p = cache_file(scenario_name, n, seed, system, monitor)
    if os.path.exists(p):
        with open(p, encoding="utf-8") as f:
            d = json.load(f)
        d["cached"] = True
        return d
    if not allow_live:
        return None
    d = run_system(scenario_name, n, seed, system, monitor)
    try:
        os.makedirs(CACHE, exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            json.dump(d, f)
    except OSError:
        pass
    d["cached"] = False
    return d


if __name__ == "__main__":
    quick = "--quick" in sys.argv
    names = PRESETS[:4] if quick else PRESETS
    jobs = [(s, sysm, "plaintext", 8) for s in names for sysm in ("original", "aegis", "aegis2")]
    jobs += [("flip100", "aegis2", "mpc", 8)]
    if not quick:
        jobs += [(s, sysm, "plaintext", 16) for s in ("flip100", "collude") for sysm in ("original", "aegis", "aegis2")]
        jobs += [("flip100", "aegis2", "mpc", 16)]
    t0 = time.time()
    for i, (sc, sysm, mon, nh) in enumerate(jobs, 1):
        p = cache_file(sc, nh, 0, sysm, mon)
        if os.path.exists(p):
            print(f"[{i}/{len(jobs)}] cached  {os.path.basename(p)}", flush=True)
            continue
        d = run_system(sc, nh, 0, sysm, mon)
        os.makedirs(CACHE, exist_ok=True)
        json.dump(d, open(p, "w", encoding="utf-8"))
        print(f"[{i}/{len(jobs)}] {os.path.basename(p)}  acc={d['acc'][-1]:.3f}  {d['wall_s']:.0f}s", flush=True)
    print(f"done in {time.time() - t0:.0f}s -> {CACHE}")

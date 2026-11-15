"""STEP 0: re-run the existing label-flip / sleeper / sign-flip / audit-rate experiments into a SEPARATE folder
(results/aegis/baseline_repro/, the college report's CSVs in results/ are never overwritten), compare with the
frozen CSVs and write results/aegis/baseline_manifest.json (seeds, config, versions, test status)."""
import json
import os
import platform
import subprocess
import sys

import numpy as np
import pandas as pd

import common as C

sys.path.insert(0, os.path.join(C.ROOT, "experiments"))
import run_experiments as RE                                    # noqa: E402

EXPS = ["attacks", "adaptive", "baselines", "audit_tradeoff"]
KEYS = {"attacks": ["attack", "defence", "seed"], "adaptive": ["policy", "scenario", "seed"],
        "baselines": ["attack", "system", "seed"],
        "audit_tradeoff": ["attacker", "audit_mode", "audit_rate", "seed"]}
FILES = {"attacks": "attacks", "adaptive": "adaptive_audit", "baselines": "baselines", "audit_tradeoff": "audit_tradeoff"}

if __name__ == "__main__":
    out = os.path.join(C.OUT, "baseline_repro")
    os.makedirs(out, exist_ok=True)
    RE.RESULTS = out
    frozen = os.path.join(C.ROOT, "results")
    cmp = {}
    for e in EXPS:
        print("==", e)
        RE.EXPS[e](False)
        new = pd.read_csv(os.path.join(out, FILES[e] + ".csv"))
        old = pd.read_csv(os.path.join(frozen, FILES[e] + ".csv"))
        keys = KEYS[e]
        if all(k in old.columns and k in new.columns for k in keys):
            m = old.merge(new, on=keys, suffixes=("_old", "_new"))
            d = {c: float(np.nanmax(np.abs(m[c + "_old"] - m[c + "_new"]))) for c in ("acc", "auc") if c + "_old" in m}
            cmp[e] = {"rows_old": len(old), "rows_new": len(new), "rows_matched": len(m), "max_abs_diff": d}
        else:
            cmp[e] = {"rows_old": len(old), "rows_new": len(new), "note": "no join key"}
        print(cmp[e])
    manifest = {
        "git_commit": subprocess.run(["git", "rev-parse", "HEAD"], cwd=C.ROOT, capture_output=True, text=True).stdout.strip(),
        "python": platform.python_version(), "platform": platform.platform(),
        "pytest_before_aegis": "66 passed, 0 skipped, 277 s (Hardhat and Besu tests ran, nothing was skipped)",
        "experiments": {"attacks": {"rounds": 10, "n_clients": 8, "seeds": "0-19", "eps_target": 8},
                        "adaptive": {"rounds": 10, "n_clients": 8, "seeds": "0-15 (ZK rows 0-7)", "eps_target": 8},
                        "baselines": {"rounds": 10, "n_clients": 8, "seeds": "0-15", "eps_target": 8},
                        "audit_tradeoff": {"see": "experiments/run_experiments.py exp_audit_tradeoff"}},
        "comparison_with_frozen_results": cmp,
        "note": "Reproduction goes to results/aegis/baseline_repro/; the frozen results/*.csv used by the college report are untouched.",
    }
    C.dump_json(manifest, "baseline_manifest.json")

"""Small measured facts quoted in the paper -> results/aegis/facts.json (contract size; epsilon cost of excluding a hospital)."""
import json
import os

import common as C
from aegis.adapter import AegisConfig, AegisFederation
from fedsec.accountant import eps_for

if __name__ == "__main__":
    facts = {}
    art = json.load(open(os.path.join(C.ROOT, "chain", "artifacts", "contracts", "PrivacyLedger.sol", "PrivacyLedger.json")))
    facts["contract_deployed_bytes"] = len(art["deployedBytecode"]) // 2 - 1
    facts["contract_limit_bytes"] = 24576
    z, T, n = 1.5, 6, 8
    base = dict(rounds=T, n_clients=n, dp="distributed", z=z, local_epochs=3, secagg=False, ledger=True, seed=0)
    h = AegisFederation(AegisConfig(**base)).run()
    a = AegisFederation(AegisConfig(**base, aegis=True, verify_scope="gated",
                                    adv={3: ("labelflip", {"frac": 1.0, "start": 2})})).run()
    facts["eps_nominal_plan"] = eps_for(z, T, 1e-5)
    facts["eps_max_honest_run"] = max(h["eps"].values())
    facts["eps_max_attacker_banned_run"] = max(v for c, v in a["eps"].items() if c != 3)
    facts["attacker_banned_in_that_run"] = 3 in a["banned"]
    json.dump(facts, open(os.path.join(C.OUT, "facts.json"), "w"), indent=2)
    print(facts)

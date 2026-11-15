"""Phase-2 adapter features: MPC detector inside the federation, ZK sketch proof effect, trigger feature, early intervention."""
import numpy as np

from aegis.adapter import AegisConfig, AegisFederation
from aegis.scenarios import scenario
from fedsec.accountant import noise_for_eps


def _run(spec, **kw):
    d = dict(rounds=8, n_clients=6, dp="distributed", z=noise_for_eps(8.0, 8), secagg=False, ledger=True, audit_rate=0.25,
             seed=2, aegis=True, trust_simple=False, audit_policy="adaptive", audit_budget=0.25, adv=spec)
    d.update(kw)
    return AegisFederation(AegisConfig(**d)).run()


def test_mpc_detector_equals_its_clear_text_twin_in_a_run():
    spec = scenario("flip100", 6)
    a = _run(spec, detector="mpc", det=dict(bias=3.0, w_X=1.5, w_H=0.5))
    b = _run(spec, detector="mpc_plain", det=dict(bias=3.0, w_X=1.5, w_H=0.5))
    sa = [(r["round"], r["cid"], r["state"]) for r in a["aegis"]["alog"]]
    sb = [(r["round"], r["cid"], r["state"]) for r in b["aegis"]["alog"]]
    assert sa == sb
    assert a["aegis"]["mpc_cost"]["bytes"] > 0 and b["aegis"]["mpc_cost"]["bytes"] == 0
    Ra = np.array([r["R"] for r in a["aegis"]["alog"]])
    Rb = np.array([r["R"] for r in b["aegis"]["alog"]])
    assert np.allclose(Ra, Rb, atol=0.05)


def test_sketch_proof_catches_a_forged_sketch_but_not_forged_nonlinear_features():
    lie = _run(scenario("flip100_lie", 6), zk_sketch=True)
    feat = _run(scenario("flip100_liefeat", 6), zk_sketch=True)
    assert 3 in lie["banned"]                                      # forged sketch: proof fails, one-strike ban
    assert not any("sketch proof" in str(e) for e in feat["events"])  # honest sketch + forged features: proof is valid
    assert lie["aegis"]["alog"][0]["cid"] is not None


def test_trigger_feature_logged_and_deterministic():
    a = _run(scenario("backdoor", 6), extra_feat=True)
    b = _run(scenario("backdoor", 6), extra_feat=True)
    fa = [r["f_trig"] for r in a["aegis"]["alog"]]
    assert all(np.isfinite(fa)) and fa == [r["f_trig"] for r in b["aegis"]["alog"]]


def test_early_intervention_audits_every_uncertain_hospital_next_round():
    r = _run(scenario("flip100", 6), unc_audit=1.0, rounds=10)
    pol = {e["round"]: e["policy"] for e in r["aegis"]["policy_log"]}
    seen = 0
    for row in r["aegis"]["alog"]:
        if row["state"] in ("uncertain", "suspicious") and row["round"] + 1 in pol:
            seen += 1
            assert pol[row["round"] + 1][row["cid"]] >= 1.0 - 1e-12
    assert seen > 0

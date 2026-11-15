"""Aegis-FL integration tests: adapter, adversaries, privacy invariants, verification path."""
import numpy as np
import pytest

from aegis.adapter import AegisConfig, AegisFederation
from aegis.data import make_clients
from aegis.scenarios import scenario
from fedsec.accountant import eps_for


def run(**kw):
    base = dict(rounds=8, n_clients=8, dp="distributed", z=1.5, local_epochs=3, secagg=False, ledger=True)
    base.update(kw)
    f = AegisFederation(AegisConfig(**base))
    return f, f.run()


def test_secagg_does_not_change_the_trained_model():
    """Justifies running the detection sweeps with secagg off for speed: the aggregate is bit-identical in effect."""
    a = run(secagg=False, rounds=4)[1]["final"]
    b = run(secagg=True, rounds=4)[1]["final"]
    assert a["acc"] == pytest.approx(b["acc"], abs=1e-9) and a["loss"] == pytest.approx(b["loss"], abs=1e-6)


def test_aegis_off_is_the_original_system():
    f, res = run(aegis=False)
    assert res["banned"] == [] and res["rejected_rounds"] == 0
    assert not res["aegis"]["states"]


def test_adversaries_respect_the_norm_bound():
    spec = {}
    for s in ("flip100", "flip25", "drift", "signflip1", "replace", "backdoor", "mimic_dyn", "mimic_full", "collude", "shift"):
        spec.update({k: v for k, v in scenario(s, 8).items()})
    f, res = run(adv={3: ("labelflip", {"frac": 1.0}), 5: ("replace", {}), 6: ("backdoor", {}), 2: ("mimic", {"level": "full"}),
                      1: ("drift", {"ramp": 3}), 7: ("signflip", {"scale": 1.0})}, aegis=True, rounds=7, clip=0.5)
    for row in res["aegis"]["alog"]:
        assert row["f_norm"] <= 1.0 + 1e-6, "norm-bounded adversary exceeded the clip bound"


def test_signflip_above_bound_is_caught_by_the_old_audit():
    f, res = run(adv={3: ("signflip", {"scale": 10.0, "start": 2})}, audit_rate=1.0, rounds=5)
    assert 3 in res["banned"]


def test_full_label_flip_is_detected_verified_and_banned_while_honest_hospitals_are_not():
    f, res = run(adv={3: ("labelflip", {"frac": 1.0, "start": 3})}, aegis=True, verify_scope="gated", rounds=10)
    assert 3 in res["banned"]
    assert not (set(res["banned"]) - {3}), "no honest hospital may be banned"
    fails = [v for v in res["aegis"]["vlog"] if not v["ok"]]
    assert fails and all(v["cid"] == 3 and v["truth_attack"] for v in fails)


def test_hospital_lying_in_its_summary_is_exposed_by_an_audit():
    f, res = run(adv={3: ("labelflip", {"frac": 1.0, "start": 3, "lie": True})}, aegis=True, verify_scope="all",
                 audit_rate=1.0, rounds=6)
    assert 3 in res["banned"]
    assert any("does not match the opened update" in v["why"] or "semantic" in v["why"] for v in res["aegis"]["vlog"] if v["cid"] == 3)


def test_privacy_is_never_weakened_for_flagged_hospitals():
    """Flagging / quarantine / audits never touch the noise plan: every hospital declares the identical sigma every round.
    (An excluded or banned hospital does raise the OTHER hospitals' epsilon slightly, because distributed noise is then
    shared among fewer hospitals -- a property of the original accountant, bounded below and reported in the paper.)"""
    f, res = run(adv={3: ("labelflip", {"frac": 1.0, "start": 2})}, aegis=True, verify_scope="gated", rounds=6,
                 audit_policy="adaptive")
    z, n = f.cfg.z, f.cfg.n_clients
    plan_sigma = {round(v["sigma"], 9) for rd in f.contract.rounds.values() for v in rd["commit"].values()}
    assert len(plan_sigma) == 1
    assert res["eps"][3] <= eps_for(z, 6, f.cfg.delta) * (1 + 1e-6)             # the suspect itself is never charged more
    worst = eps_for(z * np.sqrt((n - 1) / n), 6, f.cfg.delta)                  # every round without the attacker
    for c, e in res["eps"].items():
        assert e <= worst * (1 + 1e-6)


def test_policy_is_logged_and_hashed_before_every_round():
    f, res = run(aegis=True, audit_policy="adaptive", rounds=5)
    pl = res["aegis"]["policy_log"]
    assert [p["round"] for p in pl] == list(range(5)) and all(len(p["hash"]) == 64 for p in pl)


def test_adaptive_budget_is_respected_in_expectation():
    f, res = run(aegis=True, audit_policy="adaptive", audit_budget=0.25, rounds=8)
    for p in res["aegis"]["policy_log"][1:]:
        assert sum(p["policy"].values()) == pytest.approx(0.25 * 8, abs=0.05)


def test_summary_noise_is_charged_to_a_separate_accountant():
    f, res = run(aegis=True, summary_noise=1.0, rounds=3)
    assert all(v > 0 for v in res["aegis"]["beh_eps"].values())
    f2, res2 = run(aegis=True, summary_noise=0.0, rounds=3)
    assert all(v == 0 for v in res2["aegis"]["beh_eps"].values())


def test_dirichlet_layout_keeps_silos_and_skews_labels():
    iid = make_clients(16, 0, dirichlet_alpha=None)
    sk = make_clients(16, 0, dirichlet_alpha=0.3)
    assert len(iid) == len(sk) == 16
    spread = lambda cl: np.std([c.ytr.mean() for c in cl])
    assert spread(sk) > spread(iid)
    assert {c.name.split("-")[0] for c in sk} == {c.name.split("-")[0] for c in iid}


def test_runs_are_repeatable():
    a = run(aegis=True, adv={3: ("labelflip", {"frac": 1.0, "start": 2})}, rounds=5)[1]
    b = run(aegis=True, adv={3: ("labelflip", {"frac": 1.0, "start": 2})}, rounds=5)[1]
    assert a["final"]["acc"] == b["final"]["acc"] and a["banned"] == b["banned"]

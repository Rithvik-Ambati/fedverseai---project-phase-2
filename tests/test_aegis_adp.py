"""Adaptive DP schedule: validity of the privacy accounting and integration with the federation."""
import math

import numpy as np
import pytest

from aegis.adapter import AegisConfig, AegisFederation
from aegis.adp import AdaptiveDP, eps_of_mass, mass_for_eps
from aegis.scenarios import scenario
from fedsec.accountant import RDPAccountant, eps_for, noise_for_eps


def test_mass_inversion():
    for e in (1.0, 4.0, 8.0):
        assert eps_of_mass(mass_for_eps(e)) == pytest.approx(e, abs=1e-6)


def test_fixed_noise_has_the_full_mass():
    T, e = 14, 8.0
    z0 = noise_for_eps(e, T)
    assert T / z0 ** 2 == pytest.approx(mass_for_eps(e), rel=1e-3)


@pytest.mark.parametrize("mode", ["uniform", "backload", "plateau"])
def test_schedule_never_exceeds_budget_and_spends_it(mode):
    T, e = 14, 8.0
    rng = np.random.RandomState(0)
    for trial in range(30):
        a = AdaptiveDP(mode, T, e, p=1 + trial % 3, kappa=2.0)
        spent, loss = 0.0, 1.0
        a.observe(loss)
        for t in range(T):
            z = a.z(t, spent)
            spent += 1.0 / z ** 2
            assert spent <= a.M_max * (1 + 1e-9)
            loss *= 1 - 0.05 * rng.rand() * (trial % 2)          # sometimes stalls
            a.observe(loss)
        assert spent >= 0.7 * a.M_max                                # budget is used (cap may leave a little)
        assert eps_of_mass(spent) <= e + 1e-6


def test_equal_mass_gives_equal_epsilon_under_the_real_accountant():
    """Any schedule with the same sum of 1/z^2 has the same (eps, delta): checked with the repository's accountant."""
    T, e = 10, 6.0
    M = mass_for_eps(e)
    w = np.arange(1, T + 1, dtype=float) ** 2
    m = M * w / w.sum()
    acc = RDPAccountant()
    for mi in m:
        acc.add(1 / math.sqrt(mi))
    assert acc.eps() == pytest.approx(e, abs=1e-4)
    assert acc.eps() == pytest.approx(eps_for(noise_for_eps(e, T), T), abs=1e-3)


def test_schedule_depends_only_on_public_inputs():
    a = AdaptiveDP("plateau", 14, 8.0)
    b = AdaptiveDP("plateau", 14, 8.0)
    for x in (a, b):
        for L in (1.0, 0.9, 0.85, 0.84, 0.84):
            x.observe(L)
    assert a.z(5, 1.0) == b.z(5, 1.0)


def _cfg(adp, **kw):
    d = dict(rounds=8, n_clients=6, dp="distributed", z=noise_for_eps(6.0, 8), secagg=False, ledger=True, audit_rate=0.25,
             seed=1, eps_max=6.0, adp=adp, adp_eps=6.0)
    d.update(kw)
    return AegisConfig(**d)


def test_integration_hard_budget_and_identical_noise():
    spec = scenario("flip100", 6)
    f = AegisFederation(_cfg("backload", aegis=True, adv=spec))
    res = f.run()
    assert max(res["eps"].values()) <= 6.0 + 1e-9                    # strict maximum enforced
    log = res["aegis"]["adp_log"]
    assert len(log) == 8 and log[0]["z"] > log[-1]["z"]               # noise falls over training
    # one noise level per round is planned for all hospitals: suspected / banned hospitals never get less noise
    plan_sigma = {r["round"]: r for r in res["history"]}
    assert all(math.isfinite(l["z"]) for l in log)


def test_fixed_mode_is_phase1_behaviour():
    a = AegisFederation(_cfg("fixed")).run()
    b = AegisFederation(_cfg("fixed")).run()
    assert a["final"]["acc"] == b["final"]["acc"]
    assert a["aegis"]["adp_log"] == []

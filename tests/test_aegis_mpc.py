"""Secret-sharing monitor: correctness of the primitives, equivalence with the plaintext computation, dropout tolerance,
and what the protocol opens."""
import numpy as np
import pytest

from aegis.mpc import FEATS, MPC, MPCDetector, P, fp, plain_stats, prepare, round_stats, unfp


@pytest.mark.parametrize("scheme", ["additive", "shamir"])
def test_share_reconstruct_add_mul(scheme):
    m = MPC(k=3, t=2, scheme=scheme, seed=1)
    x, y = 123456789, 987654321
    sx, sy = m.share(x), m.share(y)
    assert m.reconstruct(sx) == x
    assert m.reconstruct(m.add(sx, sy)) == (x + y) % P
    assert m.reconstruct(m.mul(sx, sy)) == (x * y) % P
    assert m.reconstruct(m.add_pub(sx, 5)) == (x + 5) % P
    assert m.reconstruct(m.mul_pub(sx, 7)) == (7 * x) % P


def test_a_single_share_is_uniform_looking():
    """Any k-1 additive shares are independent of the secret: same distribution for two different secrets."""
    m = MPC(k=3, seed=2)
    a = [m.share(0)[0] for _ in range(400)]
    b = [m.share(P // 3)[0] for _ in range(400)]
    assert abs(np.mean(a) - np.mean(b)) / P < 0.1


def test_shamir_tolerates_one_dropped_validator_but_additive_does_not():
    ms = MPC(k=3, t=2, scheme="shamir", seed=3)
    sh = ms.share(4242)
    assert ms.reconstruct(sh, parties=[0, 2]) == 4242 and ms.reconstruct(sh, parties=[1, 2]) == 4242
    with pytest.raises(ValueError):
        ms.reconstruct(sh, parties=[1])
    ma = MPC(k=3, scheme="additive", seed=3)
    with pytest.raises(ValueError):
        ma.reconstruct(ma.share(1), parties=[0, 1])


def _vals(n=8, seed=0):
    rng = np.random.RandomState(seed)
    return {c: prepare({"norm": 0.9 + 0.05 * rng.randn(), "cos_prev": 0.6 + 0.1 * rng.randn(), "cos_agg": 0.4 + 0.1 * rng.randn(),
                        "dloss": -0.02 + 0.01 * rng.randn(), "js": 0.01 + 0.002 * rng.randn()}) for c in range(n)}


@pytest.mark.parametrize("scheme", ["additive", "shamir"])
def test_mpc_matches_plaintext(scheme):
    v = _vals()
    v[3]["dloss"] = 0.4                                          # an outlier
    a = round_stats(v, MPC(k=3, t=2, scheme=scheme, seed=5))
    b = plain_stats(v)
    for k in FEATS:
        assert a["mu"][k] == pytest.approx(b["mu"][k], abs=1e-3)
        assert a["sigma"][k] == pytest.approx(b["sigma"][k], rel=2e-2, abs=1e-3)
    for c in v:
        assert a["M"][c] == pytest.approx(b["M"][c], rel=5e-2, abs=5e-2)
    assert max(a["M"], key=a["M"].get) == 3


def test_protocol_opens_only_aggregates_and_scores():
    """Count openings: F means + n*F*2 Beaver masks + F variances + n scores; no per-hospital feature is ever opened."""
    n = 6
    m = MPC(k=3, seed=7)
    round_stats(_vals(n), m)
    F = len(FEATS)
    assert m.stats["openings"] == F + 2 * n * F + F + n
    assert m.stats["mults"] == n * F


def test_detector_flags_an_outlier_hospital():
    det = MPCDetector(dict(bias=2.0))
    rng = np.random.RandomState(0)
    R = {}
    for r in range(10):
        feats = {c: {"norm": 0.9 + 0.02 * rng.randn(), "cos_prev": 0.6 + 0.05 * rng.randn(), "cos_agg": 0.4 + 0.05 * rng.randn(),
                     "dloss": -0.02 + 0.005 * rng.randn(), "js": 0.01 + 0.001 * rng.randn()} for c in range(8)}
        if r >= 6:
            feats[3]["dloss"], feats[3]["js"] = 0.3, 0.08
        out = det.step(r, feats)
        det.commit({c: out[c]["R"] < 0.5 for c in out})
        R[r] = out
    assert R[8][3]["R"] > 0.9 and max(R[8][c]["R"] for c in range(8) if c != 3) < 0.5
    assert det.cost()["bytes"] > 0

"""Unit tests for the Aegis-FL modules (behaviour, baseline, detector, trust, controller)."""
import numpy as np
import pytest

from aegis.baseline import EWMABaseline
from aegis.behaviour import cosine, js_bernoulli
from aegis.controller import adaptive_policy, fixed_policy, policy_hash
from aegis.detector import Detector, DetectorParams, VARIANTS
from aegis.trust import SUSPICIOUS, TRUSTED, UNCERTAIN, Trust, TrustParams


# ---------------------------------------------------------------- behaviour
def test_js_properties():
    p = np.array([0.1, 0.5, 0.9])
    q = np.array([0.8, 0.5, 0.2])
    assert js_bernoulli(p, p) == pytest.approx(0.0, abs=1e-12)
    assert js_bernoulli(p, q) == pytest.approx(js_bernoulli(q, p))
    assert 0 < js_bernoulli(p, q) <= np.log(2) + 1e-9
    assert js_bernoulli(np.array([0.001]), np.array([0.999])) <= np.log(2) + 1e-6


def test_cosine():
    a = np.array([1.0, 0, 0])
    assert cosine(a, a) == pytest.approx(1.0)
    assert cosine(a, -a) == pytest.approx(-1.0)
    assert np.isnan(cosine(a, np.zeros(3)))


# ---------------------------------------------------------------- baseline + quarantine
def _feed(b, vals, trusted=True):
    for v in vals:
        b.update({"x": v}, trusted)


def test_baseline_robust_init_and_zscore():
    b = EWMABaseline(["x"], warmup=3)
    assert not b.ready
    _feed(b, [1.0, 1.1, 0.9, 1.0])
    assert b.ready and b.mu["x"] == pytest.approx(1.0, abs=0.05)
    z = b.zscores({"x": 3.0}, {"x": 0.1})["x"]
    assert z > 10


def test_quarantine_stops_baseline_poisoning():
    """A sleeper that slowly raises its statistic drags an unprotected baseline along; the quarantined one stays put."""
    prot, naive = EWMABaseline(["x"], warmup=3, quarantine=True), EWMABaseline(["x"], warmup=3, quarantine=False)
    for b in (prot, naive):
        _feed(b, [1.0, 1.0, 1.0, 1.0])
    for v in np.linspace(1.0, 4.0, 12):                 # slow drift; the trust layer rates every round non-trusted
        prot.update({"x": v}, trusted=False)
        naive.update({"x": v}, trusted=False)
    assert prot.mu["x"] == pytest.approx(1.0, abs=1e-9)         # quarantined observations never move the baseline
    assert naive.mu["x"] > 2.5                                  # the unprotected one follows the drift
    assert prot.n_quarantined == 12


# ---------------------------------------------------------------- detector
def _stream(n=8, T=14, shift_c=None, shift_at=8, offset_c=None, seed=0):
    rng = np.random.RandomState(seed)
    out = []
    for t in range(T):
        feats, sk = {}, {}
        for c in range(n):
            f = {"norm": 0.9 + 0.03 * rng.randn(), "cos_prev": 0.3 + 0.05 * rng.randn(), "cos_agg": 0.4 + 0.05 * rng.randn(),
                 "dloss": -0.02 + 0.005 * rng.randn(), "js": 0.01 + 0.002 * rng.randn()}
            if c == offset_c:                              # always different (heterogeneous), but stable
                f["cos_agg"] -= 0.5
                f["norm"] -= 0.2
            if c == shift_c and t >= shift_at:             # sudden harmful change
                f["dloss"] = 0.08 + 0.005 * rng.randn()
                f["cos_agg"] = -0.4
            feats[c] = f
            sk[c] = rng.randn(14) * 0.1
        out.append((t, feats, sk))
    return out


def _run(stream, params=None):
    det = Detector(params or DetectorParams(comps=dict(VARIANTS["V3_semantic"]), w={"H": 1.0, "X": 0.5}, bias=6.0))
    hist = {}
    for t, feats, sk in stream:
        o = det.step(t, feats, sk)
        for c, v in o.items():
            hist.setdefault(c, []).append(v["R"])
        det.commit({c: v["R"] < 0.5 for c, v in o.items()})
    return hist


def test_sudden_harmful_change_is_flagged_and_always_different_hospital_is_not():
    h = _run(_stream(shift_c=3, offset_c=5))
    assert max(h[3][8:]) > 0.9, "sudden change must be flagged"
    assert max(h[5][5:]) < 0.5, "a hospital that was always different must not be suspicious by itself"
    assert max(max(v[5:]) for c, v in h.items() if c not in (3, 5)) < 0.5


def test_risk_is_a_probability_and_confidence_grows_with_history():
    det = Detector()
    s = _stream()
    confs = []
    for t, feats, sk in s[:8]:
        o = det.step(t, feats, sk)
        assert all(0.0 <= v["R"] <= 1.0 and 0.0 <= v["conf"] <= 1.0 for v in o.values())
        confs.append(o[0]["conf"])
        det.commit({c: True for c in o})
    assert confs[-1] > confs[0]


def test_quarantined_rounds_do_not_enter_detector_baseline():
    det = Detector(DetectorParams(comps={"H": ["dloss"]}, bias=1.0))
    s = _stream(shift_c=2, shift_at=5)
    for t, feats, sk in s:
        o = det.step(t, feats, sk)
        det.commit({c: (c != 2 or o[c]["R"] < 0.5) for c in o})
    assert det.base_off[2].n_quarantined > 0
    assert det.base_off[2].mu["dloss"] < 0.02       # baseline still describes the honest past


def test_coordination_feature_separates_colluders():
    rng = np.random.RandomState(1)
    det = Detector(DetectorParams(comps={"X": ["coord"]}, bias=1.0, min_crowd=4))
    shared = rng.randn(14)
    hist = {}
    for t in range(6):
        sk = {c: rng.randn(14) for c in range(10)}
        for c in (2, 7):                                  # colluders push the same direction
            sk[c] = 3 * shared + 0.3 * rng.randn(14)
        feats = {c: {"norm": 1, "cos_prev": 0, "cos_agg": 0, "dloss": 0, "js": 0} for c in range(10)}
        o = det.step(t, feats, sk)
        for c, v in o.items():
            hist.setdefault(c, []).append(v["comps"]["X"])
        det.commit({c: True for c in o})
    honest = np.mean([np.mean(hist[c][2:]) for c in range(10) if c not in (2, 7)])
    assert np.mean(hist[2][2:]) > honest + 1 and np.mean(hist[7][2:]) > honest + 1


# ---------------------------------------------------------------- trust
def test_trust_state_machine_and_restoration():
    tr = Trust(TrustParams(), simple=False)
    assert tr.update(0, 0.05, 1.0) == TRUSTED
    assert tr.update(0, 0.6, 1.0) == UNCERTAIN              # extra verification, not a ban
    assert tr.update(0, 0.7, 1.0) == SUSPICIOUS             # second consecutive high round
    assert tr.update(0, 0.0, 1.0) == SUSPICIOUS             # only a verification outcome can change it
    tr.verification(0, True)
    assert tr.state[0] == TRUSTED and tr.tau[0] >= 0.7      # restored after a passed verification
    # hysteresis: UNCERTAIN needs two calm rounds to clear
    tr.update(1, 0.5, 1.0)
    assert tr.state[1] == UNCERTAIN
    tr.update(1, 0.0, 1.0)
    assert tr.state[1] == UNCERTAIN
    tr.update(1, 0.0, 1.0)
    assert tr.state[1] == TRUSTED


def test_low_confidence_cannot_escalate_to_suspicious():
    tr = Trust(TrustParams(), simple=False)
    tr.update(0, 0.7, 0.1)
    tr.update(0, 0.7, 0.1)
    assert tr.state[0] != SUSPICIOUS


def test_simple_trust_is_single_threshold():
    tr = Trust(TrustParams(th_sus=0.6), simple=True)
    assert tr.update(0, 0.7, 1.0) == SUSPICIOUS


# ---------------------------------------------------------------- controller
def test_adaptive_policy_spends_exact_budget_and_favours_risk():
    cids = list(range(10))
    R = {c: (0.9 if c == 4 else 0.05) for c in cids}
    K = {c: 1.0 for c in cids}
    p = adaptive_policy(cids, R, K, {}, budget=0.25)
    assert sum(p.values()) == pytest.approx(0.25 * 10, abs=1e-3)
    assert p[4] == max(p.values()) and p[4] > 3 * p[0]
    assert all(0.0 <= v <= 1.0 for v in p.values())


def test_suspicious_forced_to_one_and_budget_respected_for_the_rest():
    cids = list(range(8))
    p = adaptive_policy(cids, {c: 0.1 for c in cids}, {c: 1.0 for c in cids}, {2: SUSPICIOUS}, budget=0.25)
    assert p[2] == 1.0
    assert sum(p.values()) == pytest.approx(0.25 * 8, abs=1e-2)


def test_fixed_policy_and_policy_hash_is_deterministic():
    p = fixed_policy([0, 1], 0.3)
    assert p == {0: 0.3, 1: 0.3}
    h1 = policy_hash(3, p, {0: TRUSTED}, 0.1, "ab")
    assert h1 == policy_hash(3, dict(p), {0: TRUSTED}, 0.1, "ab")
    assert h1 != policy_hash(4, p, {0: TRUSTED}, 0.1, "ab")

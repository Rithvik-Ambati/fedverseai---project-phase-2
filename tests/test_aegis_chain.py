"""Tests of the Aegis-FL policy section of PrivacyLedger.sol (runs on the local Hardhat chain)."""
import pytest

from aegis.adapter import AegisConfig, AegisFederation
from aegis.chainpolicy import PolicyBridge
from fedsec.evmchain import EVMChain

N = 4


def fresh(eps=float("inf")):
    ct = EVMChain(1e-5, 0.25, N)
    for c in range(N):
        ct.register(c, eps)
    ct.set_honest_k(N)
    br = PolicyBridge(ct, 20_000, 900_000, 250_000, 2)
    return ct, br


def begin(ct, r=0):
    plan = {c: (0.2, 0.5, "distributed") for c in range(N)}
    return ct.begin_round(r, list(range(N)), plan, N)


H = "ab" * 32


def test_policy_inside_bounds_verifies_and_record_matches_offchain_hash():
    ct, br = fresh()
    begin(ct)
    rec = br.commit_policy(0, {c: 0.25 for c in range(N)}, H)        # asserts the on-chain record == off-chain keccak
    assert rec == ct.contract.functions.policyRecord(0).call().hex()
    assert br.verify_policy(0) == (True, 0)


def test_policy_must_be_committed_before_the_beacon_and_only_once():
    import hashlib
    ct, br = fresh()
    begin(ct)
    nonces = {c: bytes([c]) * 16 for c in range(N)}
    for c in range(N):
        ct.post_intent(0, c, 0.2, 0.5, "distributed", hashlib.sha256(b"s%d" % c).hexdigest(), hashlib.sha256(nonces[c]).hexdigest())
    for c in range(N):
        ct.reveal_nonce(0, c, nonces[c])
    ct.beacon(0)                                                      # randomness now exists
    with pytest.raises(Exception):
        br.commit_policy(0, {c: 0.25 for c in range(N)}, H)           # too late
    ct2, br2 = fresh()
    begin(ct2)
    br2.commit_policy(0, {c: 0.25 for c in range(N)}, H)
    with pytest.raises(Exception):
        br2.commit_policy(0, {c: 0.5 for c in range(N)}, H)           # a second policy for the same round is refused


def test_out_of_bounds_probability_is_flagged():
    ct, br = fresh()
    begin(ct)
    br.commit_policy(0, {0: 0.001, 1: 0.25, 2: 0.25, 3: 0.25}, H)    # below the 2 % floor
    assert br.verify_policy(0) == (False, 2)
    ct, br = fresh()
    begin(ct)
    br.commit_policy(0, {0: 0.95, 1: 0.25, 2: 0.25, 3: 0.25}, H)     # above the 90 % cap
    assert br.verify_policy(0) == (False, 2)


def test_budget_overrun_is_flagged():
    ct, br = fresh()
    begin(ct)
    br.commit_policy(0, {c: 0.8 for c in range(N)}, H)               # expected 3.2 audits vs budget 1.0
    assert br.verify_policy(0) == (False, 4)


def test_quarantined_hospital_must_be_verified_with_probability_one():
    ct, br = fresh()
    br.record_risk(0, 2, 0.95, 0.9, "suspicious")
    begin(ct)
    br.commit_policy(0, {0: 0.1, 1: 0.1, 2: 0.5, 3: 0.1}, H)         # suspicious hospital 2 only at 50 %
    assert br.verify_policy(0) == (False, 3)
    ct, br = fresh()
    br.record_risk(0, 2, 0.95, 0.9, "suspicious")
    begin(ct)
    br.commit_policy(0, {0: 0.0 + 0.02, 1: 0.02, 2: 1.0, 3: 0.02}, H)
    assert br.verify_policy(0) == (True, 0)


def test_restore_needs_a_passed_verification_and_two_strikes_ban():
    ct, br = fresh()
    br.quarantine(0, 1)
    with pytest.raises(Exception):
        br.restore(0, 1)                                              # no verification yet
    br.report_verification(0, 1, False, "semantic verification failed")
    assert not ct.clients[1]["banned"]                                # one strike: excluded, not banned
    br.report_verification(1, 1, True, "")                            # a pass in round 1 ...
    br.restore(1, 1)                                                  # ... allows restoration
    assert ct.contract.functions.trustState(ct.client_addr[1]).call() == 0
    br.quarantine(2, 1)
    br.report_verification(2, 1, False, "semantic verification failed")
    br.report_verification(3, 1, False, "semantic verification failed")
    assert ct.clients[1]["banned"]                                    # strikes were reset by the restore => needs two NEW strikes


def test_behaviour_epsilon_goes_through_the_same_accountant_and_budget():
    ct, br = fresh(eps=2.0)
    begin(ct)
    br.commit_policy(0, {c: 0.25 for c in range(N)}, H)
    br.charge_behaviour(0, 0, 0.005)                                  # 1/(2 z^2) = 0.005  (z = 10): eps well under 2
    assert ct.contract.functions.accInv(ct.client_addr[0]).call() == 5 * 10 ** 15
    with pytest.raises(Exception):
        br.charge_behaviour(0, 0, 50.0)                               # would exceed eps_max = 2


def test_full_run_commits_verifies_and_bans_on_chain():
    cfg = AegisConfig(rounds=6, n_clients=8, dp="distributed", z=1.5, local_epochs=3, secagg=False, ledger=True,
                      chain="evm", chain_policy=True, aegis=True, audit_policy="adaptive", audit_budget=0.25,
                      audit_rate=0.25, verify_scope="gated", trust_simple=False,
                      adv={3: ("labelflip", {"frac": 1.0, "start": 2})})
    f = AegisFederation(cfg)
    res = f.run()
    assert [c[1] for c in f.policy_checks] == [True] * 6 and all(c[2] == 0 for c in f.policy_checks)
    assert 3 in res["banned"] and not (set(res["banned"]) - {3})
    for r in range(6):
        assert f.contract.contract.functions.policyRecord(r).call().hex() == f.bridge.records[r]
    assert res["gas_by_method"]["commitPolicy"] > 0 and res["gas_by_method"]["verifyPolicy"] > 0

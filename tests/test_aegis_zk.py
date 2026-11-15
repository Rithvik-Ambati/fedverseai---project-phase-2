"""ZK proof that a claimed linear sketch matches the committed update (and what a forgery does)."""
import random

import numpy as np

from aegis import zkbeh
from fedsec.federation import encode
from fedsec.pedersen import get_group


def _setup(d=12, m=6, seed=0):
    rng = random.Random(seed)
    G = get_group()
    nrng = np.random.RandomState(seed)
    u_float = nrng.normal(0, 0.1, d)
    u = encode(u_float, G.q)
    r = rng.randrange(G.q)
    A = zkbeh.quantise_matrix(nrng.normal(0, 1 / np.sqrt(m), (m, d)))
    return G, u, r, A, rng


def test_honest_proof_verifies():
    G, u, r, A, rng = _setup()
    s, pf = zkbeh.prove(u, r, A, b"round1", G, rng)
    assert pf["C"] == G.commit(u, r)
    assert zkbeh.verify(pf, A, s, b"round1", G)


def test_forged_sketch_is_rejected():
    G, u, r, A, rng = _setup()
    s, pf = zkbeh.prove(u, r, A, b"x", G, rng)
    bad = list(s)
    bad[2] += 1                                           # even a one-unit lie
    assert not zkbeh.verify(pf, A, bad, b"x", G)


def test_sketch_of_a_different_update_is_rejected():
    G, u, r, A, rng = _setup()
    _, pf = zkbeh.prove(u, r, A, b"x", G, rng)
    u2 = list(u)
    u2[0] = (u2[0] + 123456) % G.q
    assert not zkbeh.verify(pf, A, zkbeh.linear_image(A, u2), b"x", G)


def test_tampering_and_context_binding():
    G, u, r, A, rng = _setup()
    s, pf = zkbeh.prove(u, r, A, b"round1", G, rng)
    assert not zkbeh.verify(pf, A, s, b"round2", G)       # replay in another round
    pf2 = dict(pf, z=[(pf["z"][0] + 1) % G.q] + pf["z"][1:])
    assert not zkbeh.verify(pf2, A, s, b"round1", G)


def test_a_hospital_can_still_commit_to_a_different_update():
    """Documented limit: the proof ties the sketch to the COMMITTED vector, not to the vector that was trained."""
    G, u, r, A, rng = _setup()
    fake = [(x * 3) % G.q for x in u]                     # attacker commits to something else entirely
    s, pf = zkbeh.prove(fake, r, A, b"x", G, rng)
    assert zkbeh.verify(pf, A, s, b"x", G)                # the proof is valid: it proves consistency, not honesty of training

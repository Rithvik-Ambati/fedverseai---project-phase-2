"""Zero-knowledge proof that a CLAIMED LINEAR SUMMARY of a committed update is computed correctly (Aegis-FL phase 2).

Statement.  Public: a vector Pedersen commitment  C = g^r * prod_i h_i^{u_i}  (the commitment scheme of fedsec/pedersen.py),
a public integer matrix A (m x d, e.g. a quantised public random projection) and claimed integers s.  The prover proves
knowledge of an opening (u, r) of C with   A u = s   over the integers (no wrap-around for bounded values), WITHOUT revealing u.

Protocol (Sigma protocol for a linear relation, made non-interactive with Fiat-Shamir):
  prover:   rho_i, sigma random;  T = Com(rho; sigma);  t_j = sum_i A_ji rho_i
  challenge e = H(ctx, C, A, s, T, t)
  prover:   z_i = rho_i + e u_i,  z_r = sigma + e r
  verifier: Com(z; z_r) == T * C^e   and   sum_i A_ji z_i == t_j + e s_j   for every row j.
Soundness (special soundness) and honest-verifier zero-knowledge follow from the standard argument for linear relations.

WHAT THIS PROVES: the claimed sketch equals the exact linear image of the update inside the commitment.
WHAT IT DOES NOT PROVE: (1) that the committed update is the one the hospital actually trained (a hospital can commit to
any vector); (2) anything about NONLINEAR summaries (validation loss, JS divergence, cosines, norm) - those are not covered
here; (3) that the hospital is benign.  Three different properties: a satisfied constraint, an honestly computed summary,
and a benign participant.  This module gives a satisfied-constraint / correct-linear-computation proof only.
"""
import hashlib

import numpy as np

from fedsec.pedersen import get_group

Q_SCALE = 1 << 10          # quantisation of the public projection rows


def quantise_matrix(Pm):
    return [[int(round(x * Q_SCALE)) for x in row] for row in np.asarray(Pm)]


def _H(G, *items):
    h = hashlib.sha256()
    for it in items:
        h.update(repr(it).encode())
    return int.from_bytes(h.digest(), "big") % G.q


def linear_image(A, u):
    return [sum(a * x for a, x in zip(row, u)) for row in A]


def prove(u, r, A, ctx=b"", G=None, rng=None):
    """u: list of ints (committed vector), r: commitment randomness.  Returns (claim s, proof)."""
    G = G or get_group()
    q = G.q
    d = len(u)
    rand = rng.randrange if rng else (lambda n: G.rand_scalar() % n)
    C = G.commit(u, r)
    s = linear_image(A, u)
    rho = [rand(q) for _ in range(d)]
    sig = rand(q)
    T = G.commit(rho, sig)
    t = [sum(a * x for a, x in zip(row, rho)) % q for row in A]
    e = _H(G, ctx, C, A, s, T, t)
    z = [(x + e * y) % q for x, y in zip(rho, u)]
    zr = (sig + e * r) % q
    return s, {"C": C, "T": T, "t": t, "z": z, "zr": zr}


def verify(proof, A, s, ctx=b"", G=None):
    G = G or get_group()
    q, p = G.q, G.p
    C, T, t, z, zr = proof["C"], proof["T"], proof["t"], proof["z"], proof["zr"]
    if len(z) != len(A[0]) or len(t) != len(A) or len(s) != len(A):
        return False
    e = _H(G, ctx, C, A, s, T, t)
    if G.commit(z, zr) != (T * pow(C, e, p)) % p:
        return False
    return all((sum(a * x for a, x in zip(row, z)) - tj - e * sj) % q == 0 for row, tj, sj in zip(A, t, s))


def proof_size_bytes(proof, G=None):
    G = G or get_group()
    pb, qb = (G.p.bit_length() + 7) // 8, (G.q.bit_length() + 7) // 8
    return 2 * pb + (len(proof["t"]) + len(proof["z"]) + 1) * qb

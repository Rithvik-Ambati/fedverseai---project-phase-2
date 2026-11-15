"""Adaptive differential-privacy noise schedule (Aegis-FL phase 2).

Privacy argument (the whole design rests on it).  Every round releases  sum_i clip(x_i) + N(0, (z_t C)^2 I)  so it is a
Gaussian mechanism with sensitivity C and satisfies (alpha, alpha * m_t / 2)-RDP with  m_t = 1 / z_t^2  for every order
alpha.  RDP composes by addition, so after T rounds the RDP curve is  alpha * (sum_t m_t) / 2 :  it depends on the
schedule ONLY through the "mass"  M = sum_t m_t, and (eps, delta) is monotone in M.  Hence

    any schedule with  sum_t m_t <= M_max  has exactly the same (eps, delta) bound as fixed noise z0 = noise_for_eps(eps, T)
    (for which T / z0^2 = M_max), at every Renyi order.

The schedule is chosen ADAPTIVELY (z_t may depend on everything released so far).  Adaptive composition of RDP is valid
as long as the per-round RDP curves are fixed functions of the past and the total is capped (privacy-filter argument of
Feldman & Zrnic, 2021); we enforce the cap as a hard filter on the realised mass of the MOST-spent hospital and the ledger
additionally refuses any hospital whose projected epsilon would exceed eps_max.

What the decision may depend on: the round index, the remaining budget, and the loss of the RELEASED model on the public
validation set (post-processing of released values; the validation set is public by the platform's assumption).  It never
depends on trust states, risk scores or summaries, so (i) the guarantee does not rest on the behaviour channel and (ii) a
suspected hospital never receives less noise than anyone else.
"""
import math

from fedsec.accountant import ALPHAS, rdp_to_eps


def eps_of_mass(m, delta=1e-5):
    if m <= 0:
        return 0.0
    return rdp_to_eps([a * m / 2.0 for a in ALPHAS], delta)


def mass_for_eps(eps, delta=1e-5):
    """Largest mass M with eps_of_mass(M) <= eps (bisection; eps_of_mass is increasing)."""
    if eps <= 0:
        return 0.0
    lo, hi = 0.0, 1e4
    for _ in range(100):
        mid = 0.5 * (lo + hi)
        if eps_of_mass(mid, delta) > eps:
            hi = mid
        else:
            lo = mid
    return lo


class AdaptiveDP:
    """modes:  fixed     z_t = z0 (Phase 1 behaviour)
               uniform   equal mass per remaining round from the remaining budget (equals fixed if nobody drops)
               backload  mass weights (s+1)^p over the remaining rounds (data independent)
               plateau   backload weights, multiplied by (1 + kappa) in rounds where the public validation loss stalls
    """

    def __init__(self, mode, T, eps_target, delta=1e-5, z0=None, p=2.0, kappa=1.0, cap=4.0, floor=0.25, reserve=0.0,
                 stall_thr=0.10):
        self.mode, self.T, self.delta, self.z0 = mode, T, delta, z0
        self.p, self.kappa, self.cap, self.floor, self.stall_thr = p, kappa, cap, floor, stall_thr
        self.M_max = mass_for_eps(eps_target, delta) * (1.0 - reserve)
        self.eps_target = eps_target
        self.loss = []
        self.log = []

    def observe(self, loss):
        self.loss.append(float(loss))

    def stalled(self):
        L = self.loss
        if len(L) < 4:
            return False
        gain = L[-3] - L[-1]
        total = max(L[0] - min(L), 1e-9)
        return gain / total < self.stall_thr

    def mass(self, t, spent):
        """Mass m_t (= 1/z_t^2) for round t given the realised mass `spent` of the most-spent hospital."""
        rem = max(self.M_max - spent, 0.0)
        left = self.T - t
        if left <= 1:
            return rem                                   # last round spends the remainder (never more)
        uniform = rem / left
        if self.mode == "uniform":
            m = uniform
        else:
            w = [(s + 1.0) ** self.p for s in range(t, self.T)]
            if self.mode == "plateau" and self.stalled():
                w[0] *= 1.0 + self.kappa
            m = rem * w[0] / sum(w)
        base = self.M_max / self.T
        return min(max(m, self.floor * base), self.cap * base, rem)

    def z(self, t, spent):
        if self.mode == "fixed":
            return self.z0
        m = self.mass(t, spent)
        z = 1.0 / math.sqrt(m) if m > 1e-12 else 1e6
        self.log.append({"round": t, "z": z, "mass": m, "spent_before": spent, "stalled": self.stalled()})
        return z

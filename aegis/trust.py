"""Three-state trust machine.

TRUSTED    routine behaviour; observations may update the baseline.
UNCERTAIN  elevated risk: extra verification (higher audit probability), NOT a ban, baseline frozen (quarantine).
SUSPICIOUS persistent / strong risk: quarantined pending verification.  The next round the hospital is audited with
           probability 1 and the opened update is checked semantically (aegis.adapter).  A pass restores it, a failure
           is a verified misbehaviour and goes through the existing report_audit -> reputation -> ban path.

Transitions use the confidence-weighted risk  r = R * (0.5 + 0.5 * conf)  with hysteresis:
  TRUSTED   -> UNCERTAIN    r >= th_unc
  UNCERTAIN -> SUSPICIOUS   r >= th_sus for `m_sus` consecutive rounds, or r >= th_hard with conf >= conf_hard
  UNCERTAIN -> TRUSTED      r <  th_unc for `n_clear` consecutive rounds
  SUSPICIOUS-> TRUSTED      a passed verification (restore)
tau (the trust score) is an EWMA of 1 - r; it is logged and used by the controller for tie-breaking.
"""
from dataclasses import dataclass

TRUSTED, UNCERTAIN, SUSPICIOUS = "trusted", "uncertain", "suspicious"


@dataclass
class TrustParams:
    th_unc: float = 0.35
    th_sus: float = 0.60
    th_hard: float = 0.90
    conf_hard: float = 0.75
    m_sus: int = 2
    n_clear: int = 2
    beta: float = 0.3


class Trust:
    def __init__(self, params: TrustParams = None, simple=False):
        """simple=True: no Uncertain stage / hysteresis (ablation): R >= th_sus in one round => SUSPICIOUS."""
        self.p = params or TrustParams()
        self.simple = simple
        self.state, self.tau, self.hi, self.lo, self.verified = {}, {}, {}, {}, {}

    def _get(self, c):
        self.state.setdefault(c, TRUSTED)
        self.tau.setdefault(c, 1.0)
        self.hi.setdefault(c, 0)
        self.lo.setdefault(c, 0)
        return self.state[c]

    def update(self, c, R, conf):
        p = self.p
        st = self._get(c)
        r = R * (0.5 + 0.5 * conf)
        self.tau[c] = (1 - p.beta) * self.tau[c] + p.beta * (1 - r)
        if st == SUSPICIOUS:
            return st                       # only a verification outcome can change it
        if self.simple:
            self.state[c] = SUSPICIOUS if R >= p.th_sus else TRUSTED
            return self.state[c]
        self.hi[c] = self.hi[c] + 1 if r >= p.th_sus else 0
        if st == TRUSTED:
            if r >= p.th_unc:
                st = UNCERTAIN
        elif st == UNCERTAIN:
            self.lo[c] = self.lo[c] + 1 if r < p.th_unc else 0
            if self.hi[c] >= p.m_sus or (r >= p.th_hard and conf >= p.conf_hard):
                st = SUSPICIOUS
            elif self.lo[c] >= p.n_clear:
                st = TRUSTED
        if st == TRUSTED:
            self.lo[c] = 0
        self.state[c] = st
        return st

    def verification(self, c, passed):
        """Outcome of a verification of a SUSPICIOUS/UNCERTAIN hospital."""
        self._get(c)
        if passed:
            if self.state[c] == SUSPICIOUS:
                self.state[c] = TRUSTED          # restored
                self.tau[c] = max(self.tau[c], 0.7)
                self.hi[c] = self.lo[c] = 0
            self.verified[c] = self.verified.get(c, 0) + 1
        else:
            self.state[c] = SUSPICIOUS

    def trusted_flags(self, cids):
        return {c: self._get(c) == TRUSTED for c in cids}

"""AegisFederation: a thin subclass of fedsec.federation.Federation (fedsec/ is not modified).

Hooks used
  _clean_update   hospital side: trains (honestly or as the configured adversary) and computes the behaviour summary
                  it CLAIMS together with its commitment
  select_audits   (sim ledger) wrapped so the audit draw uses per-hospital probabilities from the controller
  _audit          after the existing bound/noise check, an optional SEMANTIC verification of the opened update
  run_round       policy for round r is fixed from round r-1 information; the detector / trust / controller run after
                  the round

Privacy: the server still only sees the aggregate.  The behaviour summary (5 scalars + a public random sketch of the
CLIPPED update) goes to the auditor, never to the server; it is NOT covered by the DP accountant unless
`summary_noise > 0`, in which case a separate accountant (`behaviour_eps`) charges it.  Suspected hospitals never get
weaker DP: the per-hospital noise plan is untouched.
"""
import hashlib
from dataclasses import dataclass, field

import numpy as np

from fedsec.accountant import RDPAccountant
from fedsec.data import global_test, global_val
from fedsec.federation import Config, Federation, decode, noise_vec
from fedsec.model import build, evaluate, n_params, predict_logits, set_flat

from . import attacks as A
from .behaviour import FEATURES, Probe, _trig_probs, hospital_features, sketch
from .chainpolicy import PolicyBridge
from .controller import adaptive_policy, fixed_policy, policy_hash
from fedsec.federation import model_hash
from .adp import AdaptiveDP, mass_for_eps
from .data import make_clients
from .detector import Detector, DetectorParams, VARIANTS
from .mpc import MPCDetector
from .trust import SUSPICIOUS, TRUSTED, UNCERTAIN, Trust, TrustParams


@dataclass
class AegisConfig(Config):
    aegis: bool = False                 # run the behaviour monitor
    act: bool = True                    # False = monitor only (log, never change audits / verification)
    variant: str = "V4_coord"           # key of detector.VARIANTS
    det: dict = field(default_factory=dict)      # DetectorParams overrides (weights, bias, ...)
    trust_simple: bool = True           # True: no Uncertain stage / hysteresis
    trust: dict = field(default_factory=dict)
    audit_policy: str = "fixed"         # "fixed" | "adaptive"
    audit_budget: float = 0.25          # expected audits per hospital per round (adaptive total budget)
    a_min: float = 0.02
    a_max: float = 0.9
    verify_scope: str = "gated"         # "none" | "gated" (Uncertain/Suspicious) | "all" (every audited hospital)
    k_sem: float = 4.0                  # semantic verification: fail if dloss > crowd median + k_sem * robust sigma
    sem_strikes: int = 2                # semantic failures needed before a ban (earlier ones only exclude the update);
                                        # a misreported summary is hard evidence and is a one-strike ban
    adv: dict = field(default_factory=dict)      # {cid: (kind, kwargs)}  see aegis.attacks.build_adversaries
    dirichlet_alpha: float = None
    sketch_dim: int = 32
    summary_noise: float = 0.0          # std of Gaussian noise on each normalised summary coordinate (0 = none)
    record_stream: bool = False         # keep the raw feature/sketch stream (offline detector tuning)
    chain_policy: bool = False          # evm / besu only: commit the policy and run the new contract functions
    adp: str = "fixed"                  # adaptive DP schedule: fixed | uniform | backload | plateau  (aegis/adp.py)
    adp_kw: dict = field(default_factory=dict)   # p, kappa, cap, floor, reserve, stall_thr
    adp_eps: float = 8.0                # total (eps, delta) budget the schedule spends exactly
    detector: str = "plain"             # plain | mpc (secret-shared monitor, aegis/mpc.py) | mpc_plain (same maths in clear)
    mpc_kw: dict = field(default_factory=dict)   # scheme, k, t, quant_bits
    zk_sketch: bool = False             # every hospital proves its claimed sketch matches its committed update (aegis/zkbeh.py)
    unc_audit: float = 0.0              # early intervention: audit probability floor for UNCERTAIN hospitals (0 = off)
    extra_feat: bool = False            # add the backdoor-trigger sensitivity feature "trig" to the summary


def cfg_extra(f):
    return f.cfg.extra_feat


class AegisFederation(Federation):
    def __init__(self, cfg: AegisConfig):
        super().__init__(cfg)
        self.clients = make_clients(cfg.n_clients, cfg.seed, cfg.val_frac, cfg.dataset, cfg.dirichlet_alpha)
        self.Xte, self.yte = global_test(self.clients)
        self.Xva, self.yva = global_val(self.clients)
        if cfg.val_gate:
            self._val_cur = self._val_loss(self.w)
        self.mon_model = build(n_in=self.clients[0].Xtr.shape[1], hidden=cfg.hidden, seed=cfg.seed)
        self.probe = Probe(self.Xva, self.yva, self.clients[0].Xtr.shape[1], self.d, cfg.seed, sketch_dim=cfg.sketch_dim)
        self._round = 0
        self.adv = A.build_adversaries(cfg.adv, ctx_factory=lambda cid: self._ctx(cid, self._round), seed=cfg.seed)
        self.by_id = {c.cid: c for c in self.clients}
        if cfg.aegis and cfg.detector != "plain":
            self.detector = MPCDetector(cfg.det, use_mpc=(cfg.detector == "mpc"), seed=cfg.seed, **cfg.mpc_kw)
        else:
            self.detector = Detector(DetectorParams(**{**{"comps": dict(VARIANTS[cfg.variant])}, **cfg.det})) if cfg.aegis else None
        self._zk_fail, self._base_trig = set(), None
        self.trust = Trust(TrustParams(**cfg.trust), simple=cfg.trust_simple) if cfg.aegis else None
        self.cids = [c.cid for c in self.clients]
        self.policy = fixed_policy(self.cids, cfg.audit_rate)
        self.policy_log, self.alog, self.vlog, self.stream = [], [], [], []
        self._agg_dir = None
        self._prev_rep = {}
        self._upd, self._rep, self._claim, self._sk = {}, {}, {}, {}
        self.beh_acct = {c: RDPAccountant(cfg.delta) for c in self.cids}
        self._w_pre = self.w.copy()
        self._base_loss = self._base_p = None
        self.sem_fail = {}
        self.strikes, self._sem_ran, self._restored, self.policy_checks = {}, set(), set(), []
        self.bridge = None
        self.adp = AdaptiveDP(cfg.adp, cfg.rounds, cfg.adp_eps, cfg.delta, z0=cfg.z, **cfg.adp_kw) if cfg.adp != "fixed" else None
        if cfg.chain_policy and self.contract is not None and getattr(self.contract, "backend", "sim") == "evm":
            self._wire_chain()
        if self.contract is not None and getattr(self.contract, "backend", "sim") == "sim":
            self.contract.select_audits = self._select_audits
            self._orig_report = self.contract.report_audit
            self.contract.report_audit = self._report_audit

    # ------------------------------------------------------------ adaptive DP (same noise for EVERY hospital)
    def _plan(self, n_cand):
        cfg = self.cfg
        if self.adp is None or cfg.dp != "distributed":
            return super()._plan(n_cand)
        if not self.adp.loss:
            self.adp.observe(self.probe.val_loss(self.mon_model, self.w))
        spent = max(mass_for_eps(self.eps(c), cfg.delta) for c in self.cids) if self._round > 0 else 0.0
        z = self.adp.z(self._round, spent)
        return z * cfg.clip / np.sqrt(min(self.h, n_cand)), "distributed"

    # ------------------------------------------------------------ hospital side
    def _ctx(self, cid, r):
        return A.Ctx(r, cid, self._w_pre if r == self._round else self.w, self.work, self.by_id[cid], self.cfg,
                     self._agg_dir, self.probe)

    def _clean_update(self, c, r):
        cfg = self.cfg
        ctx = self._ctx(c.cid, r)
        adv = self.adv.get(c.cid)
        u = adv.update(ctx) if adv else ctx.honest()
        rep = adv.reported(ctx, u) if adv else u
        self._upd[c.cid], self._rep[c.cid] = u, rep
        f = hospital_features(rep, self._w_pre, self.mon_model, self.probe, cfg.clip,
                              u_prev=self._prev_rep.get(c.cid), agg_prev=self._agg_dir,
                              base_loss=self._base_loss, base_p=self._base_p, base_trig=self._base_trig)
        feat_only_lie = adv is not None and adv.lie == "features" and adv.active(r)
        sk = sketch(self.probe, u if feat_only_lie else rep)
        if cfg.zk_sketch and not np.allclose(sk, sketch(self.probe, u), atol=1e-12):
            self._zk_fail.add(c.cid)        # the linear-relation proof (aegis.zkbeh) cannot verify: forged sketch
        if cfg.summary_noise > 0:
            rng = np.random.RandomState(cfg.seed * 65537 + r * 101 + c.cid)
            f, sk = self._noisy(f, sk, rng)
            z = cfg.summary_noise / 1.0
            self.beh_acct[c.cid].add(z / 2.0 / np.sqrt(len(FEATURES) + len(sk)))   # see _noisy: L2 sensitivity 2*sqrt(m)
        self._claim[c.cid], self._sk[c.cid] = f, sk
        return u

    def _noisy(self, f, sk, rng, scale=None):
        """Gaussian release of the normalised summary: every coordinate is clipped to [-1, 1] first, so the L2
        sensitivity is 2*sqrt(m) and the noise multiplier is  summary_noise / (2 sqrt(m))."""
        C = self.cfg.clip
        s = self.cfg.summary_noise
        g = dict(f)
        g["norm"] = float(np.clip(f["norm"], 0, 1)) + rng.normal(0, s)
        for k in ("cos_prev", "cos_agg"):
            if not np.isnan(f[k]):
                g[k] = float(np.clip(f[k], -1, 1)) + rng.normal(0, s)
        g["dloss"] = float(np.clip(f["dloss"] / 0.5, -1, 1)) * 0.5 + rng.normal(0, s) * 0.5
        g["js"] = float(np.clip(f["js"] / 0.1, 0, 1)) * 0.1 + rng.normal(0, s) * 0.1
        sk2 = np.clip(sk / C, -1, 1) * C + rng.normal(0, s, size=sk.shape) * C
        return g, sk2

    # ------------------------------------------------------------ on-chain policy (hardhat / besu)
    def _wire_chain(self):
        ct, cfg = self.contract, self.cfg
        self.bridge = PolicyBridge(ct, int(cfg.a_min * 1e6), int(cfg.a_max * 1e6), int(cfg.audit_budget * 1e6),
                                   cfg.sem_strikes)
        orig_begin, orig_report = ct.begin_round, ct.report_audit

        def begin(r, cands, plan, k):
            adm, ref = orig_begin(r, cands, plan, k)
            self.bridge.commit_policy(r, self.policy, model_hash(self._w_pre))
            return adm, ref

        def select(r, rate):
            chosen = self.bridge.allocate_audits(r)
            self.policy_checks.append((r,) + self.bridge.verify_policy(r))
            return chosen

        def report(r, cid, ok, reason=""):
            if cid in self._sem_ran:
                return self.bridge.report_verification(r, cid, ok, reason)
            return orig_report(r, cid, ok, reason)
        ct.begin_round, ct.select_audits, ct.report_audit = begin, select, report

    # ------------------------------------------------------------ audits
    def _select_audits(self, r, rate, min_one=True):
        import hashlib as H
        ct, cfg = self.contract, self.cfg
        rd = ct.rounds[r]
        seed = H.sha256(rd["beacon"] + bytes.fromhex(rd["root"])).digest()
        boost = rate if rate > cfg.audit_rate else 0.0
        chosen = []
        for cid in sorted(rd["commit"]):
            u = int.from_bytes(H.sha256(seed + cid.to_bytes(4, "big")).digest(), "big") / 2 ** 256
            if cfg.audit_policy == "adaptive":
                p = max(self.policy.get(cid, cfg.audit_rate), boost)
            else:
                p = 1.0 if self.policy.get(cid, 0.0) >= 1.0 else rate
            if u < p or cid in self._zk_fail:
                chosen.append(cid)
        rd["audit_set"] = chosen
        ct.tx("select_audits", {"round": r, "set": chosen}, storage_bytes=32)
        return chosen

    def _report_audit(self, r, cid, ok, reason=""):
        """Strike rule: the first (cfg.sem_strikes-1) semantic failures exclude the update but do not touch reputation."""
        if not ok and reason.startswith("semantic") and self.strikes.get(cid, 0) < self.cfg.sem_strikes - 1:
            self.strikes[cid] = self.strikes.get(cid, 0) + 1
            self.contract._ev(r, "semantic_strike", cid=cid, strikes=self.strikes[cid])
            return self._orig_report(r, cid, True, "semantic strike (update excluded this round, ban needs confirmation)")
        return self._orig_report(r, cid, ok, reason)

    def _needs_sem(self, cid):
        sc = self.cfg.verify_scope
        if sc == "all":
            return True
        if sc == "gated" and self.trust is not None:
            return self.trust.state.get(cid, TRUSTED) in (UNCERTAIN, SUSPICIOUS)
        return False

    def _audit(self, r, cid, enc_x, rr, seed, beacon, sigma):
        ok, why = super()._audit(r, cid, enc_x, rr, seed, beacon, sigma)
        if ok and cid in self._zk_fail:
            return False, "forged summary: sketch proof failed"
        if not ok or self.cfg.norm_proof == "zk" or not self._needs_sem(cid):
            return ok, why
        clean = decode(enc_x, self.q) - (noise_vec(seed, beacon, sigma, self.d) if sigma > 0 else 0.0)
        was_sus = self.trust is not None and self.trust.state.get(cid) == SUSPICIOUS
        self._sem_ran.add(cid)
        ok2, why2, dl = self._semantic_verify(cid, clean)
        if ok2 and was_sus:
            self._restored.add(cid)
        self.vlog.append({"round": r, "cid": cid, "ok": ok2, "why": why2, "dloss": dl,
                          "truth_attack": self._truth(cid, r)})
        if self.trust is not None:
            self.trust.verification(cid, ok2)
        return (ok2, why2)

    def _semantic_verify(self, cid, clean):
        """Auditor-side: recompute the claimed summary from the OPENED update; fail on a misreport or on a clearly
        harmful update relative to the crowd of claimed summaries (public validation set)."""
        cfg = self.cfg
        f = hospital_features(clean, self._w_pre, self.mon_model, self.probe, cfg.clip,
                              u_prev=self._prev_rep.get(cid), agg_prev=self._agg_dir,
                              base_loss=self._base_loss, base_p=self._base_p, base_trig=self._base_trig)
        claimed = self._claim[cid]
        if cfg.summary_noise == 0:
            for k in ("norm", "dloss", "js") + (("trig",) if "trig" in claimed else ()):
                if abs(f[k] - claimed[k]) > 1e-3 + 1e-3 * abs(f[k]):
                    return False, f"claimed {k} does not match the opened update", f["dloss"]
        ref = np.array([self._claim[c]["dloss"] for c in self._claim if c != cid])
        if len(ref) >= 3:
            m = float(np.median(ref))
            s = max(1.4826 * float(np.median(np.abs(ref - m))), 0.01)
            if f["dloss"] > 0 and f["dloss"] - m > cfg.k_sem * s:
                return False, "semantic verification failed (update harms the public validation loss)", f["dloss"]
        return True, "", f["dloss"]

    # ------------------------------------------------------------ truth bookkeeping
    def _truth(self, cid, r):
        adv = self.adv.get(cid)
        return bool(adv and adv.malicious and adv.is_attacking(r, cid))

    # ------------------------------------------------------------ rounds
    def run_round(self, r):
        self._round = r
        self._w_pre = self.w.copy()
        self._upd, self._rep, self._claim, self._sk = {}, {}, {}, {}
        self._sem_ran, self._restored = set(), set()
        self._base_loss = self.probe.val_loss(self.mon_model, self._w_pre)
        self._base_p = self.probe.probs(self.mon_model, self._w_pre)
        self._base_trig = _trig_probs(self.mon_model, self.probe, self._w_pre) if cfg_extra(self) else None
        self._zk_fail = set()
        states = dict(self.trust.state) if self.trust else {}
        self.policy_log.append({"round": r, "policy": dict(self.policy), "hash": policy_hash(r, self.policy, states)})
        rec = super().run_round(r)
        self._end(r, rec)
        return rec

    def _end(self, r, rec):
        cfg = self.cfg
        if self.adp is not None:
            self.adp.observe(self.probe.val_loss(self.mon_model, self.w))
        ids = sorted(self._upd)
        banned = set(rec.get("refused", {}))
        failed = set(rec.get("audit_failed", []))
        audited = set(rec.get("audited", []))
        if self.contract is not None:
            for c in self.cids:
                if self.contract.clients[c]["banned"]:
                    banned.add(c)
        out = {}
        if cfg.aegis and len(ids) >= 3:
            feats = {c: self._claim[c] for c in ids}
            if cfg.record_stream:
                self.stream.append({"round": r, "feats": {c: dict(f) for c, f in feats.items()},
                                    "sk": {c: self._sk[c].copy() for c in ids},
                                    "truth": {c: self._truth(c, r) for c in ids}})
            import time as _t
            _t0 = _t.perf_counter()
            out = self.detector.step(r, feats, self._sk)
            self.timers["aegis_detector"] += _t.perf_counter() - _t0
            old_state = dict(self.trust.state)
            for c in ids:
                self.trust.update(c, out[c]["R"], out[c]["conf"])
            if self.bridge is not None:
                self._chain_record(r, ids, out, old_state)
            # a hospital that just failed a verification this round stays quarantined/banned (handled in _audit)
            self.detector.commit(self.trust.trusted_flags(ids))
        for c in ids:
            o = out.get(c, {})
            self.alog.append({"round": r, "cid": c, "truth_attack": self._truth(c, r),
                              "kind": self.adv[c].kind if c in self.adv else "honest",
                              "R": o.get("R", np.nan), "conf": o.get("conf", np.nan),
                              "state": self.trust.state.get(c, TRUSTED) if self.trust else "",
                              "audited": c in audited, "audit_failed": c in failed,
                              "in_aggregate": (not rec.get("rejected")) and c not in failed and c not in banned,
                              "banned": c in banned or (self.contract is not None and self.contract.clients[c]["banned"]),
                              "p_audit": self.policy.get(c, np.nan),
                              **{f"f_{k}": self._claim[c][k] for k in FEATURES},
                              **({"f_trig": self._claim[c]["trig"]} if "trig" in self._claim[c] else {})})
        for c in ids:
            self._prev_rep[c] = self._rep[c]
        delta = self.w - self._w_pre
        if np.linalg.norm(delta) > 1e-12:
            self._agg_dir = delta
        # next round's policy (committed before the round starts)
        if cfg.aegis and cfg.act and self.trust is not None:
            if cfg.audit_policy == "adaptive":
                R = {c: out[c]["R"] for c in out}
                K = {c: out[c]["conf"] for c in out}
                self.policy = adaptive_policy(self.cids, R, K, self.trust.state, cfg.audit_budget, cfg.a_min, cfg.a_max)
            else:
                self.policy = fixed_policy(self.cids, cfg.audit_rate)
                for c, s in self.trust.state.items():
                    if s == SUSPICIOUS:
                        self.policy[c] = 1.0
        if cfg.aegis and cfg.act and cfg.unc_audit > 0 and self.trust is not None:
            for c, st in self.trust.state.items():
                if st == UNCERTAIN:
                    self.policy[c] = max(self.policy.get(c, 0.0), cfg.unc_audit)
        rec["aegis"] = {c: {"R": out[c]["R"], "state": self.trust.state[c]} for c in out}

    def _chain_record(self, r, ids, out, old_state):
        """Log risk / trust transitions on chain (batched).  Quarantine and restore use their own functions."""
        br = self.bridge
        with self.contract.batch():
            for c in ids:
                if self.contract.clients[c]["banned"]:
                    continue
                new = self.trust.state[c]
                if c in self._restored and self.contract.contract.functions.trustState(self.contract.client_addr[c]).call() == 2:
                    br.restore(r, c)
                elif new == SUSPICIOUS and old_state.get(c) != SUSPICIOUS:
                    br.quarantine(r, c)
                br.record_risk(r, c, out[c]["R"], out[c]["conf"], new)
                if self.cfg.summary_noise > 0:
                    m = len(FEATURES) + len(self._sk[c])
                    br.charge_behaviour(r, c, 2.0 * m / self.cfg.summary_noise ** 2)

    def result(self):
        res = super().result()
        res["aegis"] = {"alog": self.alog, "vlog": self.vlog, "policy_log": self.policy_log, "stream": self.stream,
                        "beh_eps": {c: a.eps() if a.steps else 0.0 for c, a in self.beh_acct.items()},
                        "states": dict(self.trust.state) if self.trust else {},
                        "adp_log": list(self.adp.log) if self.adp is not None else [],
                        "mpc_cost": self.detector.cost() if hasattr(self.detector, "cost") else {}}
        bd = [a for a in self.adv.values() if a.kind == "backdoor"]
        if bd:
            Xneg = self.Xte[self.yte == 0]
            set_flat(self.mon_model, self.w)
            clean_fp = float((predict_logits(self.mon_model, Xneg) > 0).mean())
            asr = float((predict_logits(self.mon_model, bd[0].apply_trigger(Xneg)) > 0).mean())
            res["aegis"].update(asr=asr, clean_fp=clean_fp)
        return res

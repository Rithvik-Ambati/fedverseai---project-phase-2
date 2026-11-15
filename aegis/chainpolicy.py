"""web3 bridge for the Aegis-FL policy section of PrivacyLedger.sol (hardhat or besu backend of fedsec.evmchain.EVMChain).

All calls go through EVMChain._send, so gas is metered per method in `chain.gas_by_method` like every other transaction.
The contract proves that the audit controller followed its constraints; it cannot prove that the risk assessment behind
the policy was correct (see the contract comment and the paper, Section 6).
"""
from eth_abi import encode
from eth_utils import keccak

STATE = {"trusted": 0, "uncertain": 1, "suspicious": 2}
PPM = 1_000_000


class PolicyBridge:
    def __init__(self, chain, min_ppm=20_000, max_ppm=900_000, budget_ppm=250_000, strikes=2):
        self.ch = chain
        self.bounds = (min_ppm, max_ppm, budget_ppm, strikes)
        chain._send("setPolicyBounds", chain.owner, min_ppm, max_ppm, budget_ppm, strikes,
                    display={"min": min_ppm, "max": max_ppm, "budget": budget_ppm})
        self.records = {}

    # ---------------------------------------------------------------- helpers
    def _addr(self, cid):
        return self.ch.client_addr[cid]

    @staticmethod
    def to_ppm(p):
        return int(max(0, min(PPM, round(p * PPM))))

    # ---------------------------------------------------------------- calls
    def commit_policy(self, r, probs, model_hash_hex):
        cids = sorted(probs)
        ppm = [self.to_ppm(probs[c]) for c in cids]
        mh = bytes.fromhex(model_hash_hex)
        states = [self.ch.contract.functions.trustState(self._addr(c)).call() for c in cids]
        self.ch._send("commitPolicy", self.ch.auditor, r, [self._addr(c) for c in cids], ppm, mh,
                      display={"round": r, "n": len(cids)})
        rec = self.ch.contract.functions.policyRecord(r).call()
        eps = self.ch.contract.functions.policyEps(r).call()
        mine = keccak(encode(["uint256", "address[]", "uint256[]", "uint8[]", "uint256", "bytes32"],
                             [r, [self._addr(c) for c in cids], ppm, states, eps, mh]))
        assert rec == mine, "on-chain policy record differs from the off-chain recomputation"
        self.records[r] = rec.hex()
        return rec.hex()

    def record_risk(self, r, cid, R, conf, state):
        self.ch._send("recordRisk", self.ch.auditor, r, self._addr(cid), int(round(R * 10_000)), int(round(conf * 10_000)),
                      STATE[state], display={"round": r, "cid": cid})

    def quarantine(self, r, cid):
        self.ch._send("quarantineHospital", self.ch.auditor, r, self._addr(cid), display={"round": r, "cid": cid})

    def restore(self, r, cid):
        self.ch._send("restoreHospital", self.ch.auditor, r, self._addr(cid), display={"round": r, "cid": cid})

    def allocate_audits(self, r):
        self.ch._send("allocateAudit", self.ch.server, r, display={"round": r})
        chosen = [self.ch.cid_of[a] for a in self.ch.contract.functions.getAuditSet(r).call()]
        self.ch.rounds[r]["audit_set"] = chosen
        self.ch.tx_log[-1]["args"]["set"] = chosen
        return chosen

    def report_verification(self, r, cid, ok, reason=""):
        evs = self.ch._send("reportVerification", self.ch.auditor, r, self._addr(cid), bool(ok), reason or "",
                            display={"round": r, "cid": cid, "ok": bool(ok)})
        for name, a in evs:
            if name == "AuditResult":
                self.ch.clients[cid]["rep"] = a["rep"] / 10000
                self.ch.clients[cid]["banned"] = a["banned"]
                if not ok:
                    self.ch._ev(r, "audit_fail" if a["banned"] else "semantic_strike", cid=cid, reason=reason,
                                rep=round(a["rep"] / 10000, 2), banned=a["banned"])

    def charge_behaviour(self, r, cid, invz2):
        self.ch._send("chargeBehaviour", self.ch.auditor, r, self._addr(cid), int(invz2 * 10 ** 18),
                      display={"round": r, "cid": cid})

    def verify_policy(self, r):
        evs = self.ch._send("verifyPolicy", self.ch.auditor, r, display={"round": r})
        for name, a in evs:
            if name == "PolicyChecked":
                return bool(a["ok"]), int(a["code"])
        raise RuntimeError("no PolicyChecked event")

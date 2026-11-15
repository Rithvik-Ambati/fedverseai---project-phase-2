# Aegis-FL Phase 2: gap analysis and implementation plan

Baseline (branch `aegis-fl`, commit 46f905a): 100 tests pass; Phase 1 results in `results/aegis/` (never overwritten; Phase 2 writes to `results/aegis2/`).

## What exists (inspected, not assumed)

| Area | State |
|---|---|
| DP | Distributed Gaussian noise, one fixed `z` for all rounds (`Config.z`), RDP accountant (`fedsec/accountant.py`, Gaussian only, linear in `1/z^2`), per-client budget enforced at admission by the ledger (`eps_max`). `_plan()` is the single place the per-round noise is decided. |
| Secure aggregation | Bonawitz-style (`fedsec/secagg.py`); server sees only the aggregate. |
| Verification | Pedersen vector commitments; ZK proof of `||clean update|| <= C` (bit-decomposition range proof); seeded noise audit. |
| Monitor (Phase 1) | Hospital-claimed summary (6 scalars + 32-d public sketch) sent to the **auditor in the clear**; EWMA/quarantine/heterogeneity detector; trust states; semantic verification at audit. |
| Contract | Policy commitment / verification functions (Phase 1). |

## Gaps (from HEADLINES.md and the code)

| # | Gap | Evidence |
|---|---|---|
| G1 | **No adaptive DP schedule** (only `fixed` z). | `Config.z`, `_plan()`; HEADLINES "not built". |
| G2 | **Behaviour channel is plaintext to the auditor** and unprotected by DP; noisy summaries destroy detection (E9). No secure aggregation, MPC, threshold encryption or proofs on summaries. | E9, `adapter._noisy`. |
| G3 | **Forged summaries evade** the risk-gated configuration (ban 0.00). | E10. |
| G4 | **Backdoor not detected** (ASR 0.38 vs 0.37). No dedicated feature. | E5. |
| G5 | **Collusion** collapses at 40%; coordination score gave no benefit. **Mimicry** stays clean. | E2, E4. |
| G6 | **Early intervention**: attacker updates reach the aggregate in ~6 of 9 attack rounds. | E1. |
| G7 | No comparison implementations for FLAURA / FedSentinel / BPFLH / BRAFed / Palit / Lesaignoux (Phase 1 could not locate the first four). | paper. |
| G8 | No precision/recall/F1 columns, no membership-inference or leakage measurement. | `aegis/metrics.py`. |

## Proposed sequence, dependencies, risks and security implications

1. **Adaptive DP (G1)** - new `aegis/adp.py`, hooked through `AegisFederation._plan` only (no `fedsec` edit).
   *Key fact used:* every round is a Gaussian release, RDP is `alpha * m_t / 2` with `m_t = 1/z_t^2`, so ANY schedule with `sum_t m_t <= M_max` has exactly the same (eps, delta) as fixed noise at the same budget, at every order alpha. The schedule is a hard filter on the summed mass. The decision may use only public information (round index, remaining budget, loss of the released model on the public validation set - post-processing of released values). It never uses trust states, so no hospital's noise depends on suspicion. *Risk:* utility may not improve; reported either way. *Dependency:* none.
2. **Privacy-preserving behaviour monitor (G2, G3)** - `aegis/mpc.py`, `aegis/zkbeh.py`.
   (a) additive secret sharing of summaries among 3 non-colluding validators (semi-honest, passive-secure against one corrupt validator): crowd mean/variance revealed, individual values hidden; (b) Beaver-triple multiplication (trusted-dealer offline phase, stated) for squared deviations so that only a scalar score is revealed; (c) a real Sigma-protocol proof that the claimed sketch is the correct linear function of the Pedersen-committed update (proves *correct computation of a linear summary from the committed update*, not benignity); (d) threshold (Shamir) variant. Explicit non-claims: not malicious-secure MPC, not a proof of benignity, nonlinear features (loss, JS divergence) not proved.
   *Risk:* cost; noise sensitivity of the proof. *Dependency:* group parameters from `fedsec/pedersen.py`.
3. **Detection upgrades (G4-G6)** - new features/rules behind flags: update-concentration (backdoor signature), early provisional hold (exclude suspected hospital's update from the aggregate pending verification), robustness to noisy/clipped/partial summaries. Evaluate honestly; report negatives.
4. **Related work (G7)** - web search; fair-comparison only where code/config is available.
5. **Experiments E11-E17** with seeds 0-19 (tuning seeds 100-105 only if a parameter is tuned), paired seeds, same data/model/attacks as Phase 1.
6. **Paper, README, HEADLINES2, zip.**

Constraints held throughout: server sees only the aggregate; no suspected hospital receives weaker DP; nothing in `fedsec/` edited; Phase 1 CSVs untouched; no pushes.

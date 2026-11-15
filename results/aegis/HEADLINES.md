# Aegis-FL: headline claims and what supports them

Every number below is produced by `experiments/aegis/run.py` (seeds 0-19 for results, 100-105 for tuning) and stored in the CSV named in the "Source" column. Run `python report/render_paper.py` to see the values inserted in the paper. Verdicts: **supported**, **partly**, **not supported**.

| # | Claim | Source | Verdict |
|---|-------|--------|---------|
| 1 | The base platform never flags an in-bound label-flipping hospital (norm bound, validation gate, ZK norm proof all pass it). | `e1_poisoning.csv` (Original, + validation gate, + ZK rows: ban 0.00) | **supported** |
| 2 | Aegis-FL bans label flippers that the base platform cannot (flip100 ban 0.35, flip50 0.30, signflip 0.5 more than Original; Wilcoxon p<0.02 for flip100/flip50, p<0.01 sign-flip/replace). | `e1_poisoning.csv`, `significance.csv` | **supported** |
| 3 | The same for 25% label flips. | `significance.csv` (p=0.317, CI includes 0) | **not supported** |
| 4 | Detection is complete. | `e1_poisoning.csv`: most attackers are not banned within 14 rounds; attacker updates still reach the aggregate in about 6 of 9 attack rounds. | **not supported** (detection is partial) |
| 5 | Aegis-FL improves final accuracy under attack. | `significance.csv`: all accuracy differences have CIs containing 0. | **not supported** |
| 6 | Few false bans on honest non-IID hospitals. | `e2_confusion.csv`: 0.1% at 8 hospitals, 1.9% at 16; benign prior-shift hospital often "uncertain" and 5% banned at 16. | **partly** (low, not zero) |
| 7 | Mimicking attackers are detected. | `e2_confusion.csv`: mimic stays clean in 85-90% of runs. | **not supported** |
| 8 | Trust states + semantic verification are more audit-efficient than uniform auditing. | `e3_audit_budget.csv` | **supported** (25% budget beats uniform 50%; uniform 100% still bans more) |
| 9 | Risk-proportional audit allocation beats fixed audits at equal budget. | `e3_audit_budget.csv`: differences are in both directions, within sd. | **not supported** |
| 10 | Detection of collusion, and benefit of the coordination score. | `e4_collusion.csv`: colluders flagged at 10-30%, ban rate collapses at 40%; variant without coordination score is as good or better. | detection **partly**; coordination score **not supported** |
| 11 | Backdoor attacks are mitigated. | `e5_backdoor_drift.csv`: ASR 0.38 vs 0.37 original. | **not supported** |
| 12 | Heterogeneity adjustment lowers false flags; quarantined baselines help recall. | `e6_ablation.csv` | **supported** for false flags; quarantine **partly** (differences near one sd) |
| 13 | Aegis-FL matches robust aggregators (median, trimmed mean, Krum, Multi-Krum, FLTrust) on accuracy/ASR. | `e7_baselines.csv` | **not supported**; those baselines see plaintext updates, run without DP/SecAgg, and are better on accuracy and backdoor ASR. Not like-for-like. |
| 14 | Monitor overhead is small. | `e8_overhead.csv`: 152 B/hospital/round; detector 3 ms (8) to 147 ms (64) per round, quadratic. | **supported** |
| 15 | The policy contract proves the controller followed its constraints at modest gas. | `chain_policy.csv`, `chain_policy_rounds.csv`, `tests/test_aegis_chain.py`; verifyPolicy true in 8/8 rounds on Hardhat and Besu. | **supported** (it does NOT prove the risk assessment was correct) |
| 16 | Policy adds no latency. | `chain_policy_rounds.csv` is noisy (warm-up). | **not claimed** |
| 17 | The behaviour channel can be protected with noise while keeping detection. | `e9_summary_privacy.csv`: noise 0.1 drops flip100 ban from 0.35 to 0.00; noise 0.25 gives zero detection. | **not supported** |
| 18 | Forged summaries are caught. | `e10_summary_forgery.csv`: 0.00 ban under risk-gated verification; 0.95 if every audited hospital is verified. | **partly** (only with universal verification of audited hospitals) |
| 19 | Server still sees only the aggregate; no hospital gets weaker DP. | `tests/test_aegis_integration.py` (declared sigma identical for flagged and banned hospitals), design. | **supported** (by test and design) |

## Things not built or not available (stated, not faked)

- **Adaptive / time-adaptive DP noise schedule** (Kiani et al.): **not implemented**; no result uses it.
- **Private or MPC sketches, private monitoring**: **not built**. The behaviour channel is visible to the auditor (assumption A1/A2) and is outside the DP guarantee unless `summary_noise>0` (E9).
- **FLAURA, FedSentinel, BPFLH, BRAFed**: literature search found no matching papers; neither described nor compared. Palit (2025) and Lesaignoux et al. (2026) were found, cited qualitatively, **not re-implemented**.
- **TEE/attested auditor**: not built; the auditor is trusted.
- **Compiled PDF**: no LaTeX engine is installed on the development machine; `paper/aegis_fl_paper.tex` is rendered and consistency-checked (`report/check_paper.py`) but **has not been compiled**.
- **Real hospital data**: all experiments use the synthetic generator of the base platform (plus Dirichlet label skew).
- **Limitations**: detector tuned at 8 hospitals; tuning and test attack families overlap (disjoint seeds only); single machine; demo-sized cryptography; banning a hospital slightly raises the others' epsilon under the existing accountant (nominal 8.396 vs 8.750 in one measured run, `facts.json`).
- **Baseline reproduction**: frozen CSVs of the ledger-path experiments (attacks, audit_tradeoff) differ from re-runs of the current code by up to 0.0177 / 0.0745 in group means; adaptive_audit and baselines reproduce bit-identically (`baseline_manifest.json`).

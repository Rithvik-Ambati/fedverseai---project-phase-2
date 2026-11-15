# Aegis-FL Phase 2: claim-by-claim status

Phase 1 results (`results/aegis/`) are frozen and untouched. Every number below is read from a CSV in this directory
(`report/build_aegis2_tables.py` and `report/render_paper.py` do the same for the paper). Test seeds 0-19 (E13, E17: 0-9), tuning seeds 100-105.
"Supported" means the experiment shows it with the stated sample; it is never a claim beyond our synthetic benchmark.

## Status of each claim

| Claim | Evidence | Verdict |
|---|---|---|
| Adaptive noise schedules have exactly the (eps, delta) of fixed noise and respect a hard cap | `tests/test_aegis_adp.py` (checked against the repo's `RDPAccountant`), `e11_adaptive_dp.csv` (`eps_max <= eps_budget`, `refused_hospital_rounds`) | Supported (by accounting identity: only the summed mass `sum 1/z_t^2` matters) |
| Adaptive DP improves final accuracy | `e11*.csv`, `significance2.csv` | **Not supported**: gains of ~0.007-0.017, p between 0.05 and 0.33 |
| Adaptive DP improves convergence | `e11*.csv` (`acc_auc`) | **Negative**: backload has significantly *lower* accuracy-AUC than fixed (p<0.01 on honest, flip100) |
| Reactive (plateau) schedule is better than fixed | `e11*.csv` | **Not supported**: no better than fixed, worse AUC |
| Membership inference shows a privacy difference | `e11_adaptive_dp.csv` (`mia_auc`) | **No difference**: MIA is near chance for every system; the privacy comparison rests on the RDP accounting only |
| Secret-shared monitor detects as well as the plaintext detector | `e12_mpc_monitor.csv`, `e12b_mpc_shamir.csv` | Partly: recall similar or higher, **precision lower** (false flags ~1.5% vs ~0.1%); F1 differences not significant |
| MPC output equals its clear-text twin | `tests/test_aegis_mpc.py`, `e12_mpc_monitor.csv` (reference row) | Supported up to fixed-point rounding |
| Monitor tolerates noisy/partial summaries | `e13_noise_partial_info.csv` | Partly: tolerates s<=0.1, collapses at s=0.25 (flip100 flag 0.0); plaintext collapses at s>=0.1; coarse quantisation (2-4 bits) keeps detection |
| Trigger feature + early intervention mitigate backdoors | `e14_backdoor.csv` | **Partly / not supported for mitigation**: flag rate 0.05 -> 0.65 but ban 0.05-0.10 and ASR 0.402 -> 0.348 (p=0.33); fails against forged features |
| Early intervention helps collusion | `e15_collusion_early.csv` | Supported for alternating collusion (ban 0.16 -> 0.39, p<0.001); **not** for plain collusion (p=0.18) |
| Collusion detection at 10-40% | Phase-1 E4 (`results/aegis/`) | **Not re-run in Phase 2**; collapse at 40% is not repaired |
| Static/adaptive mimicry detected | `e15b_mimicry_early.csv` | **Not supported**: undetected; adaptive (learning) mimicry not evaluated |
| ZK sketch proof catches forged summaries | `e16_forged_summaries.csv`, `tests/test_aegis_zk.py` | Supported only for fully forged sketches (ban 1.00); **forged nonlinear features evade it (0.00)**; verify-all-audited catches them (0.90) |
| Ablation shows each Phase-2 mechanism helps | `e17_ablation.csv` | **Not supported**: increments are mixed; the MPC configuration has the highest false-ban rate (0.40 honest) |
| Privacy-preserving monitor leaks less | `e19_leakage.csv` | **Not demonstrated**: held-out R^2 <= 0 for every channel, *including* the Phase-1 plaintext channel; advantage is by construction only |
| Overhead | `e18_overhead.csv` | Measured (computation only, one process, no network latency) |

## Implemented / prototype / not done

**Implemented and tested:** adaptive DP (`aegis/adp.py`); additive and Shamir secret-shared monitor with Beaver multiplication (`aegis/mpc.py`);
Sigma-protocol proof for the linear sketch (`aegis/zkbeh.py`); trigger feature; early intervention; forged-summary adversaries.

**Prototype (simulated):** all three validators run in one process; the Beaver triples come from a trusted dealer; the ledger is simulated in the experiments;
the proof uses the repository's demonstration-sized Schnorr group.

**Not implemented / not claimed:** maliciously secure MPC; DP on the revealed monitor score; robustness of the secret-shared mean/variance to outliers;
a proof that shared values are the true summaries; ZK for nonlinear features or for benignity; proof of honest training; adaptive (learning) mimicry;
collusion sweep with the Phase-2 mechanisms; a numerical comparison with FLAURA, FedSentinel, BPFLH, BRAFed, Palit or Lesaignoux (no code obtained; see the related-work section).

**Related work:** only papers whose title/venue we could verify are cited. FLAURA: one paper found (Scientific Reports), publisher pages inaccessible, no authors listed, not compared.
"FedSentinel", "BPFLH", "BRAFed": no paper found under these names. The paper is **not compiled** here (no LaTeX engine); the Overleaf zip must be compiled by the reader.

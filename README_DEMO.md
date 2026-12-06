# Aegis-FL Demo Studio: presenter's guide

A three-tab demo: the **Attack lab** (base platform vs Aegis-FL vs Aegis-FL+), the **Privacy & crypto lab**, and the **Evidence** table. The first-semester platform demo (federation, real blockchain, tamper test) is still available on its own: `python -m streamlit run app.py` and `python demo_attacks.py`.

| Name in the demo | What it is | Called in the old report |
|---|---|---|
| **Base platform** | Secure aggregation + distributed DP + commitments + smart-contract ledger | "Original platform" |
| **Aegis-FL** | Base platform + behaviour monitor, trust states, budgeted audits, committed audit policy | "Phase 1" |
| **Aegis-FL+** | Aegis-FL + adaptive DP, secret-shared monitor, ZK sketch proof, trigger feature, early intervention | "Phase 2" |

---

## 1. Start it

**Online (nothing to install):** https://fedverseai---project-phase-2.streamlit.app/
Free apps go to sleep. **Open it 10 minutes before you present** and click through the Attack lab once.

**On your laptop:**

```powershell
cd "D:\rithvik_new\project phase2 project"
pip install -r requirements.txt
python -m streamlit run demo_studio.py
```

Then open http://localhost:8501.
The Attack lab loads **pre-computed** runs instantly. To rebuild them (about 1 minute): `python aegis_demo.py`

**Real blockchain (laptop only, optional):** run the stand-alone platform dashboard `python -m streamlit run app.py` and choose *real blockchain (Solidity on local EVM chain)* or *real BFT network (4 Besu QBFT validators)*. This needs Node.js and the `chain/` folder (already in the project).

**Terminal versions** (good backup if the browser misbehaves):

```powershell
python simulate.py                              # base vs Aegis-FL vs Aegis-FL+, flip100 attacker
python simulate.py --attack backdoor            # an attack we do NOT solve
python demo_attacks.py                          # the 13 base-platform attacks (first-semester demo)
python -m pytest -q                             # 129 tests
```

---

## 2. The one idea to land

> **A size check proves an update is small, not that it is honest.**
> The base platform hides updates from the server (secure aggregation) and keeps a tamper-proof record, but a poisoned update that stays inside the size limit passes every check.
> Aegis-FL checks how an update *behaves*, privately, and spends a fixed audit budget where the risk is.

If the audience remembers only that, the demo worked.

---

## 3. The 8-minute script

| Min | Tab | Do | Say |
|---|---|---|---|
| 0:00 | **1 · Attack lab** | Leave the default scenario **Label-flip, 100%**. Read the "What the attacker does" line | "Hospitals train one model without sharing records. The base platform hides updates from the server and keeps a tamper-proof record. Its blind spot: one hospital flips every label but keeps its update small, so every size check passes." |
| 1:00 | **1 · Attack lab** | Show the three result cards, then the three colour grids | "Same attack, three systems. Base platform: the attacker is never flagged, the row stays grey. Aegis-FL: it turns yellow, is audited (A), and is flagged. Aegis-FL+ audits it, it fails verification (✖) and is banned in round 8." |
| 2:30 | **1 · Attack lab** | Slide **Replay round** to the ban; show the signals table and the risk chart | "Not the size: the attacker's update points against its own history and the crowd, and it makes the public validation loss worse. The server never saw any of this; only the auditor, and in Aegis-FL+ only secret-shared totals." |
| 3:30 | **1 · Attack lab** | Show the ε bars and the policy hash table | "A banned hospital stops spending privacy budget. Each round's audit policy is committed on chain before the round's randomness, so the auditor cannot cherry-pick." |
| 4:15 | **2 · Privacy & crypto lab** | *Distributed vs local DP*: move the hospital slider. Then *Secret-shared monitor* | "Distributed DP is why we get 0.77 vs 0.67 accuracy at ε = 8: the noise in the sum is √n smaller than local DP. And Aegis-FL+ never gives the auditor one hospital's summary: it splits it into random shares." |
| 5:30 | **2 · Privacy & crypto lab** | *Tamper-evident ledger*: edit block 2 | "Edit one block and every block after it breaks. History cannot be rewritten quietly." |
| 6:15 | **1 · Attack lab** → scenario **Backdoor** | Show it, **say it fails** | "This one we do not solve: attack success 0.38 vs 0.37. Robust aggregators like Multi-Krum do better, but they need every update in plaintext and cannot run under secure aggregation or DP." |
| 7:00 | **3 · Evidence** | Click **not supported** | "We report negative results: backdoors, 40% collusion, mimicry, forged nonlinear features, and no significant accuracy gain. Detection, not accuracy, is the claim." |

**4-minute version:** minutes 0:00, 1:00, 2:30, 6:15 only.

**Rule for live numbers:** a live run is **one seed = one sample**. Say so before quoting any accuracy. The numbers to quote are the 20-seed ones below.

---

## 4. Tab by tab: what to say if asked

| Tab | One-sentence takeaway |
|---|---|
| **1 · Attack lab** | The same attack against base, Aegis-FL and Aegis-FL+. Colour grid = trust state per hospital per round; **A** audited, **✖** failed, red dashed line = attack start. |
| **2 · Privacy & crypto lab** | Toy versions of: pairwise-mask secure aggregation (and what happens when a server drops a hospital), 3-validator secret sharing (additive and Shamir 2-of-3), distributed vs local DP noise, a hash-chained ledger you can edit. |
| **3 · Evidence** | Every claim with its verdict (supported / partly / not supported) and the CSV it comes from, plus the report's figures. |

---

## 5. Numbers cheat sheet (mean of 20 test seeds, tuning seeds kept apart)

| Claim | Number | Source file |
|---|---|---|
| Full label-flippers banned | **35% vs 0%** (Aegis-FL vs base), p = 0.008, 3.3 rounds to ban | `results/aegis/e1_poisoning.csv` |
| False flags on honest hospitals | **0.3%**; honest hospitals banned 0.1% (8 hospitals), 1.9% (16) | `e1`, `e2_confusion.csv` |
| Audit efficiency at 10% budget | **41% vs 4%** banned (trust-driven vs uniform audits) | `e3_audit_budget.csv` |
| Accuracy at ε = 8 | **0.77 distributed vs 0.67 local DP** | `results/distributed.csv` |
| Accuracy gain from Aegis-FL | **+0.005, p = 0.78: not significant** | `significance.csv` |
| Adaptive DP (Aegis-FL+) | 0.804 vs 0.797, p = 0.33: not significant | `results/aegis2/e11_adaptive_dp.csv` |
| Secret-shared monitor | flags 95% vs 75%; bans 60% vs 40%; false flags 1.5% vs ~0% | `e12_mpc_monitor.csv` |
| Backdoor | attack success **0.38 vs 0.37**: not mitigated | `e5_backdoor_drift.csv` |
| Collusion (16 hospitals) | bans 62% → 12% as colluders go 10% → 40% | `e4_collusion.csv` |
| Forged summaries | ZK proof bans 100% of fully forged, 0% of forged features | `e16_forged_summaries.csv` |
| Overhead | 152 bytes per hospital per round; detector 3 ms (8 hospitals) to 147 ms (64) | `e8_overhead.csv` |
| Tests | 129 pass | `python -m pytest -q` |

---

## 6. Questions you will get, and honest answers

**Q. Why does accuracy not improve if you ban the attacker?**
At this scale one clipped attacker barely moves the model, and over 20 seeds the accuracy differences are not significant (p = 0.78). We claim *detection*, and we say so.

**Q. Why not just use Krum, median or FLTrust?**
They need every individual update in plaintext. Under secure aggregation and DP the server only sees the sum, so they cannot run. They are better on accuracy and backdoors (we measured that), but they give up the privacy the platform exists for.

**Q. Isn't the auditor now a trusted party?**
Yes, in Aegis-FL it is trusted and a single point of failure, and the behaviour channel is outside the DP guarantee. Aegis-FL+ reduces what it sees (only crowd totals and one score per hospital, from 3 semi-honest validators). A decentralised auditor and malicious-secure MPC are future work.

**Q. What does the smart contract actually prove?**
That the audit controller *kept its rules*: the policy was committed before the round's randomness, the audit budget was respected, the ε cap was enforced. It does **not** prove the controller's risk judgement was right.

**Q. Is the blockchain real?**
The Solidity contracts run on a local Hardhat EVM chain and a 4-validator Hyperledger Besu QBFT network (stand-alone dashboard, laptop). The 20-seed experiments use the simulated ledger for speed; gas is measured on the real chain.

**Q. What does the ZK proof prove?**
That the behaviour sketch is consistent with the committed update. It covers the linear sketch only, so forged *nonlinear* features are not caught (0% banned). Verifying every audited hospital catches them (90%).

**Q. Why is the dataset so small?**
UCI Heart Disease: 920 patients from four real hospitals (Cleveland, Hungarian, Switzerland, VA). It is a natural non-IID silo setting, and small enough to run 20 seeds on a laptop. Larger real multi-institution data is future work.

**Q. Did you tune on the test data?**
No. Detector weights were tuned on seeds 100–105; every reported number uses seeds 0–19. The attack families overlap between tuning and testing (only seeds are disjoint); that is a stated limitation.

**Q. What happens to the others' privacy budget when you ban someone?**
The distributed noise is then shared by fewer hospitals, so the others' ε rises slightly (for example nominal 8.40 vs 8.75 in one measured run). Stated limitation.

**Q. What about collusion, backdoors, mimicry?**
Not solved. Detection collapses at 40% colluders; mimicry is not detected (about 5% flagged); the backdoor is not mitigated. Early intervention helps alternating collusion (ban 0.16 → 0.39, p < 0.001) but not plain collusion.

**Q. What is new compared with RoFL / PINE (norm proofs)?**
They prove ‖u‖ ≤ C. A label-flipped update inside the bound satisfies them. We check behaviour (agreement with own history and the crowd, effect on a public validation loss) and commit the audit policy on chain.

**Q. What is the cost?**
152 bytes per hospital per round; the detector runs in 3 ms at 8 hospitals and 147 ms at 64; the policy costs about 1.2 M extra gas per round on the real chain.

---

## 7. Do NOT say

- "Aegis-FL improves accuracy": it does not (not significant).
- "It stops backdoors / collusion / mimicry": it does not.
- "The ZK proof proves the hospital is honest": it covers the linear sketch only.
- "The auditor is untrusted": in Aegis-FL it is trusted.
- "The experiments ran on a real blockchain": the 20-seed experiments used the simulated ledger.
- Quote exact accuracies from one live run: say "one seed is one sample" first.

---

## 8. If something breaks

| Problem | Fix |
|---|---|
| Online page shows "Zzzz / wake up" | Click the button; wait about 30 s |
| Attack lab slow | Use a ★ preset (instant, pre-computed). A non-preset runs live (20–40 s online, 3 s on a laptop) |
| Browser problem | Use the terminal: `python simulate.py` shows the same story as text |
| Everything fails | Open the slides: the Attack matrix, Results Summary and Limitations slides carry the story |

---

## 9. What is where

| File | Purpose |
|---|---|
| `demo_studio.py` | This demo (3 tabs) |
| `aegis_demo.py` | Runs a scenario, summarises it, caches it (`results/demo_cache/`) |
| `platform_ui.py` / `app.py` | The first-semester platform dashboard (stand-alone: `streamlit run app.py`) |
| `simulate.py` | Command-line simulation: base vs Aegis-FL vs Aegis-FL+ |
| `demo_attacks.py` | The 13 base-platform attacks (output in `results/demo_attacks.md`) |
| `aegis/` | Aegis-FL and Aegis-FL+ code (detector, trust, controller, adaptive DP, MPC monitor, ZK sketch) |
| `fedsec/` | Base platform (federation, secure aggregation, DP accountant, commitments, ledger) |
| `chain/` | Solidity contracts, Hardhat and Besu configuration |
| `results/aegis*/` | Every result CSV and the claim tables |

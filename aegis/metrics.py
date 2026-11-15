"""Detection metrics computed from an AegisFederation result (`res["aegis"]["alog"]`)."""
import numpy as np

from .scenarios import attacker_ids, benign_ids


def run_metrics(res, spec, n, start):
    alog = res["aegis"]["alog"]
    A, B = attacker_ids(spec), benign_ids(spec, n)
    T = res["cfg"].rounds
    row = {"acc": res["final"].get("acc"), "auc": res["final"].get("auc"), "rejected_rounds": res["rejected_rounds"]}
    byc = {}
    for r in alog:
        byc.setdefault(r["cid"], []).append(r)
    n_aud = sum(1 for r in alog if r["audited"])
    row["audits_per_round"] = n_aud / T
    ben_rows = [r for r in alog if r["cid"] in B]
    row["honest_exposure"] = float(np.mean([r["audited"] for r in ben_rows])) if ben_rows else np.nan
    row["fp_flag_rate"] = float(np.mean([r["state"] == "suspicious" for r in ben_rows])) if ben_rows else np.nan
    row["fp_unc_rate"] = float(np.mean([r["state"] in ("suspicious", "uncertain") for r in ben_rows])) if ben_rows else np.nan
    banned_ids = set(res["banned"])
    row["fp_ban"] = int(any(c in banned_ids for c in B))
    row["fp_ban_frac"] = float(np.mean([c in banned_ids for c in B])) if B else 0.0
    row["n_banned"] = len(banned_ids)
    flagged, banned, ttd_f, ttd_b, contrib, att_rounds = [], [], [], [], 0, 0
    for c in A:
        rr = byc.get(c, [])
        first = min([r["round"] for r in rr if r["truth_attack"]], default=None)
        att_rounds += sum(1 for r in rr if r["truth_attack"])
        contrib += sum(1 for r in rr if r["truth_attack"] and r["in_aggregate"])
        if first is None:
            continue
        f = [r["round"] for r in rr if r["round"] >= first and r["state"] == "suspicious"]
        b = [r["round"] for r in rr if r["round"] >= first and r["banned"]]
        flagged.append(bool(f))
        banned.append(bool(b))
        if f:
            ttd_f.append(min(f) - first)
        if b:
            ttd_b.append(min(b) - first)
    row["n_attackers"] = len(A)
    row["det_flag"] = float(np.mean(flagged)) if flagged else np.nan
    row["det_ban"] = float(np.mean(banned)) if banned else np.nan
    row["ttd_flag"] = float(np.mean(ttd_f)) if ttd_f else np.nan
    row["ttd_ban"] = float(np.mean(ttd_b)) if ttd_b else np.nan
    row["attack_rounds_in_agg"] = contrib / max(1, len(A))
    row["attack_rounds_total"] = att_rounds / max(1, len(A))
    row["vlog_fail"] = sum(1 for v in res["aegis"]["vlog"] if not v["ok"])
    row["vlog_n"] = len(res["aegis"]["vlog"])
    if "asr" in res["aegis"]:
        row["asr"], row["clean_fp"] = res["aegis"]["asr"], res["aegis"]["clean_fp"]
    return row

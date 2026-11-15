"""Choose the adaptive-DP shape parameters on TUNING seeds 100-105 only (honest data, no attacker).  -> results/aegis2/tuning_adp.csv"""
import pandas as pd
import common2 as C

SYS = {"fixed": dict(adp="fixed"), "uniform": dict(adp="uniform"),
       "backload p=1": dict(adp="backload", adp_kw=dict(p=1.0)), "backload p=2": dict(adp="backload", adp_kw=dict(p=2.0)),
       "backload p=3": dict(adp="backload", adp_kw=dict(p=3.0)),
       "plateau p=1 k=1": dict(adp="plateau", adp_kw=dict(p=1.0, kappa=1.0)),
       "plateau p=2 k=2": dict(adp="plateau", adp_kw=dict(p=2.0, kappa=2.0))}

if __name__ == "__main__":
    jobs = []
    for eps in (3.0, 8.0):
        for name, kw in SYS.items():
            for s in C.TUNE_SEEDS:
                jobs.append(({"system": name, "eps": eps}, "honest", 8, C.cfg_kw(seed=s, eps=eps, **kw), {}))
    df = pd.DataFrame(C.pmap2(jobs))
    C.save2(df.drop(columns=["acc_curve", "eps_curve"]), "tuning_adp")
    print(df.groupby(["eps", "system"])[["acc", "acc_last4", "acc_auc", "util_max"]].mean().round(4))

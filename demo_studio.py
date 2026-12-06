"""Aegis-FL Demo Studio: the whole project as one interactive demo.

    python -m streamlit run demo_studio.py

Tabs: story, live attack lab (base platform vs Aegis-FL vs Aegis-FL+), base-platform lab (federation, real blockchain,
tamper test), privacy and crypto lab, attack gallery, evidence (every claim with its verdict), presenter guide.
"""
import glob
import hashlib
import os
import re

import altair as alt
import numpy as np
import pandas as pd
import streamlit as st

import aegis_demo as D
import platform_ui

ROOT = os.path.dirname(os.path.abspath(__file__))
st.set_page_config(page_title="Aegis-FL Demo Studio", page_icon="🛡️", layout="wide")

STATE_COL = {"trusted": "#2a9d8f", "uncertain": "#e9c46a", "suspicious": "#e76f51", "banned": "#1d3557", "not monitored": "#c9ced6"}
SYS_ORDER = ["original", "aegis", "aegis2"]
SYS_NAME = D.SYSTEM_NAMES
SYS_COL = {"original": "#8d99ae", "aegis": "#2a9d8f", "aegis2": "#e76f51"}
FEATURES = [("f_norm", "update size (norm)", "how large the update is; the base platform only checks this"),
            ("f_cos_prev", "cosine to own previous update", "does it point where this hospital's updates usually point?"),
            ("f_cos_agg", "cosine to the crowd's aggregate", "does it agree with what everyone else moved towards?"),
            ("f_dloss", "change in public validation loss", "does applying it make the model worse? (higher = worse)"),
            ("f_js", "prediction drift (JS divergence)", "how much it changes predictions on 64 public probe inputs"),
            ("f_trig", "trigger feature (Aegis-FL+)", "looks for backdoor-style behaviour")]


# ------------------------------------------------------------------ helpers
def show_df(df, **kw):
    st.dataframe(df, width="stretch", **kw)


def show_chart(ch):
    st.altair_chart(ch, width="stretch")


def attacker_timeline(d):
    """(first flagged round, banned round) of the first attacker, or (None, None)."""
    att = set(d["attackers"])
    G = [g for g in d["grid"] if g["cid"] in att]
    flagged = [g["round"] for g in G if g["round"] >= d["attack_start"] and (g["state"] in ("uncertain", "suspicious") or g["banned"])]
    banned = [g["round"] for g in G if g["banned"]]
    return (min(flagged) if flagged else None), (min(banned) if banned else None)


def grid_frame(d):
    att = set(d["attackers"])
    rows = []
    if not d["grid"]:
        for r in range(d["rounds"]):
            for c in range(d["n"]):
                rows.append(dict(round=r, hospital=f"H{c}" + (" ⚠" if c in att else ""), state="not monitored", mark="", R=None))
        return pd.DataFrame(rows)
    for g in d["grid"]:
        s = "not monitored" if d["system"] == "original" else ("banned" if g["banned"] else (g["state"] or "trusted"))
        mark = "✖" if g["audit_failed"] else ("A" if g["audited"] else "")
        rows.append(dict(round=g["round"], hospital=f"H{g['cid']}" + (" ⚠" if g["cid"] in att else ""), state=s, mark=mark, R=g["R"]))
    return pd.DataFrame(rows)


def heatmap(d, height=None):
    df = grid_frame(d)
    order = sorted(df.hospital.unique(), key=lambda h: int(re.sub(r"\D", "", h)))
    base = alt.Chart(df).encode(x=alt.X("round:O", title="round"), y=alt.Y("hospital:N", sort=order, title=None, axis=alt.Axis(labelOverlap=False)))
    rect = base.mark_rect(stroke="white", strokeWidth=1).encode(
        color=alt.Color("state:N", scale=alt.Scale(domain=list(STATE_COL), range=list(STATE_COL.values())), legend=alt.Legend(title="trust state", orient="right")),
        tooltip=["hospital", "round", "state", alt.Tooltip("R:Q", format=".3f", title="risk score")])
    txt = base.mark_text(fontWeight="bold").encode(text="mark:N", color=alt.condition((alt.datum.state == "uncertain") | (alt.datum.state == "not monitored"), alt.value("#1d2433"), alt.value("white")))
    rule = alt.Chart(pd.DataFrame({"x": [d["attack_start"]]})).mark_rule(color="#d62828", strokeDash=[5, 3], size=2).encode(x="x:O")
    return (rect + txt + rule).properties(height=height or max(120, 22 * d["n"] + 20))


def eps_chart(d):
    df = pd.DataFrame({"hospital": [f"H{c}" + (" ⚠" if int(c) in d["attackers"] else "") for c in d["eps"]], "epsilon": list(d["eps"].values())})
    bars = alt.Chart(df).mark_bar(color="#1b998b").encode(x=alt.X("hospital:N", sort=None, title=None, axis=alt.Axis(labelAngle=0)),
                                                         y=alt.Y("epsilon:Q", title="privacy budget spent (ε)"), tooltip=["hospital", alt.Tooltip("epsilon:Q", format=".2f")])
    rule = alt.Chart(pd.DataFrame({"t": [D.EPS]})).mark_rule(color="#f28f3b", strokeDash=[6, 4], size=2).encode(y="t:Q")
    return (bars + rule).properties(height=220)


def round_story(d, r):
    """Plain-language narration of round r for the (first) attacker."""
    if d["system"] == "original":
        return ["The base platform has no behaviour monitor. The server only sees the masked sum; the update is inside the norm bound, so it passes every check."]
    att = d["attackers"]
    if not att:
        return ["No attacker in this scenario. Watch the colours: honest hospitals should stay green."]
    c = att[0]
    g = next((x for x in d["grid"] if x["cid"] == c and x["round"] == r), None)
    if g is None:
        return ["(no record)"]
    lines = []
    if r < d["attack_start"]:
        lines.append(f"Round {r}: before the attack (it starts in round {d['attack_start']}). Hospital {c} behaves honestly and is **{g['state'] or 'trusted'}**.")
    else:
        lines.append(f"Round {r}: hospital {c} is attacking. Its risk score is **{g['R']:.2f}** (uncertain from 0.25, suspicious from 0.50), so its state is **{g['state'] or 'banned'}**.")
    p = g.get("p_audit")
    if p is not None:
        lines.append(f"The audit controller gave it an audit probability of **{p:.2f}** (committed on chain before the round's randomness).")
    if g["audited"]:
        lines.append("It **was audited**: the update was opened, the noise and norm were checked and the behaviour summary was recomputed.")
    if g["audit_failed"]:
        lines.append("**Verification failed** (the update harms the public validation loss or the summary did not match). That is a strike.")
    if g["banned"]:
        lines.append("**Banned**: it is refused from now on and its privacy budget stops growing.")
    elif not g["in_aggregate"]:
        lines.append("Its update was **excluded** from this round's aggregate.")
    for e in d["events"]:
        if e.get("round") == r and e.get("cid") == c:
            why = f" ({e['reason']})" if e.get("reason") else ""
            lines.append(f"Ledger event: `{e['type']}`{why}")
    lines.append("The server saw only the masked sum, never this summary.")
    return lines


# ------------------------------------------------------------------ sidebar
with st.sidebar:
    st.markdown("## 🛡️ Aegis-FL Demo Studio")
    st.caption("Secure Federated Intelligence Platform, with the Aegis-FL and Aegis-FL+ security layers.")
    st.markdown("**Three systems in every comparison**")
    st.markdown("- **Base platform**: secure aggregation, distributed DP, commitments, smart-contract ledger\n"
                "- **Aegis-FL**: + behaviour monitor, trust states, budgeted audits, committed audit policy\n"
                "- **Aegis-FL+**: + adaptive DP, secret-shared monitor, ZK sketch proof, trigger feature")
    st.info("A live run is **one seed = one sample**. Every number in the report and slides is the mean of 20 seeds (see the Evidence tab).")
    st.caption("Team 23UG047 · CSE498 · Amrita School of Computing, Bengaluru")

tabs = st.tabs(["1 · The story", "2 · Attack lab", "3 · Base platform lab", "4 · Privacy & crypto lab", "5 · Attack gallery", "6 · Evidence", "7 · Presenter guide"])

# ------------------------------------------------------------------ 1. story
with tabs[0]:
    st.title("Hospitals train one model together. Nobody sees anybody's data, and nobody can cheat quietly.")
    st.markdown("Federated learning (FL) lets hospitals train a shared heart-disease model **without moving patient records**. "
                "Plain FL still leaks updates to the server, leaks membership from the final model, and leaves no tamper-proof record. "
                "We built a platform that fixes those three, then found its blind spot and built **Aegis-FL** to cover it.")
    c1, c2, c3 = st.columns(3)
    with c1:
        st.subheader("1 · Base platform")
        st.markdown("- **Secure aggregation**: the server sees only the *sum*\n- **Distributed DP**: noise split across hospitals (0.77 vs 0.67 accuracy at ε = 8)\n"
                    "- **Commitments + ledger**: any drop, swap or forgery is detected\n- **Budget enforced by a smart contract**\n- 7 of 8 base attacks caught")
        st.error("Blind spot: a poisonous update that stays inside the norm bound (e.g. label-flip) passes every check.")
    with c2:
        st.subheader("2 · Aegis-FL")
        st.markdown("- **Behaviour summaries** sent to an auditor, never to the server\n- **Per-hospital baselines** with quarantine (heterogeneity-aware)\n"
                    "- **Trust states** Trusted → Uncertain → Suspicious → Banned\n- **Budgeted audit controller**: audits go where the risk is\n"
                    "- **Audit policy committed on chain** before the round's randomness")
        st.success("Bans 35% of full label-flippers (base: 0%) with 0.3% false flags.")
    with c3:
        st.subheader("3 · Aegis-FL+")
        st.markdown("- **Adaptive DP**: noise schedule, same (ε, δ) and hard cap\n- **Secret-shared monitor**: 3 validators; the auditor sees only crowd totals and one score per hospital\n"
                    "- **ZK sketch proof**: a hospital cannot forge its fingerprint\n- **Trigger feature + early intervention**")
        st.warning("Honest results: backdoors, 40% collusion, mimicry and forged nonlinear features are NOT solved.")
    st.subheader("Where each piece sits")
    st.graphviz_chart('''digraph G { rankdir=LR; bgcolor="transparent"; node [shape=box, style="rounded,filled", fontname="Helvetica", fillcolor="#eef3fb", color="#6b8cce"]; edge [color="#6b8cce", fontname="Helvetica", fontsize=10];
      H [label="Hospitals\\n(private data stays here)\\ntrain · clip · DP noise"]; S [label="Aggregation server\\n(untrusted)\\nsees ONLY the masked sum", fillcolor="#fde8e1"];
      A [label="Auditor\\ndetector → risk score\\ntrust states"]; C [label="Audit controller\\nbudget B, probabilities aᵢ"]; L [label="Smart contract + ledger\\ncommitments · ε budget\\npolicy committed before beacon", fillcolor="#e3f4ef"];
      M [label="3 validators (Aegis-FL+)\\nsecret-shared monitor", fillcolor="#fff3d6"];
      H -> S [label="masked update"]; H -> A [label="behaviour summary\\n(Aegis-FL)"]; H -> M [label="shares (Aegis-FL+)", style=dashed]; M -> A [label="crowd totals + 1 score", style=dashed];
      A -> C [label="risk R"]; C -> L [label="commit policy"]; L -> H [label="audit challenge"]; H -> L [label="commitment"]; S -> L [label="aggregate"]; }''')
    st.subheader("Headline numbers (mean of 20 test seeds)")
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Label-flippers banned", "35% vs 0%", "Aegis-FL vs base")
    k2.metric("False flags on honest hospitals", "0.3%", help="E1; 0.1% banned at 8 hospitals, 1.9% at 16 (E2)")
    k3.metric("Banned at 10% audit budget", "41% vs 4%", "trust-driven vs uniform audits")
    k4.metric("Accuracy at ε = 8", "0.77 vs 0.67", "distributed vs local DP")
    st.caption("Sources: results/aegis/e1_poisoning.csv, e2_confusion.csv, e3_audit_budget.csv, results/distributed.csv. Negative results are on the Evidence tab.")
    st.markdown("➡️ **Next:** open **2 · Attack lab** and run the default attack.")

# ------------------------------------------------------------------ 2. attack lab
with tabs[1]:
    st.header("Attack lab: the same attack against three systems")
    top = st.columns([2, 1, 1, 1])
    scen = top[0].selectbox("Scenario", list(D.SCENARIO_INFO), index=list(D.SCENARIO_INFO).index("flip100"),
                            format_func=lambda s: f"{D.SCENARIO_INFO[s][0]}  ({s})" + ("  ★ preset" if s in D.PRESETS else ""))
    n = top[1].select_slider("Hospitals", [8, 16, 32], value=8)
    seed = top[2].number_input("Seed", 0, 999, 0)
    monitor = top[3].radio("Aegis-FL+ monitor", ["plaintext", "mpc"], horizontal=True, help="mpc = the secret-shared 3-validator monitor")
    title, what, reading = D.SCENARIO_INFO[scen]
    st.markdown(f"**What the attacker does:** {what}")
    st.markdown(f"**What to expect:** {reading}")
    cached = [D.get(scen, n, int(seed), s, monitor, allow_live=False) is not None for s in SYS_ORDER]
    if all(cached):
        st.success("⚡ Pre-computed run available: shows instantly. (Same code and settings as a live run.)")
    else:
        st.info(f"Live run: about 20–40 s per system ({sum(not c for c in cached)} of 3 to compute). Pick a ★ preset for an instant result.")
    key = (scen, n, int(seed), monitor)
    go = st.button("Run / show", type="primary") or all(cached) or st.session_state.get("lab_key") == key
    if go:
        runs = {}
        with st.spinner("Running the federation(s)..."):
            for s in SYS_ORDER:
                runs[s] = D.get(scen, n, int(seed), s, monitor)
        st.session_state["lab_key"] = key
        st.subheader("Result")
        cols = st.columns(3)
        for col, s in zip(cols, SYS_ORDER):
            d = runs[s]
            m = d["metrics"]
            fl, bn = attacker_timeline(d)
            with col:
                st.markdown(f"### {SYS_NAME[s]}" + ("" if monitor == "plaintext" or s != "aegis2" else " (secret-shared monitor)"))
                st.metric("Final accuracy", f"{m.get('acc', d['acc'][-1]):.3f}")
                if s == "original":
                    if d["attackers"]:
                        st.error("No monitor: attacker never flagged, never banned")
                    else:
                        st.success("No attacker, nothing to flag")
                elif not d["attackers"]:
                    fp = m.get("fp_flag_rate")
                    st.success(f"No attacker. Honest hospitals flagged in {fp:.1%} of hospital-rounds" if fp is not None else "No attacker")
                else:
                    if bn is not None:
                        st.success(f"Attacker flagged in round {fl}, banned in round {bn}")
                    elif fl is not None:
                        st.warning(f"Attacker flagged in round {fl}, not banned within {d['rounds']} rounds")
                    else:
                        st.error("Attacker never flagged")
                    fp = m.get("fp_flag_rate")
                    if fp is not None:
                        st.caption(f"Honest hospitals flagged: {fp:.1%} of hospital-rounds · audits per round: {m.get('audits_per_round', float('nan')):.2f}")
                st.caption(f"max ε spent: {d['eps_max']:.2f} (budget {D.EPS:.0f}) · {'cached' if d.get('cached') else 'live'} · {d['wall_s']:.0f}s")
        st.subheader("Who is trusted, round by round")
        st.caption("Rows are hospitals (⚠ = the attacker), columns are rounds. Colour = trust state; **A** = audited that round; **✖** = failed verification; dashed red line = attack starts.")
        for s in SYS_ORDER:
            st.markdown(f"**{SYS_NAME[s]}**")
            show_chart(heatmap(runs[s]))
        st.subheader("Accuracy per round")
        acc_df = pd.DataFrame([{"round": i, "accuracy": a, "system": SYS_NAME[s]} for s in SYS_ORDER for i, a in enumerate(runs[s]["acc"])])
        line = alt.Chart(acc_df).mark_line(point=True).encode(x=alt.X("round:Q", title="round", axis=alt.Axis(format="d", tickMinStep=1)), y=alt.Y("accuracy:Q", scale=alt.Scale(zero=False)),
                                                              color=alt.Color("system:N", scale=alt.Scale(domain=[SYS_NAME[s] for s in SYS_ORDER], range=[SYS_COL[s] for s in SYS_ORDER])),
                                                              tooltip=["system", "round", alt.Tooltip("accuracy:Q", format=".3f")])
        rl = alt.Chart(pd.DataFrame({"x": [D.ATTACK_START if hasattr(D, "ATTACK_START") else 5]})).mark_rule(color="#d62828", strokeDash=[5, 3]).encode(x="x:Q")
        show_chart((line + rl).properties(height=260))
        st.caption("One seed is noisy: accuracy differences between systems are NOT significant in the 20-seed results (p = 0.78 for E1). Our supported claim is detection, not accuracy.")

        st.subheader("Why was the attacker flagged?")
        ch = st.radio("System to inspect", ["aegis", "aegis2"], format_func=lambda s: SYS_NAME[s], horizontal=True)
        d = runs[ch]
        if d["attackers"]:
            _, ban_r = attacker_timeline(d)
            if ban_r is None:
                att_rows = [g for g in d["grid"] if g["cid"] == d["attackers"][0] and g["R"] is not None]
                ban_r = max(att_rows, key=lambda g: g["R"])["round"] if att_rows else d["attack_start"]
            rs = st.slider("Replay round (starts at the ban, or at the attacker's peak risk if it was never banned)", 0, d["rounds"] - 1, int(ban_r), key=f"replay_{ch}_{scen}_{n}_{int(seed)}")
            left, right = st.columns([3, 2])
            with left:
                for line_ in round_story(d, rs):
                    st.markdown("- " + line_)
            with right:
                att = d["attackers"][0]
                G = pd.DataFrame(d["grid"])
                sub = G[G["round"] == rs]
                a_row = sub[sub.cid == att].iloc[0] if (sub.cid == att).any() else None
                hon = sub[~sub.cid.isin(d["attackers"])]
                if a_row is not None:
                    tbl = pd.DataFrame([{"signal": lab, "attacker": a_row[f], "honest median": hon[f].median(), "what it measures": why}
                                        for f, lab, why in FEATURES if f in sub and pd.notna(a_row[f])]).round(3)
                    show_df(tbl, hide_index=True)
            G = pd.DataFrame(d["grid"])
            hon_med = G[~G.cid.isin(d["attackers"])].groupby("round").R.median().rename("honest median")
            att_r = G[G.cid == d["attackers"][0]].set_index("round").R.rename("attacker")
            rd = pd.concat([att_r, hon_med], axis=1).reset_index().melt("round", var_name="who", value_name="risk")
            rline = alt.Chart(rd).mark_line(point=True).encode(x=alt.X("round:Q", axis=alt.Axis(format="d", tickMinStep=1)), y=alt.Y("risk:Q", title="risk score R"), color=alt.Color("who:N", scale=alt.Scale(range=["#e76f51", "#2a9d8f"])))
            th = alt.Chart(pd.DataFrame({"y": [0.25, 0.5], "t": ["uncertain 0.25", "suspicious 0.50"]})).mark_rule(strokeDash=[4, 4], color="#888").encode(y="y:Q")
            show_chart((rline + th).properties(height=220, title="Risk score of the attacker vs the honest median (dashed = state thresholds)"))
        else:
            st.info("No attacker in this scenario. Compare the honest-hospital colours above.")

        st.subheader("Privacy budget and ledger")
        b1, b2 = st.columns(2)
        with b1:
            st.markdown(f"**Per-hospital ε spent ({SYS_NAME[ch]})**")
            show_chart(eps_chart(runs[ch]))
            st.caption("A banned hospital stops spending, so its bar is lower. After a ban the others can end slightly above the planned budget, because the noise is then shared by fewer hospitals; this is a stated limitation.")
        with b2:
            st.markdown("**Audit policy committed each round**")
            pol = pd.DataFrame(runs[ch]["policy"])
            if len(pol):
                pol["hash"] = pol["hash"].str[:20] + "…"
                show_df(pol.rename(columns={"hash": "policy hash"}), hide_index=True, height=220)
            st.caption("The contract stores this hash **before** the round's public randomness is revealed, so the controller cannot choose whom to audit after seeing the dice. "
                       "It proves the controller kept its rules, not that its judgement was right.")
        ev = pd.DataFrame(runs[ch]["events"])
        if len(ev):
            st.markdown("**Security events on the ledger**")
            show_df(ev, hide_index=True)
        if ch == "aegis2":
            a = runs["aegis2"]
            with st.expander("Aegis-FL+ internals: adaptive DP schedule and secret-shared monitor cost"):
                if a.get("adp"):
                    adp = pd.DataFrame(a["adp"]) if isinstance(a["adp"], list) else pd.DataFrame([a["adp"]])
                    if {"round", "z"} <= set(adp.columns):
                        show_chart(alt.Chart(adp).mark_line(point=True, color="#e76f51").encode(
                            x=alt.X("round:Q", axis=alt.Axis(format="d", tickMinStep=1)), y=alt.Y("z:Q", title="noise multiplier z (public schedule)", scale=alt.Scale(zero=False)),
                            tooltip=["round", alt.Tooltip("z:Q", format=".2f")]).properties(height=200, title="Adaptive DP: noise multiplier per round (same total (ε, δ), hard cap)"))
                    show_df(adp.head(30), hide_index=True)
                if a.get("mpc_cost"):
                    st.json(a["mpc_cost"])
                if not a.get("adp") and not a.get("mpc_cost"):
                    st.caption("No extra internals recorded for this run.")

# ------------------------------------------------------------------ 3. base platform lab
with tabs[2]:
    st.header("Base platform lab (first-semester demo)")
    st.caption("Run a real federation with secure aggregation, distributed DP, commitments and a ledger. Switch on an attack and watch the platform catch it. "
               + ("Real blockchain backends are available on this machine." if platform_ui.HAS_CHAIN else "This machine uses the simulated ledger (the real chain needs Node + Hardhat; see the guide)."))
    platform_ui.render()

# ------------------------------------------------------------------ 4. privacy & crypto lab
with tabs[3]:
    st.header("Privacy and crypto lab: see the mechanisms with real numbers")
    st.caption("Small toy versions of the building blocks, so you can show *why* each one works.")
    a, b, c, e = st.tabs(["Secure aggregation", "Secret-shared monitor (Aegis-FL+)", "Distributed vs local DP", "Tamper-evident ledger"])
    with a:
        st.markdown("Each pair of hospitals agrees on a random mask. One adds it, the other subtracts it. **The server sees only masked numbers, but the masks cancel in the sum.**")
        k = st.slider("Hospitals", 3, 6, 4, key="sa_n")
        vals = [c_.number_input(f"Hospital {i} update", value=float([3, 5, 2, 6, 4, 1][i]), key=f"sa_v{i}") for i, c_ in enumerate(st.columns(k))]
        rng = np.random.default_rng(st.number_input("Mask seed", 0, 99, 7, key="sa_seed"))
        M = {(i, j): float(rng.integers(-500, 500)) for i in range(k) for j in range(i + 1, k)}
        masked = [vals[i] + sum(M[(i, j)] for j in range(i + 1, k)) - sum(M[(j, i)] for j in range(i)) for i in range(k)]
        show_df(pd.DataFrame({"hospital": range(k), "true update (private)": vals, "what the server receives": masked}), hide_index=True)
        drop = st.selectbox("Malicious server silently drops a hospital?", ["no"] + [f"drop hospital {i}" for i in range(k)])
        used = [i for i in range(k) if drop != f"drop hospital {i}"]
        got = sum(masked[i] for i in used)
        m1, m2, m3 = st.columns(3)
        m1.metric("Sum the server computes", f"{got:.1f}")
        m2.metric("True sum (what the commitments say)", f"{sum(vals):.1f}")
        if abs(got - sum(vals)) < 1e-6:
            m3.success("Check passes: Π commitments = Com(sum)")
        else:
            m3.error("Check FAILS: a hospital was dropped, the ledger flags it")
    with b:
        P = 2 ** 61 - 1
        st.markdown("A hospital never gives its behaviour summary to the auditor. It splits it into **random shares**, one per validator. Any one share alone is meaningless. Validators can still compute *crowd totals* on their shares.")
        secrets = [st.number_input(f"Hospital {i} summary value", value=v, key=f"ss{i}") for i, v in enumerate([0.37, 0.41, 0.95])]
        sc = [int(round(s * 10000)) for s in secrets]
        rng2 = np.random.default_rng(st.number_input("Share seed", 0, 99, 3, key="ss_seed"))
        shares = []
        for x in sc:
            s1, s2 = int(rng2.integers(0, P)), int(rng2.integers(0, P))
            shares.append([s1, s2, (x - s1 - s2) % P])
        show_df(pd.DataFrame({f"validator {v + 1} sees": [str(shares[h][v])[:14] + "…" for h in range(3)] for v in range(3)}, index=[f"hospital {h}" for h in range(3)]))
        st.caption("Each cell is a uniformly random number. No validator learns anything about a single hospital.")
        tot = [sum(shares[h][v] for h in range(3)) % P for v in range(3)]
        crowd = sum(tot) % P / 10000
        st.success(f"Each validator adds its own column locally. Combining those three sums gives the crowd total **{crowd:.4f}** = {sum(secrets):.4f} (true total), without anyone seeing an individual value.")
        st.markdown("**Shamir 2-of-3** (the robust variant): any two validators can rebuild a secret, one cannot.")
        x0 = sc[0]
        a1 = int(np.random.default_rng(1).integers(1, P))
        f = lambda t: (x0 + a1 * t) % P  # noqa: E731
        pair = st.radio("Validators that cooperate", ["1 & 2", "1 & 3", "2 & 3", "1 only"], horizontal=True)
        if pair == "1 only":
            st.error("One share is a uniformly random point: nothing can be reconstructed.")
        else:
            i, j = [int(t) for t in pair.replace(" ", "").split("&")]
            li = (j * pow(j - i, -1, P)) % P
            lj = (-i * pow(j - i, -1, P)) % P
            rec = (f(i) * li + f(j) * lj) % P
            st.success(f"Validators {i} & {j} reconstruct hospital 0's value: **{rec / 10000:.4f}** (true {secrets[0]:.4f}).")
        st.caption("Multiplying secrets (needed for the variance and the score) uses Beaver triples; our validators run semi-honest in one process with a trusted dealer, as stated in the limitations.")
    with c:
        st.markdown("Under secure aggregation the server only sees the **sum**, so the noise that matters is the noise in the sum. With **distributed DP** each hospital adds only a share, "
                    "and shares add up to the full noise. With **local DP** each hospital adds the full amount and the sum gets √n times more noise.")
        nn = st.slider("Hospitals n", 4, 64, 8, key="dp_n")
        sg = st.slider("Target noise std on the aggregate (σ)", 0.2, 3.0, 1.0, 0.1)
        rg = np.random.default_rng(0)
        N = 6000
        dist = rg.normal(0, sg / np.sqrt(nn), (N, nn)).sum(1)
        loc = rg.normal(0, sg, (N, nn)).sum(1)
        dd = pd.DataFrame({"noise in the aggregate": np.concatenate([dist, loc]), "scheme": ["distributed DP"] * N + ["local DP"] * N})
        hist = alt.Chart(dd).mark_bar(opacity=0.6).encode(x=alt.X("noise in the aggregate:Q", bin=alt.Bin(maxbins=60)), y=alt.Y("count()", stack=None, title=None),
                                                           color=alt.Color("scheme:N", scale=alt.Scale(range=["#2a9d8f", "#e76f51"])))
        show_chart(hist.properties(height=240))
        q1, q2 = st.columns(2)
        q1.metric("distributed DP: std of the aggregate noise", f"{dist.std():.2f}")
        q2.metric("local DP: std of the aggregate noise", f"{loc.std():.2f}", f"×{loc.std() / dist.std():.1f} (≈ √{nn})")
        st.caption("This is why accuracy at ε = 8 is 0.77 with distributed DP vs 0.67 with local DP (results/distributed.csv).")
    with e:
        st.markdown("Every round's commitments, model hash and ε are chained: each block contains the hash of the previous one. **Edit any block and every block after it breaks.**")
        default = ["round 1 · model 9f2a… · ε 1.0", "round 2 · model 4be7… · ε 2.0", "round 3 · model c013… · ε 3.0", "round 4 · model 77d8… · ε 4.0", "round 5 · model e5a1… · ε 5.0"]

        def chain(texts):
            prev, out = "genesis", []
            for t in texts:
                prev = hashlib.sha256((prev + t).encode()).hexdigest()
                out.append(prev)
            return out
        good = chain(default)
        texts = [st.text_input(f"Block {i + 1}", v, key=f"blk{i}") for i, v in enumerate(default)]
        now = chain(texts)
        broke = next((i for i in range(5) if now[i] != good[i]), None)
        show_df(pd.DataFrame({"block": range(1, 6), "hash now": [h[:16] + "…" for h in now], "recorded hash": [h[:16] + "…" for h in good],
                              "valid": ["✅" if (broke is None or i < broke) else "❌" for i in range(5)]}), hide_index=True)
        if broke is None:
            st.success("Chain intact")
        else:
            st.error(f"History was modified: chain breaks at block {broke + 1} and everything after it")

# ------------------------------------------------------------------ 5. attack gallery
with tabs[4]:
    st.header("Attack gallery: what the base platform catches (and what it does not)")
    st.caption("Each attack is run against an undefended baseline and against the full platform (python demo_attacks.py). Last row is the known limit that Aegis-FL addresses.")
    md = os.path.join(ROOT, "results", "demo_attacks.md")
    if os.path.exists(md):
        st.markdown(open(md, encoding="utf-8").read())
    mde = os.path.join(ROOT, "results", "demo_attacks_evm.md")
    if os.path.exists(mde):
        with st.expander("Same attacks against the real Solidity contract on a local EVM chain"):
            st.markdown(open(mde, encoding="utf-8").read())

# ------------------------------------------------------------------ 6. evidence
with tabs[5]:
    st.header("Evidence: every claim, with its verdict")
    st.caption("We report negative results too. Parsed live from results/aegis/HEADLINES.md and results/aegis2/HEADLINES2.md; each number comes from a CSV in results/.")

    def classify(v):
        v = v.replace("*", "").replace("`", "").strip().lower()
        has_sup = bool(re.search(r"(?<!not )supported", v))
        if v.startswith("not claimed"):
            return "other"
        if "partly" in v:
            return "partly"
        if v.startswith(("not supported", "not demonstrated", "negative", "no difference")):
            return "not supported"
        if has_sup and re.search(r"not|only", v):
            return "partly"
        if has_sup:
            return "supported"
        return "other"

    @st.cache_data
    def claims():
        rows = []
        for tag, rel in (("Aegis-FL", "results/aegis/HEADLINES.md"), ("Aegis-FL+", "results/aegis2/HEADLINES2.md")):
            p = os.path.join(ROOT, rel)
            if not os.path.exists(p):
                continue
            k = 0
            for ln in open(p, encoding="utf-8").read().splitlines():
                if not ln.startswith("|"):
                    continue
                cells = [c.strip() for c in ln.strip().strip("|").split("|")]
                if len(cells) >= 4 and cells[0].isdigit():
                    num, claim, src, verdict = int(cells[0]), cells[1], cells[2], cells[3]
                elif len(cells) == 3 and cells[0].lower() != "claim" and not set(cells[0]) <= set("-: "):
                    k += 1
                    num, claim, src, verdict = k, cells[0], cells[1], cells[2]
                else:
                    continue
                rows.append({"system": tag, "#": num, "claim": claim.replace("`", ""), "source": src.replace("`", ""),
                             "verdict": verdict.replace("*", "").replace("`", ""), "kind": classify(verdict)})
        return pd.DataFrame(rows)
    cl = claims()
    if len(cl):
        counts = cl.kind.value_counts()
        m = st.columns(4)
        m[0].metric("Claims checked", len(cl))
        m[1].metric("Supported", int(counts.get("supported", 0)))
        m[2].metric("Partly", int(counts.get("partly", 0)))
        m[3].metric("Not supported", int(counts.get("not supported", 0)))
        pick = st.radio("Show", ["all", "supported", "partly", "not supported", "other"], horizontal=True)
        view = cl if pick == "all" else cl[cl.kind == pick]
        show_df(view.drop(columns="kind"), hide_index=True)
    st.subheader("Figures from the report")
    figs = sorted(glob.glob(os.path.join(ROOT, "paper", "figures", "*.png")), key=lambda p: int(re.search(r"F(\d+)", os.path.basename(p)).group(1)) if re.search(r"F(\d+)", os.path.basename(p)) else 0)
    if figs:
        names = {os.path.basename(p)[:-4].split("_", 1)[1].replace("_", " "): p for p in figs if "_" in os.path.basename(p)}
        choice = st.selectbox("Figure", list(names), index=0)
        st.image(names[choice], width="stretch")

# ------------------------------------------------------------------ 7. presenter guide
with tabs[6]:
    st.header("Presenter guide")
    st.markdown("**Pre-flight checklist**")
    for i, item in enumerate(["Open this page once (free apps sleep) and run the default attack", "Phone on silent; tab 2 (Attack lab) ready with the flip100 preset",
                              "Slides open on the Results Summary and Limitations slides", "Know the three names: Base platform, Aegis-FL, Aegis-FL+",
                              "Remember: say 'one seed is one sample' before quoting a live number"]):
        st.checkbox(item, key=f"pf{i}")
    g = os.path.join(ROOT, "README_DEMO.md")
    if os.path.exists(g):
        st.markdown(open(g, encoding="utf-8").read())

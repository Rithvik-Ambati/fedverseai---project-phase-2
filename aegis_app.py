"""Web page for simulate.py: pick an attack and watch Original vs Aegis-FL vs Aegis-FL+.

    python -m streamlit run aegis_app.py
"""
import contextlib
import io
import types

import pandas as pd
import streamlit as st

import simulate as S

st.set_page_config(page_title="Aegis-FL simulation", layout="wide")
st.title("Aegis-FL simulation")
st.caption("UCI Heart Disease split across hospitals, with distributed DP, commitments and the simulated ledger. "
           "One seed is one sample; the reported results average 20 seeds.")

c1, c2, c3, c4 = st.columns(4)
attack = c1.selectbox("Attack", S.SCENARIOS, index=S.SCENARIOS.index("flip100"))
hospitals = c2.select_slider("Hospitals", [8, 16, 32], value=8)
seed = c3.number_input("Seed", 0, 999, 0)
monitor = c4.selectbox("Aegis-FL+ monitor", ["plaintext", "mpc"], help="mpc = secret-shared 3-validator monitor")
systems = st.multiselect("Systems", ["original", "aegis", "aegis2"], default=["original", "aegis", "aegis2"],
                         format_func=lambda k: {"original": "Original platform", "aegis": "Aegis-FL",
                                                "aegis2": "Aegis-FL+"}[k])

if st.button("Run simulation", type="primary") and systems:
    args = types.SimpleNamespace(attack=attack, hospitals=hospitals, rounds=14, seed=int(seed), eps=8.0)
    defs = S.systems(monitor)
    rows = []
    for k in systems:
        name, kw = defs[k]
        buf = io.StringIO()
        with st.spinner(f"Running {name} ..."), contextlib.redirect_stdout(buf):
            m = S.run_one(name, kw, args)
        st.subheader(name)
        st.code(buf.getvalue().strip(), language="text")
        rows.append({"system": name, "accuracy": m.get("acc"), "attackers flagged": m.get("det_flag"),
                     "attackers banned": m.get("det_ban"), "honest false-flag rate": m.get("fp_flag_rate"),
                     "audits/round": m.get("audits_per_round"), "max eps": m.get("eps_max"), "time s": m.get("wall_s")})
    st.subheader("Summary")
    st.dataframe(pd.DataFrame(rows).round(3), hide_index=True, use_container_width=True)
    st.caption("T trusted, U uncertain, S suspicious, X banned, * audited, ! failed verification. "
               "Max eps can sit slightly above the budget after a ban (a stated limitation).")

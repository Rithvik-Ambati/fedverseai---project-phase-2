"""Stand-alone front-end for the base platform:  streamlit run app.py   (the full demo is demo_studio.py)"""
import streamlit as st

import platform_ui

st.set_page_config(page_title="Secure Federated Intelligence Platform", layout="wide")
st.title("Secure Federated Intelligence Platform")
platform_ui.render()

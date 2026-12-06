"""Smoke tests for the demo: cached runs are well formed and the whole Streamlit app renders without an exception."""
import glob
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def test_cache_files_are_well_formed():
    files = glob.glob(os.path.join(ROOT, "results", "demo_cache", "*.json"))
    assert files, "run python aegis_demo.py to build the cache"
    for f in files:
        d = json.load(open(f, encoding="utf-8"))
        assert len(d["acc"]) == d["rounds"] and d["system"] in ("original", "aegis", "aegis2")
        assert all(0.0 <= a <= 1.0 for a in d["acc"])


def test_flip100_story_matches_the_claim():
    """base platform never flags the attacker; Aegis-FL+ bans it."""
    import aegis_demo as D
    base = D.get("flip100", 8, 0, "original", allow_live=False)
    plus = D.get("flip100", 8, 0, "aegis2", allow_live=False)
    assert base["metrics"].get("det_flag", 0) in (0, None) and not any(g["banned"] for g in base["grid"])
    assert any(g["banned"] and g["cid"] in plus["attackers"] for g in plus["grid"])


def test_studio_renders():
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(os.path.join(ROOT, "demo_studio.py"), default_timeout=300)
    at.run()
    assert not at.exception

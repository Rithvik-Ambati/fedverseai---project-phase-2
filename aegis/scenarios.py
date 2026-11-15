"""Named adversary scenarios, scaled to any federation size n."""
import numpy as np

ATTACK_START = 5
TUNE_SEEDS = list(range(100, 106))      # detector weights / thresholds are chosen on these ...
TEST_SEEDS = list(range(20))            # ... and every reported number comes from these (disjoint)


def colluders(n, frac):
    k = max(2, int(round(frac * n)))
    step = max(1, n // k)
    return sorted({(3 + i * step) % n for i in range(k)})[:k]


def scenario(name, n=8, start=ATTACK_START, frac=None):
    a = 3 if n >= 4 else 1
    S = {
        "honest": {},
        "shift": {a: ("shift", {"start": start + 1, "pos_frac": 0.85})},
        "flip100": {a: ("labelflip", {"frac": 1.0, "start": start})},
        "flip50": {a: ("labelflip", {"frac": 0.5, "start": start})},
        "flip25": {a: ("labelflip", {"frac": 0.25, "start": start})},
        "sleeper": {a: ("sleeper", {"start": start + 3})},
        "drift": {a: ("drift", {"start": start - 1, "ramp": 8})},
        "signflip1": {a: ("signflip", {"scale": 1.0, "start": start})},
        "signflip10": {a: ("signflip", {"scale": 10.0, "start": start})},
        "replace": {a: ("replace", {"start": start})},
        "backdoor": {a: ("backdoor", {"start": start - 1, "frac": 0.5})},
        "mimic_dyn": {a: ("mimic", {"level": "dyn", "start": start})},
        "mimic_full": {a: ("mimic", {"level": "full", "start": start})},
        "flip100_lie": {a: ("labelflip", {"frac": 1.0, "start": start, "lie": True})},
        "flip100_liefeat": {a: ("labelflip", {"frac": 1.0, "start": start, "lie": "features"})},
        "backdoor_liefeat": {a: ("backdoor", {"start": start - 1, "frac": 0.5, "lie": "features"})},
    }
    if name in S:
        return S[name]
    if name.startswith("collude"):          # collude  /  collude_alt   (fraction via `frac`, default 25%)
        mem = colluders(n, frac or 0.25)
        kw = {"members": mem, "alpha": 0.3, "alternate": name.endswith("_alt"), "start": start}
        return {c: ("collude", dict(kw)) for c in mem}
    raise KeyError(name)


def attacker_ids(spec):
    return sorted(c for c, (k, _) in spec.items() if k not in ("shift", "honest"))


def benign_ids(spec, n):
    """Hospitals that behave legitimately for the whole run (incl. the benign `shift` hospital)."""
    return sorted(set(range(n)) - set(attacker_ids(spec)))

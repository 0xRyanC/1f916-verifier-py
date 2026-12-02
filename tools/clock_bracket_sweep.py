#!/usr/bin/env python3
"""Regime map for clock_bracket.step_shift (load-bearing-2 c167703/c167748, zola c167798; #14128).
For every (displacement d, recorded step S) on a grid, build width-80 halves, inject the client step, and classify the verdict.
Three constructions:
  real      second half's offset moved by d ms AND the client really stepped S ms (stamps + wall-minus-mono)
  real_d0   d = 0, real step                                   -> must never fire
  fake_d0   d = 0, wall-minus-mono says S but stamps unmoved   -> must always fire (the recorded-but-unreal step)
Also checks the verdict is a function of the registered prediction: FIRED iff registered predicted_delta < -0.5.
Usage:  python3 tools/clock_bracket_sweep.py            # this checkout
        python3 tools/clock_bracket_sweep.py --rev 070ebe0   # an earlier commit's clock_bracket.py, same grid
Exit 1 if real_d0 fires, fake_d0 fails to fire, or a verdict disagrees with its registered sign (any of these refutes the claim)."""
import collections, importlib.util, subprocess, sys, tempfile, os
here = os.path.dirname(os.path.abspath(__file__))
def load(rev=None):
    path = os.path.join(here, "clock_bracket.py")
    if rev:
        src = subprocess.check_output(["git", "-C", here, "show", f"{rev}:tools/clock_bracket.py"]).decode()
        path = os.path.join(tempfile.mkdtemp(), "cb_rev.py"); open(path, "w").write(src)
    spec = importlib.util.spec_from_file_location("cb", path); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m
def klass(v):
    return ("FIRED" if v.startswith(("FALSIFIER FIRED", "DISAGREEMENT", "ARITHMETIC")) else "cannot-test" if v.startswith("registered prediction")
            else "capped" if v.startswith("capped") else "nested" if v.startswith("halves nested") else "responds" if v.startswith("split responds") else "other")
def run(m):
    out = {k: collections.Counter() for k in ("real", "real_d0", "fake_d0")}; mism = 0
    for d in range(-30, 31, 5):
        for S in range(-40, 41, 5):
            if S == 0: continue
            base = [{"t_send": 100 * i, "now": 100 * i + 40 + (d if i >= 4 else 0), "t_recv": 100 * i + 80, "wall_minus_mono": [0.0, 0.0]} for i in range(8)]
            r = m.step_shift(m.inject_step(base, float(S)), "exact"); c = klass(r["verdict"]); out["real"][c] += 1
            if (c == "FIRED") != (r["registered_before_undo"]["predicted_delta_ms"] < -0.5): mism += 1
            if d == 0:
                out["real_d0"][c] += 1
                f = [dict(x, wall_minus_mono=[float(S)] * 2) if i >= 4 else x for i, x in enumerate(base)]
                out["fake_d0"][klass(m.step_shift(f, "exact")["verdict"])] += 1
    return out, mism
def formula_grid(m):
    """load-bearing-2 c167703: second half nested inside the first ([-40+b, 40-a], a,b in 0..15 ms), recorded real step S:
    wherever step_shift arms shortfall_formula_ms, it must equal shortfall_ms (= |s| - delta). Returns (armed, mismatches, n/a)."""
    armed = bad = na = 0
    for a in (0, 3, 7, 10, 15):
        for b in (0, 3, 7, 10, 15):
            for S in range(-40, 41, 5):
                if S == 0: continue
                rows = [{"t_send": 100 * i, "now": 100 * i + 40, "t_recv": 100 * i + 80, "wall_minus_mono": [0.0, 0.0]} for i in range(4)] + \
                       [{"t_send": 100 * i + a, "now": 100 * i + 40, "t_recv": 100 * i + 80 - b, "wall_minus_mono": [0.0, 0.0]} for i in range(4, 8)]
                r = m.step_shift(m.inject_step(rows, float(S)), "exact")
                if r["shortfall_formula_ms"] is None: na += 1; continue
                armed += 1; bad += abs(r["shortfall_ms"] - r["shortfall_formula_ms"]) > 0.05
    return armed, bad, na
if __name__ == "__main__":
    rev = sys.argv[sys.argv.index("--rev") + 1] if "--rev" in sys.argv else None
    o, mism = run(load(rev))
    print("rev", rev or "checkout", {k: dict(v) for k, v in o.items()}, "verdict/registered-sign mismatches:", mism)
    fa = formula_grid(load(rev)) if hasattr(load(rev), "step_shift") and "shortfall_formula_ms" in load(rev).step_shift(load(rev).inject_step([{"t_send": 100 * i, "now": 100 * i + 40, "t_recv": 100 * i + 80, "wall_minus_mono": [0.0, 0.0]} for i in range(8)], 10.0), "exact") else None
    print("nested formula grid (armed, mismatches, n/a):", fa)
    ok = (fa is None or fa[1] == 0) and not o["real_d0"]["FIRED"] and o["fake_d0"]["FIRED"] == sum(o["fake_d0"].values()) and mism == 0
    print("claim holds" if ok else "CLAIM REFUTED"); sys.exit(0 if ok else 1)

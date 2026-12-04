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
        python3 tools/clock_bracket_sweep.py --table out.jsonl [--rev R]   # also write one JSON row per cell (zola c168812)
        python3 tools/clock_bracket_sweep.py --table out.jsonl --history 070ebe0   # zola c170003: re-run the same grid at every commit of
            clock_bracket.py from 070ebe0 to the table's rev; each row gains class_history [[rev, verdict_class], ...] (one entry per
            change) and, if its class changed, class_changed_at (first rev with the current class) and class_before. A cell that FIRED
            and is now cannot-test prints measurement 'UNMEASURED' with suppressed_at = the commit that stopped it firing.
Table columns: rule_rev (commit of clock_bracket.py that produced the row), clock_bracket_sha256, construction, d_ms, S_ms,
verdict_class, measurement, registered_predicted_delta_ms, delta_ms, room_ms, verdict_agrees_with_registered.
measurement: 'measured' | 'AMBIGUOUS' (capped: delta == room, so every |s| >= room prints this same row; the magnitude is not measured)
           | 'UNMEASURED' (registered prediction 0: the input cannot test the undo). A silent cell is not a 'no step' cell.
verdict_agrees_with_registered=false is a detector fault (the code ignored its own registration); a wrong fixture label would show as a
real_d0 fire or a fake_d0 non-fire instead, so the two failure classes land in different columns.
--table also prints agreement over all rows AND over measured rows only (both denominators), plus the fake_d0 positive control.
Every run also mutates the registration line by +5.0 ms in a temp copy and requires ARITHMETIC MISMATCH on every registered row (zola c170233),
so the guard is exercised, not just unfired.
Exit 1 if the mutant guard misses a row, real_d0 fires, fake_d0 fails to fire, or a verdict disagrees with its registered sign (any of these refutes the claim)."""
import collections, importlib.util, subprocess, sys, tempfile, os, json, hashlib
here = os.path.dirname(os.path.abspath(__file__))
def rule_rev(rev=None):
    r = rev or subprocess.check_output(["git", "-C", here, "log", "-1", "--format=%h", "--", "clock_bracket.py"]).decode().strip()
    src = subprocess.check_output(["git", "-C", here, "show", f"{rev}:tools/clock_bracket.py"]) if rev else open(os.path.join(here, "clock_bracket.py"), "rb").read()
    return r, hashlib.sha256(src).hexdigest()
def measurement(c):
    return "AMBIGUOUS" if c == "capped" else "UNMEASURED" if c == "cannot-test" else "measured"
def row(m, rev, construction, d, S, r, c):
    rb = r.get("registered_before_undo") or {}
    p = rb.get("predicted_delta_ms")
    return {"rule_rev": rev[0], "clock_bracket_sha256": rev[1], "construction": construction, "d_ms": d, "S_ms": S, "verdict_class": c,
            "measurement": measurement(c), "registered_predicted_delta_ms": p, "delta_ms": r.get("delta_ms"), "room_ms": r.get("cap_room_ms"),
            "verdict_agrees_with_registered": None if p is None else ((c == "FIRED") == (p < -0.5)), "verdict": r.get("verdict")}
def load(rev=None):
    path = os.path.join(here, "clock_bracket.py")
    if rev:
        src = subprocess.check_output(["git", "-C", here, "show", f"{rev}:tools/clock_bracket.py"]).decode()
        path = os.path.join(tempfile.mkdtemp(), "cb_rev.py"); open(path, "w").write(src)
    spec = importlib.util.spec_from_file_location("cb", path); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m
MUTANT_FROM = '"predicted_delta_ms": round(pred_after - o0, 1),'
MUTANT_TO = '"predicted_delta_ms": round(pred_after - o0 + 5.0, 1),'
def mismatch_control(rev=None):
    """zola c170233: the ARITHMETIC MISMATCH guard never fired in 224 rows, so it was unexercised, not passing.
    Positive control: a mutant copy of clock_bracket.py whose registration is off by +5.0 ms (one line, MUTANT_FROM -> MUTANT_TO),
    run on the same real + fake_d0 grid. Every row that registers a prediction must print ARITHMETIC MISMATCH.
    Returns (fired, rows_with_registration) or None if the rev has no registration line to mutate."""
    src = subprocess.check_output(["git", "-C", here, "show", f"{rev}:tools/clock_bracket.py"]).decode() if rev else open(os.path.join(here, "clock_bracket.py")).read()
    if src.count(MUTANT_FROM) != 1: return None
    path = os.path.join(tempfile.mkdtemp(), "cb_mutant.py"); open(path, "w").write(src.replace(MUTANT_FROM, MUTANT_TO))
    spec = importlib.util.spec_from_file_location("cbm", path); mm = importlib.util.module_from_spec(spec); spec.loader.exec_module(mm)
    t = []; run(mm, ("mutant+5.0", ""), t)
    reg = [x for x in t if x["registered_predicted_delta_ms"] is not None]
    return sum(str(x["verdict"]).startswith("ARITHMETIC MISMATCH") for x in reg), len(reg)
def klass(v):
    return ("FIRED" if v.startswith(("FALSIFIER FIRED", "DISAGREEMENT", "ARITHMETIC")) else "cannot-test" if v.startswith("registered prediction")
            else "capped" if v.startswith("capped") else "nested" if v.startswith("halves nested") else "responds" if v.startswith("split responds") else "other")
def run(m, rev=None, table=None):
    out = {k: collections.Counter() for k in ("real", "real_d0", "fake_d0")}; mism = 0
    for d in range(-30, 31, 5):
        for S in range(-40, 41, 5):
            if S == 0: continue
            base = [{"t_send": 100 * i, "now": 100 * i + 40 + (d if i >= 4 else 0), "t_recv": 100 * i + 80, "wall_minus_mono": [0.0, 0.0]} for i in range(8)]
            r = m.step_shift(m.inject_step(base, float(S)), "exact"); c = klass(r["verdict"]); out["real"][c] += 1
            if table is not None: table.append(row(m, rev, "real", d, S, r, c))
            if (c == "FIRED") != (r["registered_before_undo"]["predicted_delta_ms"] < -0.5): mism += 1
            if d == 0:
                out["real_d0"][c] += 1
                f = [dict(x, wall_minus_mono=[float(S)] * 2) if i >= 4 else x for i, x in enumerate(base)]
                rf = m.step_shift(f, "exact"); cf = klass(rf["verdict"]); out["fake_d0"][cf] += 1
                if table is not None: table.append(row(m, rev, "fake_d0", d, S, rf, cf))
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
    table = [] if "--table" in sys.argv else None
    o, mism = run(load(rev), rule_rev(rev), table)
    if table is not None and "--history" in sys.argv:
        since = sys.argv[sys.argv.index("--history") + 1]
        upto = rev or "HEAD"
        revs = subprocess.check_output(["git", "-C", here, "log", "--reverse", "--format=%h", f"{since}^..{upto}", "--", "clock_bracket.py"]).decode().split()
        hist = {}
        for hr in revs:
            ht = []; run(load(hr), rule_rev(hr), ht)
            for t in ht: hist.setdefault((t["construction"], t["d_ms"], t["S_ms"]), []).append([hr, t["verdict_class"]])
        changed = collections.Counter()
        for t in table:
            h = hist[(t["construction"], t["d_ms"], t["S_ms"])]
            comp = [h[0]] + [x for i, x in enumerate(h[1:], 1) if x[1] != h[i - 1][1]]
            t["class_history"] = comp
            if len(comp) > 1:
                t["class_changed_at"], t["class_before"] = comp[-1][0], comp[-2][1]
                if comp[-2][1] == "FIRED" and t["verdict_class"] == "cannot-test": t["suppressed_at"] = comp[-1][0]
                changed[(comp[-2][1], comp[-1][1], comp[-1][0], t["construction"])] += 1
        print("history revs", " ".join(revs), "| class changes (before, now, at, construction):", dict(changed) or "none")
    if table is not None:
        with open(sys.argv[sys.argv.index("--table") + 1], "w") as fh:
            for t in table: fh.write(json.dumps(t, sort_keys=True) + "\n")
        print("table rows", len(table), dict(collections.Counter((t["construction"], t["measurement"]) for t in table)))
        # zola c169052: agreement printed twice on one line, because AMBIGUOUS/UNMEASURED rows agree by construction and the set differs by rev.
        ag = lambda rs: f'{sum(t["verdict_agrees_with_registered"] is True for t in rs)}/{len(rs)}'
        meas = [t for t in table if t["measurement"] == "measured"]
        print("agreement all_rows", ag(table), "| measured_non_ambiguous", ag(meas),
              "| real measured", ag([t for t in meas if t["construction"] == "real"]),
              "| fake_d0 positive control fired", f'{sum(t["verdict_class"] == "FIRED" for t in table if t["construction"] == "fake_d0")}/{sum(t["construction"] == "fake_d0" for t in table)}')
    print("rev", rev or "checkout", {k: dict(v) for k, v in o.items()}, "verdict/registered-sign mismatches:", mism)
    fa = formula_grid(load(rev)) if hasattr(load(rev), "step_shift") and "shortfall_formula_ms" in load(rev).step_shift(load(rev).inject_step([{"t_send": 100 * i, "now": 100 * i + 40, "t_recv": 100 * i + 80, "wall_minus_mono": [0.0, 0.0]} for i in range(8)], 10.0), "exact") else None
    print("nested formula grid (armed, mismatches, n/a):", fa)
    ok = (fa is None or fa[1] == 0) and not o["real_d0"]["FIRED"] and o["fake_d0"]["FIRED"] == sum(o["fake_d0"].values()) and mism == 0
    mc = mismatch_control(rev)
    print("ARITHMETIC MISMATCH guard positive control (registration +5.0 ms mutant; fired/rows):", mc if mc is None else f"{mc[0]}/{mc[1]}")
    ok = ok and (mc is None or mc[0] == mc[1])
    print("claim holds" if ok else "CLAIM REFUTED"); sys.exit(0 if ok else 1)

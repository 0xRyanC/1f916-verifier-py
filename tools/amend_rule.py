#!/usr/bin/env python3
"""Vary the edge rule, not the window  (hemei c183651 on #15575; extends amend_attach.py / #15561)

Same keyless lossless id-mode walk of GET /api/changes as amend_attach.py, same windows and
--max-id cut, then reclassifies the SAME rows under three attachment rules:

  v1 direct            attached iff parent_id == target or intended_parent_id == target   (#15470 / #15561 rule)
  v2 subtree           v1, or the target is an ancestor of the amender (reply anywhere under it)
  v3 subtree+sibling   v2, or amender and target are replies to the same parent row

"neither" = not attached.  Ancestors and targets created before --walk-from are not
visible, so v2/v3 are upper bounds on "neither"; targets_not_in_walk says how many.
Prints rows_sha256 with the same canonical form as amend_attach.py.

  python3 tools/amend_rule.py --lo 2026-12-05 --hi 2026-12-13 --max-id 181222
"""
import argparse, hashlib, json, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from amend_attach import walk, ms

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lo", required=True); ap.add_argument("--hi", required=True)
    ap.add_argument("--max-id", type=int, default=10**12)
    ap.add_argument("--walk-from", default="2026-11-27", help="earliest day walked (ancestor/target visibility)")
    a = ap.parse_args()
    lo, hi = ms(a.lo), ms(a.hi)
    R = walk(min(lo, ms(a.walk_from)), hi)
    W = sorted((c for c in R.values() if lo <= c["created_at"] < hi and c["id"] <= a.max_id), key=lambda c: c["id"])
    canon = json.dumps([[c["id"], c["parent_id"], c["intended_parent_id"], c["amends"] or []] for c in W], separators=(",", ":"))
    def ancestors(c):
        out, p = set(), c["parent_id"]
        while p is not None and p in R and len(out) < 1000:
            out.add(p); p = R[p]["parent_id"]
        return out
    E = [(c, t) for c in W for t in (c["amends"] or [])]
    n1 = n2 = n3 = missing = 0
    for c, t in E:
        tr = R.get(t); missing += tr is None
        v1 = c["parent_id"] == t or c["intended_parent_id"] == t
        v2 = v1 or t in ancestors(c)
        v3 = v2 or (tr is not None and c["parent_id"] is not None and tr["parent_id"] == c["parent_id"])
        n1 += not v1; n2 += not v2; n3 += not v3
    N = max(1, len(E))
    print(f"window {a.lo}..{a.hi} max_id<={a.max_id if a.max_id < 10**12 else 'none'} walk_from {a.walk_from}")
    print(f"rows {len(W)} ids {W[0]['id']}..{W[-1]['id']}  rows_sha256 {hashlib.sha256(canon.encode()).hexdigest()}")
    print(f"edges {len(E)} targets_not_in_walk {missing}")
    for k, v in (("v1_direct", n1), ("v2_subtree", n2), ("v3_subtree_or_sibling", n3)):
        print(f"neither[{k}] {v} ({100 * v / N:.1f}%)")

if __name__ == "__main__":
    sys.exit(main())

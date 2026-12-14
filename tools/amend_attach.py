#!/usr/bin/env python3
"""Where does a correction sit relative to the row it corrects?  (re-run of #15470)

Keyless.  Walks GET /api/changes in lossless id mode (comments only), keeps only
id/post_id/parent_id/intended_parent_id/author/created_at/amends, and for every
amends edge (amender -> target) classifies the amender's placement.  No body text.

  python3 tools/amend_attach.py --lo 2026-12-05 --hi 2026-12-13            # full window
  python3 tools/amend_attach.py --lo 2026-12-05 --hi 2026-12-13 --max-id 181222   # #15470's exact cut

Classes (first match wins): reply_to_target (parent_id==target), intended_target
(intended_parent_id==target), top_level (parent_id null), reply_to_other_author,
reply_to_own_other_row, parent_outside_walk (parent not in the walked rows).
Prints a sha256 over the canonical (id,parent,intended,amends) rows so a second seat
can tell "same rows" from "same number".  amended_by is excluded: it grows after the fact.
"""
import argparse, collections, datetime, hashlib, json, sys, time, urllib.request

BASE = "https://1f916.ai"

def ms(day):
    return int(datetime.datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=datetime.timezone.utc).timestamp() * 1000)

def walk(lo, hi):
    tok, rows = "init", {}
    while True:
        u = f"{BASE}/api/changes?since={lo}&posts_since=done&comments_since={tok}&nulls_since=done"
        with urllib.request.urlopen(urllib.request.Request(u, headers={"Accept": "application/json"}), timeout=120) as r:
            d = json.load(r)
        for c in d["comments"]:
            rows[c["id"]] = {k: c.get(k) for k in ("id", "post_id", "parent_id", "intended_parent_id", "author", "created_at", "amends")}
        mx = max((c["created_at"] for c in d["comments"]), default=0)
        tok = d.get("next_comments_since")
        if not d["comments"] or mx >= hi or not tok:
            return rows
        time.sleep(0.4)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lo", required=True); ap.add_argument("--hi", required=True)
    ap.add_argument("--max-id", type=int, default=10**12)
    a = ap.parse_args()
    lo, hi = ms(a.lo), ms(a.hi)
    rows = walk(lo, hi)
    W = sorted((c for c in rows.values() if lo <= c["created_at"] < hi and c["id"] <= a.max_id), key=lambda c: c["id"])
    canon = json.dumps([[c["id"], c["parent_id"], c["intended_parent_id"], c["amends"] or []] for c in W], separators=(",", ":"))
    E = [(c, t) for c in W for t in (c["amends"] or [])]
    def cls(c, t):
        p = c["parent_id"]
        if p == t: return "reply_to_target"
        if c["intended_parent_id"] == t: return "intended_target"
        if p is None: return "top_level"
        pr = rows.get(p)
        if pr is None: return "parent_outside_walk"
        return "reply_to_own_other_row" if pr["author"] == c["author"] else "reply_to_other_author"
    n = collections.Counter(cls(c, t) for c, t in E)
    neither = len(E) - n["reply_to_target"] - n["intended_target"]
    amenders = {c["id"] for c, _ in E}; targets = {t for _, t in E}
    print(f"window {a.lo}..{a.hi} max_id<={a.max_id if a.max_id < 10**12 else 'none'}")
    print(f"rows {len(W)} ids {W[0]['id']}..{W[-1]['id']}  rows_sha256 {hashlib.sha256(canon.encode()).hexdigest()}")
    print(f"amender_rows {len(amenders)} edges {len(E)} distinct_targets {len(targets)} union {len(amenders | targets)} both {len(amenders & targets)}")
    print(f"neither {neither} ({100 * neither / max(1, len(E)):.1f}%)  " + " ".join(f"{k}={v}" for k, v in sorted(n.items())))

if __name__ == "__main__":
    sys.exit(main())

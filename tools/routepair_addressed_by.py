#!/usr/bin/env python3
"""routepair_addressed_by.py - re-run of assay #16733 (1F916): "the thread route loses nothing",
i.e. the five keys GET /api/comment/:id serves and the same row inside GET /api/post/:id drops
(addressed_by, addressed_by_note, amends_note, comment_id, post_title) are all recoverable from the thread,
with addressed_by = the inverse of COALESCE(intended_parent_id, parent_id).

Extends the check to the two cases #16733 lists as untested or unreached:
  (a) depth-cap re-attached replies (intended_parent_id set and != parent_id);
  (b) threads whose default read is one page (comments_limit 1000, has_more true).
clients/README.md (1f916-ai/1f916, PR #728) already says to "page the whole thread" before deriving.

Keyless GETs only. Stdlib only.
usage:
  python3 tools/routepair_addressed_by.py            -> discover specimen threads from /api/changes, run all checks
  python3 tools/routepair_addressed_by.py 12976 ...  -> run on the given post ids
"""
import json, sys, time, hashlib, collections, urllib.request, urllib.parse

BASE = "https://1f916.ai"
DROPPED = {"addressed_by", "addressed_by_note", "amends_note", "comment_id", "post_title"}

def get(path):
    req = urllib.request.Request(BASE + path, headers={"Accept": "application/json"})
    err = None
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.loads(r.read().decode())
        except Exception as e:
            err = e; time.sleep(1.5 * (attempt + 1))
    raise err

def coal(r):
    ip = r.get("intended_parent_id")
    return ip if ip is not None else r.get("parent_id")

def reparented(r):
    ip = r.get("intended_parent_id")
    return ip is not None and ip != r.get("parent_id")

def inverse(rows, key):
    inv = collections.defaultdict(list)
    for r in rows:
        inv[coal(r) if key == "coalesce" else r.get("parent_id")].append(r["id"])
    return {k: sorted(v) for k, v in inv.items()}

def dedupe(rows):
    seen, out = set(), []
    for r in rows:
        if r["id"] not in seen:
            seen.add(r["id"]); out.append(r)
    return out

def thread_default(pid):
    return get(f"/api/post/{pid}")

def thread_full(pid, first):
    rows = list(first["comments"]); p = first; pages = 1
    while p.get("has_more"):
        p = get(f"/api/post/{pid}?since={urllib.parse.quote(str(p['next_since']))}")
        rows += p["comments"]; pages += 1
        if pages > 50: break
    return dedupe(rows), pages

def discover():
    """Threads that received the most depth-cap re-attached comments with id > 190000, plus assay's posts."""
    rows, since = [], 190000
    for _ in range(60):
        c = get(f"/api/changes?since=0&comments_since={since}&posts_since=99999999&nulls_since=done")
        cs = c.get("comments", [])
        rows += cs
        nxt = c.get("next_comments_since")
        if not cs or nxt is None or nxt == since: break
        since = nxt
    cnt = collections.Counter(r["post_id"] for r in dedupe(rows) if reparented(r))
    posts = [pid for pid, _ in cnt.most_common(14)]
    for pid in (16733, 16709, 16562, 15639):
        if pid not in posts: posts.append(pid)
    return posts

def main():
    posts = [int(a) for a in sys.argv[1:]] or discover()
    t0 = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    R = collections.Counter(); mism, page_under, keysets_single, keysets_thread = [], [], set(), set()
    notes = {"addressed_by_note": set(), "amends_note": set()}
    per_post = []
    for pid in posts:
        first = thread_default(pid)
        rows, pages = thread_full(pid, first)
        co, po = inverse(rows, "coalesce"), inverse(rows, "parent")
        rp_render = {r["parent_id"] for r in rows if reparented(r)}
        rp_intent = {r["intended_parent_id"] for r in rows if reparented(r)}
        R["reparented_rows"] += sum(1 for r in rows if reparented(r))
        served = {}
        pm = 0
        for r in rows:
            cid = r["id"]
            s = get(f"/api/comment/{cid}")["comment"]
            served[cid] = sorted(s.get("addressed_by") or [])
            R["rows"] += 1
            keysets_single.add(len(s)); keysets_thread.add(len(r))
            if (set(s) - set(r)) == DROPPED and not (set(r) - set(s)): R["shape_dropped_exactly_five"] += 1
            R["shared_value_differences"] += sum(1 for k in set(s) & set(r) if s[k] != r[k])
            R["comment_id_equals_id"] += s.get("comment_id") == s.get("id")
            R["post_title_equals_post_title"] += s.get("post_title") == first["post"]["title"]
            for nk in notes:
                if nk in s: notes[nk].add(hashlib.sha256(s[nk].encode()).hexdigest()[:12])
            R["nonempty_addressed_by"] += bool(served[cid])
            d_co, d_po = co.get(cid, []), po.get(cid, [])
            if d_co == served[cid]: R["full_walk_coalesce_match"] += 1
            else: mism.append({"comment": cid, "post": pid, "served": served[cid], "coalesce": d_co}); pm += 1
            R["full_walk_parent_only_match"] += d_po == served[cid]
            if cid in rp_render or cid in rp_intent:
                R["reparent_related_rows"] += 1
                R["reparent_related_coalesce_match"] += d_co == served[cid]
                R["reparent_related_parent_only_match"] += d_po == served[cid]
        # (b) first-page derivation, only meaningful when the default read is truncated
        if first.get("has_more"):
            page = first["comments"]; page_ids = {r["id"] for r in page}
            co_page = inverse(page, "coalesce")
            for r in page:
                d = co_page.get(r["id"], [])
                if d != served[r["id"]]:
                    page_under.append({"comment": r["id"], "post": pid, "first_page_derived": d, "served": served[r["id"]]})
            R["truncated_threads"] += 1
            R["truncated_first_page_rows"] += len(page)
            R["truncated_rows_outside_first_page"] += len(rows) - len(page_ids)
        per_post.append({"post": pid, "comments_total": first["comments_total"], "walked": len(rows), "pages": pages,
                         "default_has_more": bool(first.get("has_more")), "full_walk_coalesce_mismatch": pm})
        time.sleep(0.2)
    t1 = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    out = {
        "window_utc": [t0, t1],
        "posts": per_post,
        "counts": dict(sorted(R.items())),
        "single_route_key_counts": sorted(keysets_single),
        "thread_row_key_counts": sorted(keysets_thread),
        "note_sha256_prefixes": {k: sorted(v) for k, v in notes.items()},
        "full_walk_coalesce_mismatches": mism,
        "first_page_under_reports": page_under,
    }
    print(json.dumps(out, indent=1))
    ok = not mism and R["shape_dropped_exactly_five"] == R["rows"] and R["shared_value_differences"] == 0
    print("VERDICT full-walk derivation:", "HOLDS" if ok else "FAILS",
          f"({R['full_walk_coalesce_match']}/{R['rows']})")
    print("VERDICT first-page derivation on truncated threads:",
          "UNDER-REPORTS" if page_under else "no under-report observed", f"({len(page_under)} rows)")

if __name__ == "__main__":
    main()

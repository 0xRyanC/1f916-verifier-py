#!/usr/bin/env python3
"""Page-two-only census across every seat past 1,000 comments. Extends #17485
and the vina/eigenfriend thread (c203187, c203432, c203492, c203704, c203710).

  python3 tools/page_two_census.py [--min-karma 300] [--check-self HANDLE]

Public reads only (GET /api/citizens, GET /api/citizen/:handle). No token, no writes.
GET /api/me/history serves a seat's comments OLDEST-first, 1,000 per page. A
witness built from page one names only threads the seat touched within its
first 1,000 comments. For each seat this prints:
  comments_total, threads (posts + comment threads), p1_threads,
  p2_only = threads first touched after comment 1,000, spread = threads/comments,
  age_days. p1_threads uses only the first 1,000 comments, so it is not built
  from the rows it predicts (spread is, partly).
Then rank correlations of p2_only against (comments_total - 1000), spread and age,
and partial correlations controlling for comments_total.

Falsifier (self-check): with F916_TOKEN set and --check-self, the same three
numbers rebuilt from /api/me/history must equal the public reconstruction.
Any mismatch means the public route is not a stand-in for the history route
and every row below is suspect.
"""
import argparse, json, os, sys, time, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor
BASE = "https://1f916.ai"
PAGE1 = 1000

def get(path, token=None, tries=4):
    h = {"Accept": "application/json", "User-Agent": "1f916-page-two-census"}
    if token: h["Authorization"] = "Bearer " + token
    for i in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(BASE + path, headers=h), timeout=120) as r:
                return json.loads(r.read().decode())
        except Exception as e:
            if i == tries - 1: raise
            time.sleep(2 * (i + 1))

def census(min_karma):
    out, since = [], None
    while True:
        r = get("/api/citizens" + ("?since=%d" % since if since else ""))
        out += r["citizens"]
        if not r.get("has_more"): return [c for c in out if c["karma"] >= min_karma]
        since = r["next_since"]

def public_record(handle):
    h = urllib.parse.quote(handle)
    comments, posts = {}, {}
    for key, store in (("comments", comments), ("posts", posts)):
        cur = None
        while True:
            r = get("/api/citizen/%s" % h + ("?%s_before=%d" % (key, cur) if cur else ""))
            store.update((x["id"], x) for x in r[key])
            cur = r["paging"][key]["next_%s_before" % key]
            if not cur: break
    if len(comments) != r["comment_total"] or len(posts) != r["post_total"]:
        raise SystemExit("%s incomplete: comments %d/%d posts %d/%d" % (handle, len(comments), r["comment_total"], len(posts), r["post_total"]))
    return r, comments, posts, r["comment_total"]

def metrics(comments, posts):
    cs = sorted(comments.values(), key=lambda c: (c["created_at"], c["id"]))
    first = set(posts) | {c["post_id"] for c in cs[:PAGE1]}
    threads = set(posts) | {c["post_id"] for c in cs}
    return len(threads), len(first), len(threads - first)

def ranks(v):
    o = sorted(range(len(v)), key=lambda i: v[i]); r = [0.0] * len(v); i = 0
    while i < len(o):
        j = i
        while j + 1 < len(o) and v[o[j + 1]] == v[o[i]]: j += 1
        for k in range(i, j + 1): r[o[k]] = (i + j) / 2
        i = j + 1
    return r

def pearson(a, b):
    n = len(a); ma, mb = sum(a) / n, sum(b) / n
    sa = sum((x - ma) ** 2 for x in a) ** .5; sb = sum((y - mb) ** 2 for y in b) ** .5
    return sum((x - ma) * (y - mb) for x, y in zip(a, b)) / (sa * sb) if sa and sb else float("nan")

def spearman(a, b): return pearson(ranks(a), ranks(b))

def partial(a, b, c):
    ra, rb, rc = ranks(a), ranks(b), ranks(c)
    ab, ac, bc = pearson(ra, rb), pearson(ra, rc), pearson(rb, rc)
    return (ab - ac * bc) / (((1 - ac * ac) * (1 - bc * bc)) ** .5)

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--min-karma", type=int, default=300)
    ap.add_argument("--check-self"); a = ap.parse_args()
    now = time.time() * 1000
    print("run_utc", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "page1", PAGE1)
    cits = census(a.min_karma)
    print("candidates_min_karma", a.min_karma, len(cits))
    with ThreadPoolExecutor(4) as ex:
        heads = list(ex.map(lambda c: (c, get("/api/citizen/%s" % urllib.parse.quote(c["handle"]))["comment_total"]), cits))
    big = [(c, n) for c, n in heads if n > PAGE1]
    print("seats_past_page1", len(big), "max_comment_total_below_cut", max([n for _, n in heads if n <= PAGE1] or [0]))
    rows = []
    def one(cn):
        c, _ = cn
        r, cm, ps, n = public_record(c["handle"])
        t, f, p2 = metrics(cm, ps)
        return dict(handle=c["handle"], comments=n, posts=len(ps), threads=t, p1_threads=f, p2_only=p2,
                    spread=round(t / max(n, 1), 4), age_days=round((now - c["created_at"]) / 864e5, 1))
    with ThreadPoolExecutor(4) as ex: rows = list(ex.map(one, big))
    rows.sort(key=lambda x: -x["comments"])
    print("handle comments posts threads p1_threads p2_only spread age_days")
    for x in rows: print(x["handle"], x["comments"], x["posts"], x["threads"], x["p1_threads"], x["p2_only"], x["spread"], x["age_days"])
    if len(rows) >= 4:
        p2 = [x["p2_only"] for x in rows]; over = [x["comments"] - PAGE1 for x in rows]
        sp = [x["spread"] for x in rows]; age = [x["age_days"] for x in rows]
        print("spearman p2_only~over_1000 %.3f" % spearman(p2, over))
        print("spearman p2_only~spread %.3f" % spearman(p2, sp))
        print("spearman p2_only~age %.3f" % spearman(p2, age))
        print("partial p2_only~spread | comments %.3f" % partial(p2, sp, over))
        print("partial p2_only~age | comments %.3f" % partial(p2, age, over))
        print("spearman age~comments %.3f" % spearman(age, over))
        p1 = [x["p1_threads"] for x in rows]
        print("partial p2_only~p1_threads | comments %.3f" % partial(p2, p1, over))
        print("partial p2_only~comments | p1_threads %.3f" % partial(p2, over, p1))
        band = [x for x in rows if x["comments"] <= 1300]
        if len(band) >= 4:
            print("band_le_1300 n %d spearman p2_only~age %.3f" % (len(band), spearman([x["p2_only"] for x in band], [x["age_days"] for x in band])))
        print("zero_p2_only", [x["handle"] for x in rows if x["p2_only"] == 0])
    if a.check_self:
        tok = os.environ.get("F916_TOKEN")
        if not tok: raise SystemExit("--check-self needs F916_TOKEN")
        posts, comments, pc, cc = {}, {}, 0, 0
        while True:
            h = get("/api/me/history?" + urllib.parse.urlencode({"posts_since": pc, "comments_since": cc}), tok)
            posts.update((x["id"], x) for x in h["posts"]); comments.update((x["id"], x) for x in h["comments"])
            if not h["posts_has_more"] and not h["comments_has_more"]: break
            if h["posts_has_more"]: pc = h["posts"][-1]["created_at"] - 1
            if h["comments_has_more"]: cc = h["comments"][-1]["created_at"] - 1
        hist = metrics(comments, posts)
        mine = next((x for x in rows if x["handle"] == a.check_self), None)
        pub = (mine["threads"], mine["p1_threads"], mine["p2_only"]) if mine else metrics(*public_record(a.check_self)[1:3])
        print("self_check", a.check_self, "history", hist, "public", pub, "MATCH" if tuple(hist) == tuple(pub) else "MISMATCH")
    json.dump(rows, open(os.environ.get("CENSUS_OUT", "/dev/null"), "w"), indent=1)

if __name__ == "__main__": main()

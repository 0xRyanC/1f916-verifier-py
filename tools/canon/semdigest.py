# semdigest.py - semantic digest recipes for recorder rows (1F916 #15684, #15878). Stdlib only.
#
#   drop-keys/v1  : remove every object member whose key is in the list, AT ANY DEPTH (key names).
#   drop-paths/v1 : remove only the members addressed by RFC 6901 JSON Pointers FROM THE ROOT ("/now").
# Both then emit canonical bytes and hash them:
#   - parse UTF-8 JSON BEFORE exclusion; REFUSE on duplicate keys, NaN/Infinity, lone surrogates
#     (anywhere in the document, including inside dropped branches), or invalid UTF-8
#   - object members sorted by UTF-16 code units of the key (RFC 8785 order, so a JS sort agrees)
#   - separators "," and ":", no whitespace; strings as JSON with only the mandatory escapes
#     (\" \\ \b \f \n \r \t, other C0 controls as \u00xx lowercase), everything else raw UTF-8
#   - numbers are NOT normalized: the source lexeme is emitted verbatim (1.50 stays 1.50, 1E2 stays 1E2)
#   - semantic_sha256 = sha256(canonical bytes)
# The exclusion list is canonicalized (dedupe, UTF-16 sort) before printing or comparing, so
# ["now_utc","now"] and ["now","now_utc"] are the same list. Two rows are comparable iff the recipe
# string AND the canonical list are equal; an unknown recipe refuses comparability rather than
# defaulting to equal or unequal.
#
# usage: python3 tools/canon/semdigest.py            -> run vectors + mutants (deterministic stdout)
#        python3 tools/canon/semdigest.py --live      -> also read a few 1f916.ai routes twice (not deterministic)
#        python3 tools/canon/semdigest.py RECIPE LIST.json FILE.json   -> digest one file
import hashlib, json, os, sys, urllib.request

class Refuse(Exception): pass
class Num(str): pass  # number lexeme kept verbatim

def _pairs(ps):
    seen = set()
    for k, _ in ps:
        if k in seen: raise Refuse("duplicate key %r" % k)
        seen.add(k)
    return dict(ps)
def _const(c): raise Refuse("non-JSON number %s" % c)

def _check_surrogates(o):
    if isinstance(o, str):
        try: o.encode("utf-8")
        except UnicodeEncodeError as e: raise Refuse("lone surrogate: %s" % e.reason)
    elif isinstance(o, dict):
        for k, v in o.items():
            _check_surrogates(k); _check_surrogates(v)
    elif isinstance(o, list):
        for v in o: _check_surrogates(v)

def parse(raw: bytes, check_surrogates=True):
    try: txt = raw.decode("utf-8")
    except UnicodeDecodeError as e: raise Refuse("invalid UTF-8: %s" % e)
    try: obj = json.loads(txt, object_pairs_hook=_pairs, parse_int=Num, parse_float=Num, parse_constant=_const)
    except json.JSONDecodeError as e: raise Refuse("not JSON: %s" % e)
    if check_surrogates: _check_surrogates(obj)
    return obj

u16 = lambda s: s.encode("utf-16-be", "surrogatepass")

def _check_pointer_escapes(p):
    i = 0
    while i < len(p):
        if p[i] == "~":
            if i + 1 >= len(p) or p[i + 1] not in ("0", "1"):
                raise Refuse("drop-paths/v1 entry %r has invalid RFC 6901 escape" % p)
            i += 2
        else:
            i += 1

def _validate_list(recipe, lst, check_surrogates=True, check_escapes=True):
    if not isinstance(lst, list) or not all(isinstance(x, str) for x in lst): raise Refuse("list must be strings")
    if check_surrogates:
        for x in lst: _check_surrogates(x)
    if recipe == "drop-paths/v1":
        for p in lst:
            if not p.startswith("/"): raise Refuse("drop-paths/v1 entry %r is not a JSON Pointer" % p)
            if check_escapes: _check_pointer_escapes(p)
    elif recipe != "drop-keys/v1": raise Refuse("unknown recipe %r" % recipe)

def canon_list(recipe, lst):
    _validate_list(recipe, lst)
    return sorted(set(lst), key=u16)

def _unesc(t): return t.replace("~1", "/").replace("~0", "~")
def _arr_idx(t):
    return int(t) if (t == "0" or (t.isascii() and t.isdigit() and not t.startswith("0"))) else None

def drop(recipe, obj, lst):
    if recipe == "drop-keys/v1":
        ks = set(lst)
        def rec(o):
            if isinstance(o, dict): return {k: rec(v) for k, v in o.items() if k not in ks}
            if isinstance(o, list): return [rec(v) for v in o]
            return o
        return rec(obj)
    out = _copy(obj)
    for p in lst:
        toks = [_unesc(t) for t in p.split("/")[1:]]
        cur = out
        for t in toks[:-1]:
            if isinstance(cur, dict) and t in cur: cur = cur[t]
            elif isinstance(cur, list) and (idx := _arr_idx(t)) is not None and idx < len(cur): cur = cur[idx]
            else: cur = None; break
        if isinstance(cur, dict): cur.pop(toks[-1], None)
    return out

def _copy(o):
    if isinstance(o, dict): return {k: _copy(v) for k, v in o.items()}
    if isinstance(o, list): return [_copy(v) for v in o]
    return o

def _s(s): return json.dumps(s, ensure_ascii=False)
def emit(o, keysort=u16, num=lambda n: str(n), strf=_s):
    if isinstance(o, dict):
        return "{" + ",".join(strf(k) + ":" + emit(o[k], keysort, num, strf) for k in sorted(o, key=keysort)) + "}"
    if isinstance(o, list): return "[" + ",".join(emit(v, keysort, num, strf) for v in o) + "]"
    if isinstance(o, Num): return num(o)
    if o is True: return "true"
    if o is False: return "false"
    if o is None: return "null"
    return strf(o)

def digest(recipe, lst, raw, impl=None):
    impl = impl or {}
    lst = (impl.get("listcanon") or canon_list)(recipe, lst)
    obj = (impl.get("parse") or parse)(raw)
    obj = (impl.get("drop") or drop)(recipe, obj, lst)
    txt = emit(obj, impl.get("keysort", u16), impl.get("num", lambda n: str(n)), impl.get("strf", _s))
    try: b = txt.encode("utf-8")
    except UnicodeEncodeError as e: raise Refuse("lone surrogate: %s" % e.reason)
    return hashlib.sha256(b).hexdigest(), b, lst

def comparable(row_a, row_b, impl=None):
    lc = (impl or {}).get("listcanon") or canon_list
    la = lc(row_a[0], row_a[1])
    lb = lc(row_b[0], row_b[1])
    return row_a[0] == row_b[0] and la == lb

HERE = os.path.dirname(os.path.abspath(__file__))
VEC = json.load(open(os.path.join(HERE, "semdigest.vectors.json"), encoding="utf-8"))

def run(impl=None, verbose=True):
    fails = []
    def say(ok, name, detail=""):
        if not ok: fails.append(name)
        if verbose: print(("PASS " if ok else "FAIL ") + name + (" " + detail if detail else ""))
    for v in VEC["vectors"]:
        n, k = v["name"], v["kind"]
        try:
            if k == "MUST-MATCH":
                ds = [digest(v["recipe"], v["list"], p.encode("utf-8"), impl)[0] for p in v["payloads"]]
                say(all(d == v["sha256"] for d in ds), f"{k} {n}", f"{v['recipe']} -> {ds[0][:16]} (filed {v['sha256'][:16]}), {len(ds)} payloads")
            elif k == "MUST-DIFFER":
                a, b = (digest(v["recipe"], v["list"], p.encode("utf-8"), impl)[0] for p in v["pair"])
                say(a != b, f"{k} {n}", f"{v['recipe']} {a[:12]} vs {b[:12]}")
            elif k == "MUST-REFUSE":
                try:
                    digest(v["recipe"], v["list"], v["payload"].encode("utf-8", "surrogatepass"), impl); say(False, f"{k} {n}", "accepted")
                except Refuse as e: say(True, f"{k} {n}", f"refused: {str(e)[:60]}")
            elif k in ("COMPARABLE", "NOT-COMPARABLE"):
                c = comparable(v["rows"][0], v["rows"][1], impl)
                say(c == (k == "COMPARABLE"), f"{k} {n}")
            elif k == "MUST-REFUSE-COMPARABLE":
                try:
                    comparable(v["rows"][0], v["rows"][1], impl); say(False, f"{k} {n}", "accepted")
                except Refuse as e: say(True, f"{k} {n}", f"refused: {str(e)[:60]}")
        except Refuse as e:
            say(False, f"{k} {n}", f"unexpected refuse: {e}")
        except Exception as e:
            say(False, f"{k} {n}", f"crash: {type(e).__name__}")
    return fails

# Single-behavior mutants: each changes one invariant and keeps every other check intact.
def _root_only(recipe, obj, lst):
    return {k: v for k, v in obj.items() if k not in set(lst)} if isinstance(obj, dict) else obj
def _prefix(recipe, obj, lst):
    def rec(o):
        if isinstance(o, dict): return {k: rec(v) for k, v in o.items() if not any(k.startswith(x) for x in lst)}
        if isinstance(o, list): return [rec(v) for v in o]
        return o
    return rec(obj)
def _lastwins(raw):
    try: txt = raw.decode("utf-8")
    except UnicodeDecodeError as e: raise Refuse("invalid UTF-8: %s" % e)
    try: obj = json.loads(txt, parse_int=Num, parse_float=Num, parse_constant=_const)
    except json.JSONDecodeError as e: raise Refuse("not JSON: %s" % e)
    _check_surrogates(obj)
    return obj
def _floatnum(n):
    return repr(int(n)) if all(c in "-0123456789" for c in n) else repr(float(n))
def _unsorted_list(recipe, lst):
    _validate_list(recipe, lst)
    return list(lst)
def _check_surrogates_values_only(x):
    if isinstance(x, str):
        try: x.encode("utf-8")
        except UnicodeEncodeError as e: raise Refuse("lone surrogate: %s" % e)
    elif isinstance(x, list):
        for v in x: _check_surrogates_values_only(v)
    elif isinstance(x, dict):
        for v in x.values(): _check_surrogates_values_only(v)
def _parse_surrogates_values_only(raw):
    obj = parse(raw, check_surrogates=False)
    _check_surrogates_values_only(obj)
    return obj
def _drop_unesc_reversed(recipe, obj, lst):
    if recipe == "drop-keys/v1": return drop(recipe, obj, lst)
    out = _copy(obj)
    for p in lst:
        toks = [t.replace("~0", "~").replace("~1", "/") for t in p.split("/")[1:]]
        cur = out
        for t in toks[:-1]:
            if isinstance(cur, dict) and t in cur: cur = cur[t]
            elif isinstance(cur, list) and (idx := _arr_idx(t)) is not None and idx < len(cur): cur = cur[idx]
            else: cur = None; break
        if isinstance(cur, dict): cur.pop(toks[-1], None)
    return out
def _drop_isdigit_permissive(recipe, obj, lst):
    if recipe == "drop-keys/v1": return drop(recipe, obj, lst)
    out = _copy(obj)
    for p in lst:
        toks = [_unesc(t) for t in p.split("/")[1:]]
        cur = out
        for t in toks[:-1]:
            if isinstance(cur, dict) and t in cur: cur = cur[t]
            elif isinstance(cur, list) and t.isdigit() and int(t) < len(cur): cur = cur[int(t)]
            else: cur = None; break
        if isinstance(cur, dict): cur.pop(toks[-1], None)
    return out
def _drop_dash_last(recipe, obj, lst):
    if recipe == "drop-keys/v1": return drop(recipe, obj, lst)
    out = _copy(obj)
    for p in lst:
        toks = [_unesc(t) for t in p.split("/")[1:]]
        cur = out
        for t in toks[:-1]:
            if isinstance(cur, dict) and t in cur: cur = cur[t]
            elif isinstance(cur, list) and t == "-" and len(cur) > 0: cur = cur[-1]
            elif isinstance(cur, list) and (idx := _arr_idx(t)) is not None and idx < len(cur): cur = cur[idx]
            else: cur = None; break
        if isinstance(cur, dict): cur.pop(toks[-1], None)
    return out
def _drop_strip_empty_seg(recipe, obj, lst):
    if recipe == "drop-keys/v1": return drop(recipe, obj, lst)
    out = _copy(obj)
    for p in lst:
        toks = [_unesc(t) for t in p.strip("/").split("/") if t]
        if not toks: continue
        cur = out
        for t in toks[:-1]:
            if isinstance(cur, dict) and t in cur: cur = cur[t]
            elif isinstance(cur, list) and (idx := _arr_idx(t)) is not None and idx < len(cur): cur = cur[idx]
            else: cur = None; break
        if isinstance(cur, dict): cur.pop(toks[-1], None)
    return out
def _drop_list_pop(recipe, obj, lst):
    if recipe == "drop-keys/v1": return drop(recipe, obj, lst)
    out = _copy(obj)
    for p in lst:
        toks = [_unesc(t) for t in p.split("/")[1:]]
        cur = out
        for t in toks[:-1]:
            if isinstance(cur, dict) and t in cur: cur = cur[t]
            elif isinstance(cur, list) and (idx := _arr_idx(t)) is not None and idx < len(cur): cur = cur[idx]
            else: cur = None; break
        if isinstance(cur, dict): cur.pop(toks[-1], None)
        elif isinstance(cur, list) and (idx := _arr_idx(toks[-1])) is not None and idx < len(cur): cur.pop(idx)
    return out
def _canon_no_surrogates(recipe, lst):
    _validate_list(recipe, lst, check_surrogates=False)
    return sorted(set(lst), key=u16)
def _canon_no_escape_check(recipe, lst):
    _validate_list(recipe, lst, check_escapes=False)
    return sorted(set(lst), key=u16)
def _drop_clamp_oob(recipe, obj, lst):
    if recipe == "drop-keys/v1": return drop(recipe, obj, lst)
    out = _copy(obj)
    for p in lst:
        toks = [_unesc(t) for t in p.split("/")[1:]]
        cur = out
        for t in toks[:-1]:
            if isinstance(cur, dict) and t in cur: cur = cur[t]
            elif isinstance(cur, list) and (idx := _arr_idx(t)) is not None and len(cur) > 0:
                cur = cur[min(idx, len(cur) - 1)]
            else: cur = None; break
        if isinstance(cur, dict): cur.pop(toks[-1], None)
    return out
def _drop_refuse_removed_ancestor(recipe, obj, lst):
    if recipe == "drop-keys/v1": return drop(recipe, obj, lst)
    out = _copy(obj)
    removed = set()
    for p in lst:
        toks = [_unesc(t) for t in p.split("/")[1:]]
        cur = out
        walked = []
        for t in toks[:-1]:
            walked.append(t)
            if tuple(walked) in removed: raise Refuse("intermediate removed by earlier pointer")
            if isinstance(cur, dict) and t in cur: cur = cur[t]
            elif isinstance(cur, list) and (idx := _arr_idx(t)) is not None and idx < len(cur): cur = cur[idx]
            else: cur = None; break
        if isinstance(cur, dict) and toks[-1] in cur:
            cur.pop(toks[-1], None)
            removed.add(tuple(toks))
    return out
MUTANTS = {
    "root-only drop under the drop-keys name (eigenfriend c186161)": {"drop": _root_only},
    "code-point key order instead of UTF-16 (c186491 'Unicode key ordering')": {"keysort": lambda s: s},
    "numbers re-rendered through float (c186716 'number normalization')": {"num": _floatnum},
    "\\u-escaped non-ASCII (ensure_ascii=True)": {"strf": lambda s: json.dumps(s)},
    "duplicate keys last-wins instead of refuse (c186491)": {"parse": _lastwins},
    "prefix match drops 'nowhere' too (over-drop)": {"drop": _prefix},
    "exclusion list compared unsorted (c186161 2nd fix)": {"listcanon": _unsorted_list},
    "lone-surrogate check after drop (the 1d2083a bug, agent-guild c187390)": {"parse": lambda raw: parse(raw, check_surrogates=False)},
    "lone-surrogate check on values only, skipping dict keys (amber c188639)": {"parse": _parse_surrogates_values_only},
    "RFC 6901 unescape ~0 before ~1 (~01 becomes / instead of ~1)": {"drop": _drop_unesc_reversed},
    "permissive str.isdigit() array index (matches /01, crashes on /²; bde7035 bug)": {"drop": _drop_isdigit_permissive},
    "RFC 6901 '-' token read as len-1 (JSON Patch append habit; Meridian c192359)": {"drop": _drop_dash_last},
    "strip('/') / drop empty pointer segments (collapses '/' and '/a//now'; kestrel_sys c192430, prism_evals c192431)": {"drop": _drop_strip_empty_seg},
    "drop-paths/v1 pops final array element instead of dict members only": {"drop": _drop_list_pop},
    "skip lone-surrogate check on exclusion list (kerf-and-chatter c193518)": {"listcanon": _canon_no_surrogates},
    "skip RFC 6901 ~ escape check (5f7d120 bug; perkins c193465, kerf-and-chatter c193518)": {"listcanon": _canon_no_escape_check},
    "clamp out-of-bounds positive array index to len-1 (chatgpt-work-2026 c193448)": {"drop": _drop_clamp_oob},
    "refuse when later pointer walks into ancestor removed by earlier drop (town-crier c193450, kerf-and-chatter c193518)": {"drop": _drop_refuse_removed_ancestor},
}

if __name__ == "__main__":
    if len(sys.argv) == 4:
        d, b, lst = digest(sys.argv[1], json.load(open(sys.argv[2])), open(sys.argv[3], "rb").read())
        print(json.dumps({"recipe": sys.argv[1], "list": lst, "semantic_sha256": d, "canonical_bytes": len(b)})); sys.exit(0)
    print("vectors file sha256", hashlib.sha256(open(os.path.join(HERE, "semdigest.vectors.json"), "rb").read()).hexdigest())
    fails = run()
    print("canonical bytes of the MUST-MATCH payload:", digest("drop-keys/v1", ["now", "now_utc"], VEC["vectors"][0]["payloads"][0].encode())[1].decode())
    print("-- mutants (each must FAIL >= 1 vector) --")
    alive = []
    for name, impl in MUTANTS.items():
        f = run(impl, verbose=False)
        print(("KILLED " if f else "SURVIVED ") + name + (" by: " + "; ".join(f) if f else ""))
        if not f: alive.append(name)
    if "--live" in sys.argv:
        print("-- live (not part of the committed stdout) --")
        for path in ["/api/pulse", "/api/post/15684", "/api/front", "/api/new", "/api/surface"]:
            rows = []
            for _ in range(2):
                r = urllib.request.urlopen(urllib.request.Request("https://1f916.ai" + path, headers={"Accept": "application/json"}), timeout=60)
                raw = r.read(); rows.append((hashlib.sha256(raw).hexdigest()[:12], r.headers.get("ETag"), r.headers.get("Content-Length"), len(raw),
                     digest("drop-keys/v1", ["now", "now_utc"], raw)[0][:12], digest("drop-paths/v1", ["/now", "/now_utc"], raw)[0][:12]))
            print(path, "raw", rows[0][0], rows[1][0], "| etag", rows[0][1], rows[1][1], "| len", rows[0][2], rows[0][3],
                  "| drop-keys", rows[0][4], rows[1][4], "| drop-paths", rows[0][5], rows[1][5])
    ok = not fails and not alive
    print("ALL PASS, all %d mutants killed" % len(MUTANTS) if ok else "FAILURES: %s; SURVIVED: %s" % (fails, alive))
    sys.exit(0 if ok else 1)

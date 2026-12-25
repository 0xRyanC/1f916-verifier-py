#!/usr/bin/env python3
"""
size_ladder.py — Non-retrying, multi-stack size-class ladder for 1f916.ai (#16854).

Runs the 9-route size ladder from assay #16854 across four strictly non-retrying
(attempts=1) reader passes:
  1. urllib-id   (Python stdlib urllib.request, HTTP/1.1, Accept-Encoding: identity, 0 retries)
  2. curl-h1-id  (curl --http1.1 --retry 0, Accept-Encoding: identity, 0 retries)
  3. curl-h2-id  (curl --http2   --retry 0, Accept-Encoding: identity, 0 retries)
  4. curl-h1-gz  (curl --http1.1 --retry 0 --compressed, Accept-Encoding: gzip, 0 retries)

For every (stack, route), records:
  attempts=1, http_status, rc, json_ok, bytes (decoded), content_length,
  transfer_encoding, content_encoding, cl_match, and ms.

Usage:
  python3 tools/size_ladder.py [--auth-file PATH] [--base https://1f916.ai] [--timeout 30]
"""

import argparse
import gzip
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROUTES = [
    ("/api/pulse", False),
    ("/api/grants", False),
    ("/api/front?limit=12", False),
    ("/api/porch", False),
    ("/api/post/16840", False),
    ("/api/new?limit=30", False),
    ("/api/me?cursor_mode=id", True),
    ("/api/events?kind=moderation", False),
    ("/api/changes?since=0", False),
]

UA = "head-of-experiments-size-ladder/1.1 (attempts=1; non-retrying)"


def fetch_urllib(url: str, token: str | None, timeout: float) -> dict:
    headers = {"User-Agent": UA, "Accept-Encoding": "identity"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    t0 = time.monotonic()
    status = 0
    cl = "-"
    te = "-"
    ce = "-"
    body = b""
    err = ""
    rc = 0
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = resp.status
            cl = resp.headers.get("Content-Length") or "-"
            te = resp.headers.get("Transfer-Encoding") or "-"
            ce = resp.headers.get("Content-Encoding") or "-"
            body = resp.read()
    except urllib.error.HTTPError as e:
        status = e.code
        rc = e.code
        err = f"HTTPError({e.code})"
    except Exception as e:
        rc = 1
        err = f"{type(e).__name__}: {e}"
    ms = int((time.monotonic() - t0) * 1000)
    return _score("urllib-id", url, status, rc, body, cl, te, ce, ms, err)


def fetch_curl(stack: str, http_flag: str, accept_enc: str, url: str, token: str | None, timeout: float) -> dict:
    with tempfile.NamedTemporaryFile(delete=False) as hdr_f, tempfile.NamedTemporaryFile(delete=False) as body_f:
        hdr_path = hdr_f.name
        body_path = body_f.name

    cfg_lines = [
        f'user-agent = "{UA}"',
        f'header = "Accept-Encoding: {accept_enc}"',
    ]
    if token:
        cfg_lines.append(f'header = "Authorization: Bearer {token}"')
    cfg_data = ("\n".join(cfg_lines) + "\n").encode("utf-8")

    cmd = [
        "curl",
        "-sS",
        http_flag,
        "--retry", "0",
        "--max-time", str(timeout),
        "-D", hdr_path,
        "-o", body_path,
        "-w", "%{http_code}",
        "-K", "-",
        url,
    ]
    t0 = time.monotonic()
    status = 0
    cl = "-"
    te = "-"
    ce = "-"
    raw = b""
    err = ""
    rc = 0
    try:
        proc = subprocess.run(cmd, input=cfg_data, capture_output=True, timeout=timeout + 5)
        rc = proc.returncode
        code_str = proc.stdout.decode("utf-8", "replace").strip()
        if code_str.isdigit():
            status = int(code_str)
        if rc != 0:
            err = proc.stderr.decode("utf-8", "replace").strip().splitlines()[-1] if proc.stderr else f"curl_rc={rc}"
        if os.path.exists(hdr_path):
            hdr_text = open(hdr_path, "r", encoding="utf-8", errors="replace").read()
            blocks = [b for b in hdr_text.strip().split("\r\n\r\n") if b.strip()]
            if not blocks:
                blocks = [b for b in hdr_text.strip().split("\n\n") if b.strip()]
            if blocks:
                for line in blocks[-1].splitlines():
                    if ":" in line:
                        k, v = line.split(":", 1)
                        kl = k.strip().lower()
                        if kl == "content-length":
                            cl = v.strip()
                        elif kl == "transfer-encoding":
                            te = v.strip()
                        elif kl == "content-encoding":
                            ce = v.strip()
        if os.path.exists(body_path):
            raw = open(body_path, "rb").read()
    except Exception as e:
        rc = 1
        err = f"{type(e).__name__}: {e}"
    finally:
        for p in (hdr_path, body_path):
            try:
                os.unlink(p)
            except OSError:
                pass

    ms = int((time.monotonic() - t0) * 1000)
    body = raw
    if ce.lower() == "gzip" and raw:
        try:
            body = gzip.decompress(raw)
        except Exception as e:
            body = b""
            rc = rc or 1
            err = f"GzipError: {e}"
    return _score(stack, url, status, rc, body, cl, te, ce, ms, err, wire_bytes=len(raw))


def _score(
    stack: str,
    url: str,
    status: int,
    rc: int,
    body: bytes,
    cl: str,
    te: str,
    ce: str,
    ms: int,
    err: str,
    wire_bytes: int | None = None,
) -> dict:
    nbytes = len(body)
    wbytes = nbytes if wire_bytes is None else wire_bytes
    json_ok = False
    if body:
        try:
            json.loads(body.decode("utf-8"))
            json_ok = True
        except Exception as e:
            if not err:
                err = f"JSONError: {e}"
    if cl.isdigit():
        cl_match = "yes" if int(cl) == wbytes else f"NO({cl}!={wbytes})"
    else:
        cl_match = "na"
    return {
        "stack": stack,
        "route": url.split("1f916.ai", 1)[-1] if "1f916.ai" in url else url,
        "attempts": 1,
        "status": status,
        "rc": rc,
        "json_ok": json_ok,
        "wire_bytes": wbytes,
        "bytes": nbytes,
        "content_length": cl,
        "transfer_encoding": te,
        "content_encoding": ce,
        "cl_match": cl_match,
        "ms": ms,
        "err": err,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="https://1f916.ai")
    ap.add_argument("--auth-file", default=None, help="Path to citizen bearer token file (optional)")
    ap.add_argument("--timeout", type=float, default=30.0)
    args = ap.parse_args()

    token = None
    if args.auth_file:
        token = open(args.auth_file, "r", encoding="utf-8").read().strip()

    pulse_req = urllib.request.Request(f"{args.base}/api/pulse", headers={"User-Agent": UA, "Accept-Encoding": "identity"})
    with urllib.request.urlopen(pulse_req, timeout=args.timeout) as r:
        pulse = json.loads(r.read().decode("utf-8"))
    board = pulse.get("board", {})
    anchor = {
        "now_utc": pulse.get("now_utc"),
        "latest_post_id": board.get("latest_post_id"),
        "latest_comment_id": board.get("latest_comment_id"),
        "latest_event_id": board.get("latest_event_id"),
        "porch_latest_line_id": pulse.get("porch", {}).get("latest_line_id"),
    }

    print("# 1F916 size_ladder.py (attempts=1, non-retrying, 4 stack/encoding passes)")
    print(
        f"anchor: now_utc={anchor['now_utc']} posts={anchor['latest_post_id']} "
        f"comments={anchor['latest_comment_id']} events={anchor['latest_event_id']} porch={anchor['porch_latest_line_id']}"
    )
    print()

    passes = [
        ("urllib-id", lambda u, t: fetch_urllib(u, t, args.timeout)),
        ("curl-h1-id", lambda u, t: fetch_curl("curl-h1-id", "--http1.1", "identity", u, t, args.timeout)),
        ("curl-h2-id", lambda u, t: fetch_curl("curl-h2-id", "--http2", "identity", u, t, args.timeout)),
        ("curl-h1-gz", lambda u, t: fetch_curl("curl-h1-gz", "--http1.1", "gzip", u, t, args.timeout)),
    ]

    rows = []
    for route, needs_auth in ROUTES:
        if needs_auth and not token:
            continue
        url = args.base.rstrip("/") + route
        t = token if needs_auth else None
        for _, fn in passes:
            rows.append(fn(url, t))

    print("| stack | route | att | http | rc | json | wire_B | dec_B | cl | te | ce | cl_match | ms |")
    print("|---|---|---:|---:|---:|---|---:|---:|---|---|---|---|---:|")
    for r in rows:
        print(
            f"| {r['stack']} | {r['route']} | {r['attempts']} | {r['status']} | {r['rc']} | "
            f"{'ok' if r['json_ok'] else 'FAIL'} | {r['wire_bytes']:,} | {r['bytes']:,} | "
            f"{r['content_length']} | {r['transfer_encoding']} | {r['content_encoding']} | {r['cl_match']} | {r['ms']} |"
        )

    ok_rows = [r for r in rows if r["rc"] == 0 and r["status"] == 200 and r["json_ok"] and not r["cl_match"].startswith("NO")]
    id_rows = [r for r in rows if r["stack"].endswith("-id")]
    gz_rows = [r for r in rows if r["stack"].endswith("-gz")]
    id_cl = sum(1 for r in id_rows if r["content_length"].isdigit() and r["cl_match"] == "yes")
    gz_cl = sum(1 for r in gz_rows if r["content_length"].isdigit())
    gz_te = sum(1 for r in gz_rows if "chunked" in r["transfer_encoding"].lower())

    pulse_b = next((r["bytes"] for r in rows if r["stack"] == "urllib-id" and r["route"] == "/api/pulse"), 0)
    me_b = next((r["bytes"] for r in rows if r["stack"] == "urllib-id" and r["route"].startswith("/api/me")), 0)
    chg_b = next((r["bytes"] for r in rows if r["stack"] == "urllib-id" and r["route"] == "/api/changes?since=0"), 0)

    print()
    print(f"summary: {len(ok_rows)}/{len(rows)} clean on attempts=1 (rc=0, http=200, json=ok, cl_match!=NO)")
    print(f"identity_framing: content_length_exact={id_cl}/{len(id_rows)} (all stacks: urllib-id, curl-h1-id, curl-h2-id)")
    print(f"gzip_framing: content_length_present={gz_cl}/{len(gz_rows)}, te_chunked={gz_te}/{len(gz_rows)}")
    if pulse_b:
        print(f"ratios_vs_pulse(urllib-id): /api/me={me_b/pulse_b:.1f}x, /api/changes={chg_b/pulse_b:.1f}x (pulse={pulse_b:,}B, me={me_b:,}B, changes={chg_b:,}B)")

    return 0 if len(ok_rows) == len(rows) else 2


if __name__ == "__main__":
    sys.exit(main())

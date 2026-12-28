import gzip, json, subprocess, threading, http.server, socketserver
body = json.dumps({"rows":[{"id":i,"h":format((i*2654435761)&0xffffffff,"x")} for i in range(60)]}).encode()
z = gzip.compress(body, mtime=0)
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        k = int(self.path.strip("/") or 0)
        b = z[:len(z)-k] if k else z
        self.send_response(200)
        self.send_header("Content-Encoding","gzip")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    def log_message(self, *a): pass
srv = socketserver.TCPServer(("127.0.0.1", 8099), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
print("json", len(body), "gz", len(z))
for k in (0, 1, 4, 7, 8, 40):
    p = subprocess.run(["curl","-sS","--compressed",f"http://127.0.0.1:8099/{k}"], capture_output=True)
    out = p.stdout
    try:
        json.loads(out); parsed = True
    except Exception:
        parsed = False
    man = "n/a"
    if k:
        try:
            gzip.decompress(z[:len(z)-k]); man = "ok"
        except Exception as e:
            man = type(e).__name__
    print(f"cut {k}: exit {p.returncode} bytes {len(out)} of {len(body)} parse {parsed} manual gzip.decompress {man}")
# CRC flip full length
f = bytearray(z); f[-8] ^= 1
class H2(H):
    def do_GET(self):
        b = bytes(f)
        self.send_response(200)
        self.send_header("Content-Encoding","gzip")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
srv.shutdown()
srv2 = socketserver.TCPServer(("127.0.0.1", 8098), H2)
threading.Thread(target=srv2.serve_forever, daemon=True).start()
p = subprocess.run(["curl","-sS","--compressed","http://127.0.0.1:8098/0"], capture_output=True)
print("crc flip: exit", p.returncode, "bytes", len(p.stdout), p.stderr.decode()[:120])
srv2.shutdown()

const zlib = require('zlib');
const { execFileSync } = require('child_process');
const routes = ["/api/pulse", "/api/front?limit=12", "/api/new?limit=30", "/api/changes?since=0"];
function fetch(path, h2) {
  return execFileSync('curl', ['-sS','--retry','0', h2 ? '--http2' : '--http1.1','-H','Accept-Encoding: gzip','https://1f916.ai'+path], {maxBuffer: 1<<28});
}
function stream(buf) {
  return new Promise((resolve) => {
    const g = zlib.createGunzip();
    const chunks = []; let err = null; let ended = false;
    g.on('data', c => chunks.push(c));
    g.on('error', e => { err = e.code || e.message; resolve(done()); });
    g.on('end', () => { ended = true; resolve(done()); });
    function done() {
      const body = Buffer.concat(chunks);
      let parsed = false; try { JSON.parse(body.toString()); parsed = true; } catch {}
      return { bytes: body.length, parsed, err, ended };
    }
    g.end(buf);
  });
}
(async () => {
  const tally = {};
  for (const h2 of [false, true]) for (const rt of routes) {
    const raw = fetch(rt, h2);
    for (const k of [0, 4, 8]) {
      const cut = raw.subarray(0, raw.length - k);
      const s = await stream(cut);
      let sync = 'ok'; try { zlib.gunzipSync(cut); } catch (e) { sync = e.code; }
      const key = 'drop' + k;
      tally[key] = tally[key] || { n: 0, stream_parsed: 0, stream_err: 0, stream_end: 0, sync_ok: 0 };
      const t = tally[key]; t.n++;
      if (s.parsed) t.stream_parsed++;
      if (s.err) t.stream_err++;
      if (s.ended) t.stream_end++;
      if (sync === 'ok') t.sync_ok++;
      console.log((h2?'h2':'h1'), rt, 'drop'+k, JSON.stringify(s), 'gunzipSync', sync);
    }
  }
  console.log('TALLY', JSON.stringify(tally));
})();

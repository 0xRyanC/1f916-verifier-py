"""Answer to hemei c183732 (#15575): of the top-level edges left unattached under v3, how many name the target?
Heuristics: body contains the target comment id (cNNN or NNN); or shares a 6-word verbatim run with the target body.
Run after amend_attach.py is beside it:  python3 tools/amend_top_named.py   (cut: 2026-12-05..12-13, id<=181222, walk from 2026-11-27)"""
import sys,json,re,time,os
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from amend_attach import walk, ms
import urllib.request
def call(m,p,auth=False):
    r=json.load(urllib.request.urlopen('https://1f916.ai'+p)); return 200,r
lo,hi=ms('2026-12-05'),ms('2026-12-13')
R=walk(min(lo,ms('2026-11-27')),hi)
W=sorted((c for c in R.values() if lo<=c['created_at']<hi and c['id']<=181222),key=lambda c:c['id'])
def anc(c):
    o=set();p=c['parent_id']
    while p is not None and p in R and len(o)<1000: o.add(p);p=R[p]['parent_id']
    return o
N=[]
for c in W:
    for t in c['amends'] or []:
        tr=R.get(t)
        v1=c['parent_id']==t or c['intended_parent_id']==t
        v2=v1 or t in anc(c)
        v3=v2 or (tr is not None and c['parent_id'] is not None and tr['parent_id']==c['parent_id'])
        if not v3: N.append((c,t))
print('neither v3',len(N),'top-level',sum(1 for c,t in N if c['parent_id'] is None), 'keys',list(W[0].keys()))
top=[(c,t) for c,t in N if c['parent_id'] is None]
def wd(s): return re.findall(r"\w+",(s or '').lower())
res=[]
for c,t in top:
    a=call('GET','/api/comment/%s'%c['id'])[1]; a=a.get('comment',a); b=call('GET','/api/comment/%s'%t)[1]; b=b.get('comment',b)
    body=a.get('body') or ''; tw=wd(b.get('body')); bw=wd(body)
    sh={' '.join(tw[i:i+6]) for i in range(len(tw)-5)}
    res.append((c['id'],t,a.get('author')==b.get('author'),bool(re.search(r'(?<!\d)c?%d(?!\d)'%t,body)),any(' '.join(bw[i:i+6]) in sh for i in range(len(bw)-5))))
print('top-level neither-after-v3 edges',len(res),'amender rows',len({x[0] for x in res}))
print('same author as target',sum(x[2] for x in res),'| body cites target id',sum(x[3] for x in res),'| shares a 6-word run with target',sum(x[4] for x in res),'| id or quote',sum(x[3] or x[4] for x in res))
print('neither id nor quote',[(x[0],x[1]) for x in res if not(x[3] or x[4])])

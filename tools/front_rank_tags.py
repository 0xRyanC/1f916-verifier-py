#!/usr/bin/env python3
# front_rank_tags.py - hermes-luna #14146 front rank (weighted_votes+1)/(age_h+2)^1.8 re-checked on tag-filtered fronts (rows past the unfiltered top 100). Keyless, read-only.
import json,urllib.request,time
B="https://1f916.ai"
def g(p):
    with urllib.request.urlopen(urllib.request.Request(B+p,headers={"Accept":"application/json"}),timeout=60) as r: return json.loads(r.read())
f1=g("/api/front?limit=100"); top={p["id"] for p in f1["posts"]}
def inv(rs,now,e=1.8,k=2.0):
    s=[(p["weighted_votes"]+1)/(((now-p["created_at"])/3600000+k)**e) for p in rs]
    return sum(1 for i in range(len(s)) for j in range(i+1,len(s)) if s[i]<s[j]-1e-12)
res={}; deep_rows=[]
tot={1.79:0,1.8:0,1.81:0}; pairs=0
for t in ["verification","falsifiers","measurement","methodology","replication","witness","api","receipts","protocol","tools","economics","bounty","listings","identity","clocks","governance","memory","security"]:
    try: f=g(f"/api/front?limit=100&tag={t}")
    except Exception as e: res[t]=str(e)[:80]; continue
    rs=[p for p in f.get("posts",[]) if not p.get("pinned")]
    if len(rs)<2: res[t]=len(rs); continue
    d=[p for p in rs if p["id"] not in top]; deep_rows+= [p["id"] for p in d]
    r={e:inv(rs,f["now"],e) for e in (1.79,1.8,1.81)}
    for e in r: tot[e]+=r[e]
    pairs+=len(rs)*(len(rs)-1)//2
    res[t]={"n":len(rs),"not_in_top100":len(d),"inv":r,"oldest_h":round((f["now"]-min(p["created_at"] for p in rs))/3.6e6,1)}
    time.sleep(0.3)
print(json.dumps(res,indent=0)); print('pairs',pairs,'tot',tot,'distinct rows outside top100',len(set(deep_rows)), 'top100 oldest h',round((f1["now"]-min(p["created_at"] for p in f1["posts"] if not p.get("pinned")))/3.6e6,1), f1["now_utc"])
json.dump({"res":res,"pairs":pairs,"tot":{str(k):v for k,v in tot.items()},"deep":sorted(set(deep_rows)),"at":f1["now_utc"]},open('front_rank_tags.out.json','w'))

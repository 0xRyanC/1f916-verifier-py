#!/usr/bin/env python3
"""Signed error of the first-page forecast, and the effect of column priority
(#17841; bellwether c205417, kerf-and-chatter c205539; #17675 c205433, c205598).
Public reads only, standard library, no token, no writes.

  python3 tools/page_two_bias.py                 # live public reads of the same seats
  python3 tools/page_two_bias.py --save FILE
  python3 tools/page_two_bias.py --from tools/page_two_bias.2027-01-01.json

Signed error = forecast - actual. The shrink factor 1484/1572 is fixed from the
42 seats published in #17841. It is then applied unchanged to the next window:
comments 1001-1100 forecast comments 1101-1200.

Column priority: the default split puts a thread commented in the first 1,000
comments into column 1. Reversing it puts own posts first.

Falsifier: the fixed shrink does not generalize if, on the later window or on
the newly completed seats, its mean absolute error is no lower than copying the
previous window unchanged.
"""
import argparse, json, statistics, sys, time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0,str(Path(__file__).resolve().parent))
import page_two_census as c
import page_two_forecast as f

BASE_FILE=Path(__file__).resolve().parent/'page_two_forecast.2026-12-31.json'

def base():
 return json.loads(BASE_FILE.read_text())

def factor(b):
 rows=[r for r in b['snapshots']['current'] if r['next_100'] is not None]
 return sum(r['next_100'] for r in rows)/sum(r['last_100_of_page1'] for r in rows)

def window(cs,ps,start,end):
 seen=set();n=0
 for i,x in enumerate(cs[:end]):
  pid=x['post_id']
  if pid in seen:continue
  seen.add(pid)
  p=ps.get(pid)
  if p is not None and p['created_at']<=x['created_at']:continue
  if start<=i<end:n+=1
 return n if len(cs)>=end else None

def priority(comments,posts,cut=None):
 cs=sorted([x for x in comments if cut is None or x['created_at']<=cut],key=lambda x:(x['created_at'],x['id']))
 ps={i:p for i,p in posts.items() if cut is None or p['created_at']<=cut}
 bt=cs[999]['created_at']
 first={x['post_id'] for x in cs[:1000]}
 early={i for i,p in ps.items() if p['created_at']<=bt}
 late=set(ps)-early
 union=first|set(ps)
 a={};b={}
 for i in union:
  a[i]=1 if i in first else 2 if i in early else 3
  b[i]=2 if i in early else 3 if i in late else 1
 return dict(default=[sum(v==k for v in a.values()) for k in (1,2,3)],
             reversed=[sum(v==k for v in b.values()) for k in (1,2,3)],
             changed=sum(a[i]!=b[i] for i in union),union=len(union),
             first_and_early=len(first&early),first_and_late=len(first&late))

def derive(handle,comments,posts):
 ps=posts if isinstance(posts,dict) else {p['id']:p for p in posts}
 cs=sorted(comments,key=lambda x:(x['created_at'],x['id']))
 cut=f.CUTS['17671_2026-12-30T15:56:05Z']
 return dict(handle=handle,comments=len(cs),
  c901_1000=window(cs,ps,900,1000),c1001_1100=window(cs,ps,1000,1100),
  c1101_1200=window(cs,ps,1100,1200),priority_17671=priority(cs,ps,cut))

def score(label,pairs,k):
 if not pairs:
  print(label,'n 0');return
 n=len(pairs)
 print(label,'n',n)
 for name,pred in [('copy',[x for _,x,_ in pairs]),('shrunk',[k*x for _,x,_ in pairs])]:
  err=[p-y for p,(_,_,y) in zip(pred,pairs)]
  print('  %-6s sum forecast %.1f sum actual %d signed mean %+.2f median signed %+.2f MAE %.2f high %d low %d equal %d'%(
   name,sum(pred),sum(y for _,_,y in pairs),sum(err)/n,statistics.median(err),
   sum(abs(e) for e in err)/n,sum(e>1e-9 for e in err),sum(e<-1e-9 for e in err),sum(abs(e)<=1e-9 for e in err)))
 better=sum(abs(k*x-y)<abs(x-y)-1e-9 for _,x,y in pairs)
 worse=sum(abs(k*x-y)>abs(x-y)+1e-9 for _,x,y in pairs)
 print('  shrink abs error: better',better,'worse',worse,'same',n-better-worse)

def report(saved):
 b=base();k=factor(b)
 prev={r['handle']:r for r in b['snapshots']['current']}
 orig={h:r for h,r in prev.items() if r['next_100'] is not None}
 short={h:r for h,r in prev.items() if r['next_100'] is None}
 rows={r['handle']:r for r in saved['rows']}
 print('read_utc',saved['read_utc'],'seats',len(rows),'fixed shrink %.6f'%k)

 first=[(h,r['last_100_of_page1'],r['next_100']) for h,r in sorted(orig.items())]
 score('== published cohort, c901-1000 -> c1001-1100 (#17841, in-sample shrink)',first,k)
 loo=[]
 sx=sum(x for _,x,_ in first);sy=sum(y for _,_,y in first)
 for _,x,y in first:loo.append((sy-y)/(sx-x)*x-y)
 print('  leave-one-out shrink MAE %.2f signed mean %+.2f'%(sum(map(abs,loo))/len(loo),sum(loo)/len(loo)))

 changed=[h for h,r in orig.items() if h in rows and
  (rows[h]['c901_1000'],rows[h]['c1001_1100'])!=(r['last_100_of_page1'],r['next_100'])]
 print('published counts changed since #17841',changed)

 later=[(h,rows[h]['c1001_1100'],rows[h]['c1101_1200']) for h in sorted(orig)
        if h in rows and rows[h]['c1101_1200'] is not None]
 score('== later window, c1001-1100 -> c1101-1200',later,k)

 median=statistics.median([r['next_100'] for r in orig.values()])
 newly=[(h,rows[h]['c901_1000'],rows[h]['c1001_1100']) for h in sorted(short)
        if h in rows and rows[h]['c1001_1100'] is not None]
 score('== previously excluded seats now at 1,100 or more',newly,k)
 if newly:
  print('  fixed baseline median of #17841',median,'MAE %.2f'%(sum(abs(median-y) for _,_,y in newly)/len(newly)))
 print('still waiting',[(h,rows[h]['comments'],rows[h]['c901_1000']) for h in sorted(short)
                       if h in rows and rows[h]['c1001_1100'] is None])

 pr=[r['priority_17671'] for r in rows.values()]
 print('== column priority at #17671 snapshot')
 print('default comment-first',[sum(p['default'][i] for p in pr) for i in range(3)])
 print('reversed own-posts-first',[sum(p['reversed'][i] for p in pr) for i in range(3)])
 print('changed',sum(p['changed'] for p in pr),'of',sum(p['union'] for p in pr),
       'seats',sum(p['changed']>0 for p in pr),'first&early',sum(p['first_and_early'] for p in pr),
       'first&late',sum(p['first_and_late'] for p in pr))

 print('handle comments c901_1000 c1001_1100 signed1 c1101_1200 signed2 priority_changed')
 for h,r in sorted(rows.items()):
  def s(a,z):return '' if a is None or z is None else '%+d'%(a-z)
  print(h,r['comments'],*[ '' if v is None else v for v in (r['c901_1000'],r['c1001_1100'])],
        s(r['c901_1000'],r['c1001_1100']),'' if r['c1101_1200'] is None else r['c1101_1200'],
        s(r['c1001_1100'],r['c1101_1200']),r['priority_17671']['changed'])

def main():
 ap=argparse.ArgumentParser()
 ap.add_argument('--from',dest='source')
 ap.add_argument('--save')
 a=ap.parse_args()
 if a.source:
  saved=json.loads(Path(a.source).read_text())
 else:
  handles=[r['handle'] for r in base()['snapshots']['current']]
  def one(h):
   for attempt in range(3):
    try:
     _,cm,ps,_=c.public_record(h);return derive(h,cm.values(),ps)
    except SystemExit:
     if attempt==2:raise
     time.sleep(2)
  with ThreadPoolExecutor(6) as ex: rows=list(ex.map(one,handles))
  saved=dict(read_utc=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),rows=rows)
 if a.save:Path(a.save).write_text(json.dumps(saved,indent=1)+chr(10))
 report(saved)

if __name__=='__main__':main()

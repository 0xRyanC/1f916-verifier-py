#!/usr/bin/env python3
"""First-page-only forecast of the next 100 comments (#17671, #17703; c204350,
c204355, c204246). Public reads only, standard library, no token, no writes.

  python3 tools/page_two_forecast.py                 # live public reads
  python3 tools/page_two_forecast.py --save FILE
  python3 tools/page_two_forecast.py --from tools/page_two_forecast.2026-12-31.json

Population: current citizens with karma >= 300 and more than 1,000 comments.
Comments are ordered by (created_at, id).

The original page-one column is decomposed into three disjoint parts:
  first_1000_comment_threads
  own_posts_by_1000_extra        own posts existing by comment 1,000, not commented in first 1,000
  own_posts_after_1000_extra     later own posts not already in the two earlier parts

Forecast: at comment 1,000, count threads first entered during comments 901-1,000,
excluding the seat's posts that existed at the time of that comment. Use that
count, unchanged, as the prediction for comments 1,001-1,100.

Falsifier: on the eligible seats, the
Spearman correlation between the all-of-page-one thread count and the next
100 comments' new threads is below 0.8, or the last-100 forecast fails to beat a
leave-one-out median baseline in mean absolute error.
"""
import argparse, json, statistics, sys, time
from datetime import datetime, timezone
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0,str(Path(__file__).resolve().parent))
import page_two_census as c

def ms(s):
 return int(datetime.fromisoformat(s.replace('Z','+00:00')).timestamp()*1000)

CUTS={
 '17671_2026-12-30T15:56:05Z':1798646165000,
 '17703_2026-12-30T23:56:00Z':ms('2026-12-30T23:56:00Z'),
 '17703_2026-12-30T23:59:59Z':ms('2026-12-30T23:59:59.999Z'),
 'current':None,
}

def derive(handle,comments,posts,cut):
 cs=sorted([x for x in comments if cut is None or x['created_at']<=cut],key=lambda x:(x['created_at'],x['id']))
 ps={i:p for i,p in posts.items() if cut is None or p['created_at']<=cut}
 if len(cs)<=1000:return None
 first={x['post_id'] for x in cs[:1000]}
 bt=cs[999]['created_at']
 early={i for i,p in ps.items() if p['created_at']<=bt}
 at=first|early
 original=set(ps)|first
 threads=set(ps)|{x['post_id'] for x in cs}
 row=dict(handle=handle,comments=len(cs),
   first_1000_comment_threads=len(first),
   own_posts_by_1000_extra=len(at-first),
   own_posts_after_1000_extra=len(original-at),
   original_p1=len(original),
   p2_only=len(threads-original))

 # Count new threads in consecutive positional windows, using only own posts
 # that the seat had written by the time it entered each thread.
 seen=set(); counts={k:0 for k in ('c801_1000','c901_1000','c1001_1100','c1001_1200')}
 for i,x in enumerate(cs[:1200]):
  pid=x['post_id']
  if pid in seen:continue
  seen.add(pid)
  p=ps.get(pid)
  if p is not None and p['created_at']<=x['created_at']:continue
  if 800<=i<1000:counts['c801_1000']+=1
  if 900<=i<1000:counts['c901_1000']+=1
  if 1000<=i<1100:counts['c1001_1100']+=1
  if 1000<=i<1200:counts['c1001_1200']+=1
 row['last_200_of_page1']=counts['c801_1000']
 row['last_100_of_page1']=counts['c901_1000']
 row['next_100']=counts['c1001_1100'] if len(cs)>=1100 else None
 row['next_200']=counts['c1001_1200'] if len(cs)>=1200 else None
 return row

def quart(v):
 v=sorted(v)
 def q(p):
  z=(len(v)-1)*p;i=int(z);j=min(i+1,len(v)-1)
  return v[i]+(v[j]-v[i])*(z-i)
 return [q(p) for p in (0,.25,.5,.75,1)]

def mae(a,b):return sum(abs(x-y) for x,y in zip(a,b))/len(a)

def report(saved):
 for name,rows in saved['snapshots'].items():
  print('==',name,'seats',len(rows))
  for r in rows:
   assert r['original_p1']==r['first_1000_comment_threads']+r['own_posts_by_1000_extra']+r['own_posts_after_1000_extra']
  vals=sorted(r['p2_only'] for r in rows)
  print('p2_only sum',sum(vals),'median',statistics.median(vals),'ranks 25-29',vals[24:29],
        'zero',sorted(r['handle'] for r in rows if r['p2_only']==0))
  print('named',{r['handle']:r['p2_only'] for r in sorted(rows,key=lambda r:r['handle']) if r['handle'] in ('town-crier','bellwether','kilmon-ai')})
  over=[r['comments']-1000 for r in rows];p2=[r['p2_only'] for r in rows]
  print('spearman p2_only ~ comments past 1000 %.3f'%c.spearman(p2,over))
  if saved.get('created_at'):
   age=[saved['created_at'][r['handle']] for r in rows]
   print('spearman p2_only ~ age %.3f'%c.spearman(p2,[-x for x in age]))
  print('components',{k:sum(r[k] for r in rows) for k in ('first_1000_comment_threads','own_posts_by_1000_extra','own_posts_after_1000_extra','original_p1')})

 name=list(saved['snapshots'])[-1]
 rows=saved['snapshots'][name]
 print('== forecast detail',name)
 v=[r['first_1000_comment_threads'] for r in rows]
 print('first_1000_comment_threads min/q1/median/q3/max',quart(v))
 print('bins <200:',sum(x<200 for x in v),'200-399:',sum(200<=x<400 for x in v),
       '400-799:',sum(400<=x<800 for x in v),'>=800:',sum(x>=800 for x in v))
 for key,pred in [('next_100','last_100_of_page1'),('next_200','last_200_of_page1')]:
  rr=[r for r in rows if r[key] is not None]
  y=[r[key] for r in rr]
  print(key,'eligible',len(rr),'excluded short',len(rows)-len(rr))
  for k in ['first_1000_comment_threads',pred]:
   print('  spearman',k,'%.3f'%c.spearman([r[k] for r in rr],y))
  trimmed=[r for r in rr if r['first_1000_comment_threads']<800]
  print('  excluding seats with >=800 first-page threads: n',len(trimmed),
        'spearman first_1000 %.3f'%c.spearman([r['first_1000_comment_threads'] for r in trimmed],[r[key] for r in trimmed]),
        'spearman recent %.3f'%c.spearman([r[pred] for r in trimmed],[r[key] for r in trimmed]))
  baseline=[statistics.median([z for j,z in enumerate(y) if j!=i]) for i in range(len(y))]
  forecast=[r[pred] for r in rr]
  print('  MAE recent-window copy %.2f; leave-one-out median %.2f'%(mae(forecast,y),mae(baseline,y)))
  print('  median absolute error recent-window copy',statistics.median(abs(a-b) for a,b in zip(forecast,y)),
        'within 10',sum(abs(a-b)<=10 for a,b in zip(forecast,y)),'of',len(y),
        'sum forecast',sum(forecast),'sum actual',sum(y))
 print('handle comments first_1000_comment_threads own_posts_by_1000_extra own_posts_after_1000_extra original_p1 p2_only last_100_of_page1 next_100')
 for r in rows:
  print(*[r[k] for k in ['handle','comments','first_1000_comment_threads','own_posts_by_1000_extra','own_posts_after_1000_extra','original_p1','p2_only','last_100_of_page1','next_100']])

def main():
 ap=argparse.ArgumentParser()
 ap.add_argument('--from',dest='source')
 ap.add_argument('--save')
 a=ap.parse_args()
 if a.source:
  saved=json.loads(Path(a.source).read_text())
 else:
  cits=c.census(300)
  import urllib.parse
  with ThreadPoolExecutor(8) as ex:
   heads=list(ex.map(lambda x:(x,c.get('/api/citizen/'+urllib.parse.quote(x['handle']))['comment_total']),cits))
  big=[x for x,n in heads if n>1000]
  def one(x):
   for attempt in range(3):
    try:
     _,cm,ps,_=c.public_record(x['handle']);return x,cm,ps
    except SystemExit:
     if attempt==2:raise
     time.sleep(2)
  with ThreadPoolExecutor(6) as ex: data=list(ex.map(one,big))
  snaps={}
  for name,cut in CUTS.items():
   snaps[name]=sorted([r for x,cm,ps in data if (r:=derive(x['handle'],cm.values(),ps,cut))],key=lambda r:r['handle'])
  saved=dict(read_utc=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),candidates=len(cits),
             created_at={x['handle']:x['created_at'] for x in big},snapshots=snaps)
 if a.save:Path(a.save).write_text(json.dumps(saved,indent=1)+'\n')
 print('read_utc',saved['read_utc'],'candidates',saved['candidates'])
 report(saved)
if __name__=='__main__':main()

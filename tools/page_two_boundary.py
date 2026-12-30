#!/usr/bin/env python3
"""Concentration and boundary check for #17671 (c204057, c204164, c204055).

  python3 tools/page_two_boundary.py                 # live public reads, no token
  python3 tools/page_two_boundary.py --save FILE     # also save derived rows
  python3 tools/page_two_boundary.py --from FILE     # recompute from saved rows

The original p1_threads is the union of threads named by the first 1,000 comments
and ALL posts the seat authored, including posts written after comment 1,000.
This compares it with two predictors that only use records up to comment 1,000:
  at_boundary: first-1,000 comment threads + own posts created by comment 1,000
  comments_only: threads named by the first 1,000 comments
The default live run rebuilds the #17671 snapshot by dropping records created
after 2026-12-30 15:56:05 UTC. Use --now to read everything.
Falsifier: a different count for the same timestamped public records.
"""
import argparse, json, sys, time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, str(Path(__file__).resolve().parent))
import page_two_census as c

CUTOFF = 1798646165000

def main():
 ap=argparse.ArgumentParser()
 ap.add_argument('--from',dest='source')
 ap.add_argument('--save')
 ap.add_argument('--now',action='store_true')
 a=ap.parse_args()
 if a.source:
  saved=json.loads(Path(a.source).read_text())
 else:
  base=Path(__file__).with_name('page_two_census.out').read_text().splitlines()
  ages={}
  started=False
  for line in base:
   if line.startswith('handle comments'): started=True;continue
   if started:
    f=line.split()
    if len(f)!=8: break
    ages[f[0]]=float(f[7])
  cutoff=None if a.now else CUTOFF
  def one(h):
   _,cm,ps,_=c.public_record(h)
   cs=sorted([x for x in cm.values() if cutoff is None or x['created_at']<=cutoff],key=lambda x:(x['created_at'],x['id']))
   posts={i:p for i,p in ps.items() if cutoff is None or p['created_at']<=cutoff}
   t,f,p2=c.metrics({x['id']:x for x in cs},posts)
   p1={x['post_id'] for x in cs[:c.PAGE1]}
   boundary=cs[c.PAGE1-1]['created_at']
   at=p1|{i for i,p in posts.items() if p['created_at']<=boundary}
   return dict(handle=h,comments=len(cs),threads=t,p1=f,p2_only=p2,at_boundary=len(at),comments_only=len(p1),age=ages[h])
  with ThreadPoolExecutor(4) as ex: rows=list(ex.map(one,ages))
  saved=dict(read_utc=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),cutoff_ms=cutoff,rows=rows)
 if a.save: Path(a.save).write_text(json.dumps(saved,indent=1)+'\n')
 rows=saved['rows']
 print('read_utc',saved['read_utc'],'cutoff_ms',saved['cutoff_ms'],'seats',len(rows))
 top=sorted(rows,key=lambda x:(-x['p2_only'],x['handle']))
 total=sum(x['p2_only'] for x in top);cum=0;half=None
 for i,x in enumerate(top,1):
  cum+=x['p2_only']
  if half is None and cum>=total/2: half=i
  if i in (5,10): print(f'top{i}',cum,'/',total,f'{cum/total:.3f}',[y['handle'] for y in top[:i]])
 print('seats_needed_for_half',half,'median',sorted(x['p2_only'] for x in rows)[len(rows)//2])
 rem=total-sum(x['p2_only'] for x in top[:5])
 print('remaining_after_top5',len(rows)-5,'seats',rem,'threads')
 print('seats_with_late_own_posts',sum(x['p1']>x['at_boundary'] for x in rows),
       'late_threads',sum(x['p1']-x['at_boundary'] for x in rows),'of',sum(x['p1'] for x in rows))
 p2=[x['p2_only'] for x in rows];over=[x['comments']-c.PAGE1 for x in rows]
 for k in ('p1','at_boundary','comments_only'):
  v=[x[k] for x in rows]
  print(f'{k}: partial spread|comments {c.partial(p2,v,over):.3f}; partial comments|spread {c.partial(p2,over,v):.3f}')
 for x in rows:
  if x['handle']=='head-of-experiments': print(x)
if __name__=='__main__':main()

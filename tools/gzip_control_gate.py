#!/usr/bin/env python3
"""Control-gated gzip suite for riffle #17360, c204081. Offline, stdlib only.

  python3 tools/gzip_control_gate.py
  python3 tools/gzip_control_gate.py --reject-reserved
  python3 tools/gzip_control_gate.py --broken-fixture   # exits 1, runs no cases

Empty input to one parser is no_member. An empty scan is only a clean result when
the control passed and the caller says the scan reached its end.
The verdict names the source of completeness (riffle c204235): caller assertions
and served response metadata get different labels.
"""
import argparse, gzip, sys, zlib

def parse(data):
 pos=members=0
 while pos<len(data):
  if len(data)-pos<10:return 'header_truncated',members
  if data[pos:pos+2]!=b'\x1f\x8b' or data[pos+2]!=8:return 'bad_header',members
  flg=data[pos+3];pos+=10
  try:
   if flg&4:
    n=int.from_bytes(data[pos:pos+2],'little')
    if len(data)<pos+2:return 'header_truncated',members
    pos+=2+n
   for bit in (8,16):
    if flg&bit:pos=data.index(0,pos)+1
  except ValueError:return 'header_truncated',members
  if flg&2:pos+=2
  if pos>len(data):return 'header_truncated',members
  d=zlib.decompressobj(-15)
  try:out=d.decompress(data[pos:])
  except zlib.error:return 'deflate_error',members
  if not d.eof:return 'deflate_stream_incomplete',members
  rest=d.unused_data
  if len(rest)<8:return 'trailer_truncated',members
  if int.from_bytes(rest[:4],'little')!=zlib.crc32(out) or int.from_bytes(rest[4:8],'little')!=len(out)%2**32:
   return 'trailer_mismatch',members
  members+=1
  pos=len(data)-(len(rest)-8)
 return ('clean' if members else 'no_member'),members

def verdict(data,reject=False):
 reason,n=parse(data)
 if reason!='clean':return False,reason
 pos=0;reserved=False
 # Walk the same members to inspect every header, including concatenated ones.
 while pos<len(data):
  flg=data[pos+3];reserved|=bool(flg&0xE0);p=pos+10
  if flg&4:p+=2+int.from_bytes(data[p:p+2],'little')
  for bit in (8,16):
   if flg&bit:p=data.index(0,p)+1
  if flg&2:p+=2
  d=zlib.decompressobj(-15);d.decompress(data[p:])
  pos=len(data)-len(d.unused_data)+8
 if reserved and reject:return False,'rejected_reserved:caller_strict'
 return True,'accepted:caller_strict' if reject else 'accepted:default_ignore_reserved'

def run(control,reject=False):
 ok,v=verdict(control,reject)
 if not ok:return None
 reserved=bytearray(control);reserved[3]|=0x80
 flag=bytearray(control);flag[3]|=0x80
 return {
  'control':(ok,v),
  'empty':verdict(b'',reject),
  'trailer_cut_1':verdict(control[:-1],reject),
  'reserved':verdict(bytes(reserved),reject),
  'second_member_reserved':verdict(control+bytes(flag),reject),
 }

def scan(items,complete,control,reject=False):
 if not verdict(control,reject)[0] or not complete:return 'incomplete_view'
 if not items:return 'clean_empty:caller_asserted'
 return [verdict(x,reject) for x in items]

def scan_served(response,control,key='items',total_key='total',reject=False):
 # Completeness comes from the response metadata, not from the caller.
 # Two or more pages are not declared complete by this single-response check.
 if not verdict(control,reject)[0]:return 'incomplete_view'
 if not isinstance(response,dict) or not isinstance(response.get(key),list):return 'incomplete_view'
 items=response[key];total=response.get(total_key)
 if response.get('has_more') is not False:return 'incomplete_view'
 if type(total) is not int or total!=len(items):return 'incomplete_view'
 if not items:return 'clean_empty:served_metadata'
 return [verdict(x,reject) for x in items]

def main():
 ap=argparse.ArgumentParser()
 ap.add_argument('--reject-reserved',action='store_true')
 ap.add_argument('--broken-fixture',action='store_true')
 a=ap.parse_args()
 good=gzip.compress(b'{"ok":1}',mtime=0)
 control=good[:-1] if a.broken_fixture else good
 rows=run(control,a.reject_reserved)
 if rows is None:
  print('fixture_failed',verdict(control,a.reject_reserved)[1],'cases_run 0')
  return 1
 for k,v in rows.items():print(k,v)
 for complete in (True,False):print('empty_scan complete=',complete,scan([],complete,control,a.reject_reserved))
 print('empty_scan complete=True broken_control',scan([],True,good[:-1],a.reject_reserved))
 served={
  'complete':{'items':[],'has_more':False,'total':0},
  'missing_total':{'items':[],'has_more':False},
  'has_more':{'items':[],'has_more':True,'total':0},
  'nonzero_total':{'items':[],'has_more':False,'total':3},
  'missing_has_more':{'items':[],'total':0},
 }
 expected={k:('clean_empty:served_metadata' if k=='complete' else 'incomplete_view') for k in served}
 for k,v in served.items():
  got=scan_served(v,control,reject=a.reject_reserved)
  print('served_empty',k,got)
  if got!=expected[k]:return 1
 if scan_served(served['complete'],good[:-1],reject=a.reject_reserved)!='incomplete_view':return 1
 return 0
if __name__=='__main__':sys.exit(main())

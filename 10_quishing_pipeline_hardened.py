#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Security-hardened proof-of-concept Quishing pipeline.

This remains a research prototype. Network isolation/proxy enforcement is still
recommended because application-layer DNS checks cannot completely eliminate
DNS-rebinding races.
"""
from __future__ import annotations
import argparse, ipaddress, json, socket, time
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit
import cv2, numpy as np, requests, torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer

REDIRECT_CODES={301,302,303,307,308}

def normalize_url(text:str)->str:
 text=str(text).strip()
 if text.startswith('//'): return 'http:'+text
 if not text.lower().startswith(('http://','https://')): return 'http://'+text
 return text

def resolve_public_ips(url:str)->list[str]:
 p=urlsplit(url); host=p.hostname
 if p.scheme not in {'http','https'} or not host: raise ValueError('Only valid HTTP(S) URLs are allowed')
 infos=socket.getaddrinfo(host,p.port or (443 if p.scheme=='https' else 80),type=socket.SOCK_STREAM)
 ips=sorted({x[4][0] for x in infos})
 if not ips: raise ValueError('Hostname did not resolve')
 for s in ips:
  ip=ipaddress.ip_address(s)
  if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
   raise ValueError(f'Blocked non-public destination: {s}')
 return ips

class Pipeline:
 def __init__(self,model_path:Path,max_len=128,device=None,timeout=5,max_redirects=8):
  self.path=Path(model_path); self.max_len=max_len; self.timeout=timeout; self.max_redirects=max_redirects; self.device=torch.device(device or ('cuda' if torch.cuda.is_available() else 'cpu'))
  self.tok=AutoTokenizer.from_pretrained(self.path); self.model=AutoModelForSequenceClassification.from_pretrained(self.path).to(self.device).eval(); self.qr=cv2.QRCodeDetector()
 def decode(self,image:Path):
  img=cv2.imread(str(image));
  if img is None: raise ValueError(f'Cannot read image: {image}')
  text,_,_=self.qr.detectAndDecode(img)
  if not text: raise ValueError('No decodable QR code found')
  return normalize_url(text)
 def expand(self,url:str)->dict[str,Any]:
  current=normalize_url(url); chain=[]; sess=requests.Session(); sess.headers.update({'User-Agent':'QuishingResearchScanner/1.0','Accept':'*/*'}); sess.cookies.clear()
  started=time.perf_counter()
  for hop in range(self.max_redirects+1):
   ips=resolve_public_ips(current)
   method='HEAD'
   r=sess.request(method,current,allow_redirects=False,timeout=(self.timeout,self.timeout),stream=True)
   if r.status_code in {403,405} or r.status_code>=500:
    r.close(); method='GET'; r=sess.request(method,current,allow_redirects=False,timeout=(self.timeout,self.timeout),stream=True,headers={'Range':'bytes=0-4095'})
   entry={'hop':hop,'url':current,'resolved_ips':ips,'method':method,'status_code':r.status_code}; chain.append(entry)
   if r.status_code not in REDIRECT_CODES:
    final=r.url; r.close(); return {'final_url':final,'redirect_chain':chain,'redirect_count':hop,'elapsed_sec':time.perf_counter()-started,'note':'JavaScript and meta-refresh redirects are not followed'}
   loc=r.headers.get('Location'); r.close()
   if not loc: raise ValueError('Redirect response without Location header')
   current=urljoin(current,loc)
  raise ValueError(f'Redirect limit exceeded ({self.max_redirects})')
 def predict(self,url:str):
  inp=self.tok(normalize_url(url),padding='max_length',truncation=True,max_length=self.max_len,return_tensors='pt'); inp={k:v.to(self.device) for k,v in inp.items()}
  t=time.perf_counter()
  with torch.no_grad(): prob=torch.softmax(self.model(**inp).logits,dim=1).cpu().numpy()[0]
  pred=int(np.argmax(prob)); return {'label_id':pred,'label':'PHISHING' if pred==1 else 'BENIGN','prob_benign':float(prob[0]),'prob_phishing':float(prob[1]),'single_sample_model_ms':1000*(time.perf_counter()-t)}
 def inspect_url(self,url):
  exp=self.expand(url); return {'raw_url':url,'expansion':exp,'prediction':self.predict(exp['final_url'])}
 def inspect_image(self,image):
  raw=self.decode(image); out=self.inspect_url(raw); out['image']=str(image); return out

def main():
 p=argparse.ArgumentParser(); p.add_argument('--model-path',type=Path,required=True); g=p.add_mutually_exclusive_group(required=True); g.add_argument('--url'); g.add_argument('--image',type=Path); p.add_argument('--device',choices=['cpu','cuda']); p.add_argument('--output',type=Path); a=p.parse_args()
 pipe=Pipeline(a.model_path,device=a.device); result=pipe.inspect_url(a.url) if a.url else pipe.inspect_image(a.image); text=json.dumps(result,indent=2,ensure_ascii=False); print(text)
 if a.output: a.output.write_text(text,encoding='utf-8')
if __name__=='__main__': main()

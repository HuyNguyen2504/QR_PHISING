#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Fair inference benchmark with warm-up, repeated runs and preprocessing included."""
from __future__ import annotations
import argparse, json, statistics, time
from pathlib import Path
import joblib, pandas as pd

def percentile(xs,p):
 xs=sorted(xs); i=min(len(xs)-1,max(0,int(round((len(xs)-1)*p)))); return xs[i]
def bench_sklearn(model_path,urls,warmup,repeats):
 pipe=joblib.load(model_path)
 for u in urls[:warmup]: pipe.predict([u])
 times=[]
 for u in urls[:repeats]:
  t=time.perf_counter(); pipe.predict([u]); times.append(1000*(time.perf_counter()-t))
 return times
def bench_hf(model_path,urls,device,warmup,repeats,max_len):
 import torch
 from transformers import AutoTokenizer, AutoModelForSequenceClassification
 dev=torch.device(device); tok=AutoTokenizer.from_pretrained(model_path); model=AutoModelForSequenceClassification.from_pretrained(model_path).to(dev).eval()
 def once(u):
  inp=tok(u,truncation=True,padding='max_length',max_length=max_len,return_tensors='pt'); inp={k:v.to(dev) for k,v in inp.items()}
  with torch.no_grad(): model(**inp)
  if dev.type=='cuda': torch.cuda.synchronize()
 for u in urls[:warmup]: once(u)
 times=[]
 for u in urls[:repeats]:
  t=time.perf_counter(); once(u); times.append(1000*(time.perf_counter()-t))
 return times
def main():
 p=argparse.ArgumentParser(); p.add_argument('--kind',choices=['sklearn','hf'],required=True); p.add_argument('--model',type=Path,required=True); p.add_argument('--test',type=Path,required=True); p.add_argument('--device',default='cpu'); p.add_argument('--warmup',type=int,default=50); p.add_argument('--repeats',type=int,default=1000); p.add_argument('--max-len',type=int,default=128); p.add_argument('--output',type=Path,required=True); a=p.parse_args()
 urls=pd.read_csv(a.test).url.astype(str).tolist(); times=bench_sklearn(a.model,urls,a.warmup,a.repeats) if a.kind=='sklearn' else bench_hf(a.model,urls,a.device,a.warmup,a.repeats,a.max_len)
 out={'kind':a.kind,'model':str(a.model),'device':a.device,'warmup':a.warmup,'repeats':len(times),'mean_ms':statistics.mean(times),'median_ms':statistics.median(times),'p95_ms':percentile(times,.95),'p99_ms':percentile(times,.99),'min_ms':min(times),'max_ms':max(times),'includes_preprocessing':True,'batch_size':1}
 a.output.parent.mkdir(parents=True,exist_ok=True); a.output.write_text(json.dumps(out,indent=2),encoding='utf-8'); print(json.dumps(out,indent=2))
if __name__=='__main__': main()

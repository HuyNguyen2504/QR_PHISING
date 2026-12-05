#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Aggregate real CSV outputs only; never use hard-coded metrics."""
from __future__ import annotations
import argparse
from pathlib import Path
import pandas as pd
import matplotlib.pyplot as plt


def parse():
 p=argparse.ArgumentParser(); p.add_argument('--results-dir',type=Path,required=True); p.add_argument('--figures-dir',type=Path,required=True); return p.parse_args()

def main():
 a=parse(); a.figures_dir.mkdir(parents=True,exist_ok=True)
 frames=[]
 b=a.results_dir/'baseline_multiseed_results.csv'
 if b.exists(): frames.append(pd.read_csv(b))
 for f in sorted(a.results_dir.glob('*_seed_*_results.csv')):
  if f.name.startswith('predictions_'): continue
  d=pd.read_csv(f)
  needed={'seed','model','accuracy','precision','recall','f1_score','roc_auc'}
  if needed.issubset(d.columns): frames.append(d)
 if not frames: raise FileNotFoundError('No compatible result CSVs found')
 allr=pd.concat(frames,ignore_index=True,sort=False)
 allr=allr.drop_duplicates(subset=['seed','model'],keep='last')
 allr.to_csv(a.results_dir/'all_model_seed_results.csv',index=False)
 metrics=['accuracy','precision','recall','f1_score','roc_auc']
 agg=allr.groupby('model')[metrics].agg(['mean','std','count']).reset_index()
 agg.columns=['model']+[f'{x}_{y}' for x,y in agg.columns.tolist()[1:]]
 agg=agg.sort_values('f1_score_mean',ascending=False); agg.to_csv(a.results_dir/'all_model_multiseed_summary.csv',index=False)
 # Honest figure: mean F1 with SD; for one run SD is plotted as zero and count is shown.
 y=agg.f1_score_mean.to_numpy(); e=agg.f1_score_std.fillna(0).to_numpy()
 fig,ax=plt.subplots(figsize=(8,5)); ax.bar(agg.model,y,yerr=e,capsize=4); ax.set_ylabel('F1-score (mean ± SD)'); ax.set_xlabel('Model'); ax.set_title('Registered-domain evaluation across available seeds'); ax.set_ylim(max(0,float((y-e).min())-.04),min(1.0,float((y+e).max())+.03)); ax.tick_params(axis='x',rotation=25)
 for i,r in agg.reset_index(drop=True).iterrows(): ax.text(i,r.f1_score_mean+.006,f"n={int(r.f1_score_count)}",ha='center',fontsize=9)
 fig.tight_layout(); fig.savefig(a.figures_dir/'f1_multiseed_mean_sd.png',dpi=300); plt.close(fig)
 print(agg.to_string(index=False))
if __name__=='__main__': main()

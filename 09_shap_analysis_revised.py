#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Stratified exact linear-SHAP audit for TF-IDF Logistic Regression.

For a linear model under the independent-feature background assumption,
SHAP_j(x) = coef_j * (x_j - E_background[x_j]).
This avoids opaque sampling and is exact for the stated masker assumption.
"""
from __future__ import annotations
import argparse
from pathlib import Path
import joblib, numpy as np, pandas as pd, matplotlib.pyplot as plt

def parse():
 p=argparse.ArgumentParser(); p.add_argument('--model',type=Path,required=True); p.add_argument('--train',type=Path,required=True); p.add_argument('--test',type=Path,required=True); p.add_argument('--out-dir',type=Path,required=True); p.add_argument('--seed',type=int,default=42); p.add_argument('--background-per-class',type=int,default=250); p.add_argument('--explain-per-class',type=int,default=200); return p.parse_args()
def strat(df,n,seed):
 return pd.concat([g.sample(n=min(n,len(g)),random_state=seed+int(label)) for label,g in df.groupby('label')]).sample(frac=1,random_state=seed).reset_index(drop=True)
def main():
 a=parse(); a.out_dir.mkdir(parents=True,exist_ok=True); pipe=joblib.load(a.model); vec=pipe.named_steps['tfidf']; clf=pipe.named_steps['clf']
 train=pd.read_csv(a.train); test=pd.read_csv(a.test); bg=strat(train,a.background_per_class,a.seed); ex=strat(test,a.explain_per_class,a.seed+100)
 Xbg=vec.transform(bg.url.astype(str)); Xex=vec.transform(ex.url.astype(str)); names=vec.get_feature_names_out(); coef=np.asarray(clf.coef_).ravel().astype(np.float32)
 background_mean=np.asarray(Xbg.mean(axis=0)).ravel().astype(np.float32)
 dense=Xex.toarray().astype(np.float32,copy=False)
 shap_values=(dense-background_mean)*coef
 mean_abs=np.abs(shap_values).mean(axis=0); mean_signed=shap_values.mean(axis=0); order=np.argsort(mean_abs)[::-1][:50]
 table=pd.DataFrame({'feature':names[order],'mean_abs_shap':mean_abs[order],'mean_signed_shap':mean_signed[order],'classifier_coefficient':coef[order],'background_mean_tfidf':background_mean[order]})
 table.to_csv(a.out_dir/'shap_feature_audit.csv',index=False); ex.to_csv(a.out_dir/'shap_explained_samples.csv',index=False); bg.to_csv(a.out_dir/'shap_background_samples.csv',index=False)
 top=table.head(20).iloc[::-1]
 fig,ax=plt.subplots(figsize=(8,7)); ax.barh(top.feature,top.mean_abs_shap); ax.set_xlabel('Mean |SHAP value| (linear log-odds scale)'); ax.set_title('Stratified linear-SHAP audit'); fig.tight_layout(); fig.savefig(a.out_dir/'shap_mean_absolute_bar.png',dpi=300,bbox_inches='tight'); plt.close(fig)
 print(table.head(20).to_string(index=False))
if __name__=='__main__': main()

#!/usr/bin/env python3
from pathlib import Path
import argparse, json
import pandas as pd
from sklearn.model_selection import train_test_split

def main():
 p=argparse.ArgumentParser(); p.add_argument('--input',type=Path,required=True); p.add_argument('--out-dir',type=Path,required=True); p.add_argument('--seeds',default='42,43,44,45,46'); a=p.parse_args(); a.out_dir.mkdir(parents=True,exist_ok=True)
 df=pd.read_csv(a.input)
 rows=[]
 for seed in [int(x) for x in a.seeds.split(',')]:
  train,temp=train_test_split(df,test_size=.30,stratify=df.label,random_state=seed); val,test=train_test_split(temp,test_size=.5,stratify=temp.label,random_state=seed)
  sd=a.out_dir/f'seed_{seed}'; sd.mkdir(exist_ok=True)
  for n,d in [('train',train),('val',val),('test',test)]: d.reset_index(drop=True).to_csv(sd/f'{n}.csv',index=False)
  rows.append({'seed':seed,'train_samples':len(train),'val_samples':len(val),'test_samples':len(test),'test_phishing_ratio':float(test.label.mean())})
 pd.DataFrame(rows).to_csv(a.out_dir/'multi_seed_split_summary.csv',index=False)
if __name__=='__main__': main()

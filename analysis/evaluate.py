"""Evaluation: case-level pairwise agreement, accuracy, invalids, tool-set Jaccard."""
import json, argparse, math, pathlib
from collections import Counter
from itertools import combinations
from math import comb
import pandas as pd
import numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

def agreement(labels):
    if len(labels)<2:return float('nan')
    count=Counter(labels)
    return sum(comb(v,2) for v in count.values() if v>1)/comb(len(labels),2)

def tool_agreement(sequences):
    pairs=list(combinations([set(s) for s in sequences],2))
    if not pairs:return float('nan')
    return np.mean([len(a&b)/len(a|b) if (a|b) else 1 for a,b in pairs])

def evaluate(path,out_dir):
    records=[json.loads(x) for x in pathlib.Path(path).read_text().splitlines() if x.strip()]
    if not records:raise ValueError('No records')
    out=pathlib.Path(out_dir);out.mkdir(parents=True,exist_ok=True)
    df=pd.DataFrame(records)
    for k in ('model','case_id','trial','prediction','ground_truth','tools'):
        if k not in df:raise ValueError('Missing '+k)
    key_cols=['provider','model'] if 'provider' in df else ['model']
    if df.duplicated(key_cols+['case_id','trial']).any():raise ValueError('Duplicate model/case/trial rows')
    df['valid']=df['prediction'].isin(['ATTACK','BENIGN'])
    df['correct']=df['prediction']==df['ground_truth']
    details=[];summary=[]
    for keys,g in df.groupby(key_cols):
        keys=keys if isinstance(keys,tuple) else (keys,)
        per=[]
        for case_id,cg in g.groupby('case_id'):
            valid=cg[cg['valid']]
            # When invalid, do not silently treat invalid as a third class.
            score=agreement(valid['prediction'].tolist())
            jac=tool_agreement(valid['tools'].tolist())
            per.append(score)
            details.append({**dict(zip(key_cols,keys)),'case_id':case_id,'valid_runs':len(valid),
                            'total_runs':len(cg),'pairwise_agreement_valid_only':score,
                            'tool_jaccard_valid_only':jac,'ground_truth':cg['ground_truth'].iloc[0]})
        valid=g[g['valid']]
        tp=((valid['prediction']=='ATTACK')&(valid['ground_truth']=='ATTACK')).sum()
        fp=((valid['prediction']=='ATTACK')&(valid['ground_truth']=='BENIGN')).sum()
        fn=((valid['prediction']=='BENIGN')&(valid['ground_truth']=='ATTACK')).sum()
        tn=((valid['prediction']=='BENIGN')&(valid['ground_truth']=='BENIGN')).sum()
        pr=tp/(tp+fp) if tp+fp else float('nan')
        re=tp/(tp+fn) if tp+fn else float('nan')
        summary.append({**dict(zip(key_cols,keys)),'cases':g['case_id'].nunique(),'trials':len(g),
            'valid_rate':round(len(valid)/len(g),4),'mean_case_pairwise_agreement':float(np.nanmean(per)),
            'mean_case_tool_jaccard':float(np.nanmean([d['tool_jaccard_valid_only'] for d in details if all(d[k]==v for k,v in zip(key_cols,keys))])),
            'accuracy_valid_only':float(valid['correct'].mean()) if len(valid) else float('nan'),
            'precision':pr,'recall':re,'f1':2*pr*re/(pr+re) if pr+re else float('nan'),
            'fpr':fp/(fp+tn) if fp+tn else float('nan'),
            'median_duration_seconds':float(g['duration_seconds'].median()) if 'duration_seconds' in g else float('nan'),
            'tp':int(tp),'tn':int(tn),'fp':int(fp),'fn':int(fn)})
    sdf=pd.DataFrame(summary);cdf=pd.DataFrame(details)
    sdf.to_csv(out/'model_summary.csv',index=False);cdf.to_csv(out/'case_agreement.csv',index=False)
    plt.figure(figsize=(8,4))
    plt.bar([f'{x["provider"]}: {x["model"]}' if 'provider' in x else x['model'] for x in summary], [x['mean_case_pairwise_agreement'] for x in summary])
    plt.ylim(0,1.05);plt.ylabel('Mean within-case pairwise agreement');plt.xticks(rotation=15,ha='right');plt.tight_layout()
    plt.savefig(out/'consistency.png',dpi=175);plt.close()
    print(sdf.to_string(index=False));print('Saved summaries to',out)
    return sdf,cdf
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--input',default='results/llm_trials.jsonl');p.add_argument('--out',default='results/analysis')
    a=p.parse_args();evaluate(a.input,a.out)

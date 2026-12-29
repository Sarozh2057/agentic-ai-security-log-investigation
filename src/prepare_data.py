"""Streaming, reproducible, stratified sample from CIC-IDS2017 labeled CSVs.
Samples a bounded random reservoir for each original label across CSV chunks.
Preserves provenance separately; never inserts label or attack name into evidence.
"""
import argparse, pathlib, collections, csv
import numpy as np, pandas as pd

DROP_FIELDS={'flow id','source ip','destination ip','timestamp','label','ground_truth','attack_type','original_label','case_id','source_file','source_row'}

def prepare(raw_dir, out, n_benign=50,n_attack=50,seed=412):
    rng=np.random.default_rng(seed)
    raw=pathlib.Path(raw_dir);files=sorted(raw.rglob('*.csv'))
    if not files: raise FileNotFoundError(f'No CSV files under {raw}')
    # Reservoir sampling per class provides equal probability to eligible rows within a class.
    reservoirs={'BENIGN':[],'ATTACK':[]}; seen=collections.Counter()
    cap={'BENIGN':n_benign,'ATTACK':n_attack}
    for file in files:
        print('Reading',file)
        for chunk_id,chunk in enumerate(pd.read_csv(file,chunksize=10000,low_memory=False,encoding='utf-8-sig')):
            chunk.columns=chunk.columns.str.strip()
            if 'Label' not in chunk:continue
            for index,rec in chunk.iterrows():
                original=str(rec.get('Label','')).strip()
                if not original or original.lower()=='nan':continue
                group='BENIGN' if original.upper()=='BENIGN' else 'ATTACK'
                clean={}
                for k,v in rec.items():
                    if k.lower() in DROP_FIELDS:continue
                    try:
                        x=float(v)
                        if np.isfinite(x):clean[k]=x
                    except (ValueError,TypeError):continue
                if len(clean)<5:continue
                seen[group]+=1
                item=(clean,original,str(file.relative_to(raw)),int(index))
                if len(reservoirs[group])<cap[group]:reservoirs[group].append(item)
                else:
                    r=int(rng.integers(seen[group]))
                    if r<cap[group]:reservoirs[group][r]=item
    for g in cap:
        if len(reservoirs[g])<cap[g]:raise ValueError(f'Insufficient {g}: {len(reservoirs[g])}; expected {cap[g]}')
    items=[(grp,*item) for grp,group_items in reservoirs.items() for item in group_items]
    rng.shuffle(items)
    output=pathlib.Path(out);output.parent.mkdir(parents=True,exist_ok=True)
    provenance=[];rows=[]
    for i,(grp,feats,original,source,rowindex) in enumerate(items,1):
        cid=f'CASE-{i:04d}'
        rows.append({'case_id':cid,'ground_truth':grp,**feats})
        provenance.append({'case_id':cid,'original_label':original,'source_file':source,'source_row':rowindex})
    df=pd.DataFrame(rows)
    df.to_csv(output,index=False)
    prov_path=output.parent/'provenance.csv';pd.DataFrame(provenance).to_csv(prov_path,index=False)
    print('Saved',len(rows),'cases to',output,'and separate provenance to',prov_path)
    return output

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--raw',default='data/raw')
    p.add_argument('--out',default='data/processed/test_cases.csv');p.add_argument('--benign',type=int,default=50)
    p.add_argument('--attack',type=int,default=50);p.add_argument('--seed',type=int,default=412)
    a=p.parse_args();prepare(a.raw,a.out,a.benign,a.attack,a.seed)

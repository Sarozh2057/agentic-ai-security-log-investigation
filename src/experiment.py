"""Run independently reset investigations, append logs immediately, resume safely."""
import argparse, csv, json, datetime, pathlib, hashlib
from .providers import Provider
from .agent import investigate

def run(csv_path,config_path,outfile,limit=None):
    config=json.loads(pathlib.Path(config_path).read_text())
    with open(csv_path,newline='',encoding='utf-8-sig') as f:cases=list(csv.DictReader(f))
    if limit: cases=cases[:limit]
    if not cases:raise ValueError('No test cases in '+str(csv_path))
    for field in ('case_id','ground_truth'):
        if any(field not in case for case in cases):raise ValueError('Missing field '+field)
    if len({c['case_id'] for c in cases}) != len(cases):raise ValueError('Duplicate case IDs')
    if any(c['ground_truth'] not in ('ATTACK','BENIGN') for c in cases):raise ValueError('Invalid ground truth')
    out=pathlib.Path(outfile);out.parent.mkdir(parents=True,exist_ok=True)
    previous=set()
    if out.exists():
        for line in out.read_text().splitlines():
            if line.strip():
                r=json.loads(line); previous.add((r['provider'],r['model'],r['case_id'],r['trial']))
    with out.open('a',encoding='utf-8') as f:
        for cfg in config['models']:
            model=Provider(cfg)
            for case in cases:
                for trial in range(1,config.get('repetitions',5)+1):
                    key=(model.provider,model.model,case['case_id'],trial)
                    if key in previous:continue
                    outcome=investigate(case,model,max_tools=config.get('max_tools',3))
                    row={'timestamp_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
                         'provider':model.provider,'model':model.model,'temperature':model.temperature,
                         'case_id':case['case_id'],'trial':trial,'ground_truth':case['ground_truth'],
                         'prediction':outcome.label,'tools':outcome.tools,'duration_seconds':outcome.duration,
                         'api_calls':outcome.calls,'explanation':outcome.explanation,'error':outcome.error,
                         'usage_last_call':model._last_usage,'run_status':'valid' if not outcome.error else 'invalid'}
                    f.write(json.dumps(row,ensure_ascii=False)+'\n');f.flush()
                    print(row['provider'],row['model'],row['case_id'],trial,outcome.label)
                    previous.add(key)
    print('Saved:',out)

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--data',default='data/processed/test_cases.csv')
    p.add_argument('--config',default='config/models.example.json')
    p.add_argument('--out',default='results/llm_trials.jsonl')
    p.add_argument('--limit',type=int)
    a=p.parse_args();run(a.data,a.config,a.out,a.limit)

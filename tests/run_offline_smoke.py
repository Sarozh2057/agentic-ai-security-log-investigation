"""No LLM used. Tests only the control loop and analysis pipeline with scripted fake provider.
Outputs are intentionally marked synthetic and are NOT cybersecurity research results.
"""
import csv,json,datetime,pathlib
from src.agent import investigate
from analysis.evaluate import evaluate

class ScriptedFakeProvider:
    _last_usage={}
    def __init__(self):self.model='scripted_mock';self.provider='OFFLINE_SMOKE_NOT_LLM';self.num=0
    def next_action(self,history,tool_enabled=True):
        self.num+=1
        if self.num==1 and tool_enabled:return {'kind':'tool','group':'flags'}
        if self.num==2 and tool_enabled:return {'kind':'tool','group':'packets'}
        seen=' '.join(x.get('content','') for x in history if isinstance(x.get('content'),str))
        # Scripted decision to test integration; deliberately not an LLM prediction.
        observed=[]
        for msg in history:
            if msg['role']=='tool':
                try:observed.append(json.loads(msg['content']))
                except:pass
        flags=sum(v for d in observed for k,v in d.items() if k=='SYN Flag Count')
        label='ATTACK' if flags>15 else 'BENIGN'
        return {'kind':'final','label':label,'explanation':'Synthetic scripted rule: SYN Flag Count > 15'}

def main():
    base=pathlib.Path(__file__).resolve().parents[1];cases=list(csv.DictReader((base/'data/fixtures/synthetic_flows.csv').open()))
    out=base/'results/offline_smoke_DO_NOT_CITE_AS_LLM.jsonl'
    rows=[]
    for case in cases:
        for trial in range(1,4):
            outcome=investigate(case,ScriptedFakeProvider(),max_tools=3)
            rows.append({'provider':'OFFLINE_SMOKE_NOT_LLM','model':'scripted_mock','case_id':case['case_id'],'trial':trial,
              'ground_truth':case['ground_truth'],'prediction':outcome.label,'tools':outcome.tools,
              'duration_seconds':outcome.duration,'run_status':'valid' if not outcome.error else 'invalid',
              'error':outcome.error,'explanation':outcome.explanation})
    out.write_text(''.join(json.dumps(r)+'\n' for r in rows))
    sdf,cdf=evaluate(out,base/'results/offline_smoke_analysis')
    print('OFFLINE SCRIPTED SMOKE TEST, NOT LLM BENCHMARK',len(rows),'trials on',len(cases),'invented fixture cases')
    assert len(rows)==len(cases)*3
    assert all(x['prediction'] in ('ATTACK','BENIGN') for x in rows)
    return rows,sdf
if __name__=='__main__':main()

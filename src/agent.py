"""Read-only agent orchestration with common normalized provider interface."""
import json, math, time
from dataclasses import dataclass

TOOL_GROUPS = ('packets','timing','flags','other')
TOOL_SCHEMA = {
 'name':'inspect_flow_features',
 'description':'Reveal one category of numeric features for the current flow. Do not fabricate evidence.',
 'parameters':{'type':'object','properties':{'group':{'type':'string','enum':list(TOOL_GROUPS)}},'required':['group'],'additionalProperties':False}
}
SYSTEM = ('You are a cybersecurity network-flow investigator. Classify the given flow as ATTACK or BENIGN. '
          'Only use supplied flow evidence. You may select investigation tools. '
          'If evidence is insufficient, decide using the available features; do not invent facts. '
          'Return only a JSON object with label (ATTACK or BENIGN), and a short evidence-based explanation. '
          'Never reveal or request ground truth.')
EXCLUDED = {'label','ground_truth','attack_type','case_id','flow id','source ip','destination ip','timestamp','original_label','source_file','source_row'}

def group_of(name):
    n=name.lower()
    if 'flag' in n: return 'flags'
    if any(x in n for x in ('iat','duration','active','idle','/s')): return 'timing'
    if any(x in n for x in ('packet','fwd','bwd','length','segment','subflow')): return 'packets'
    return 'other'

def features_for(case):
    result={}
    for key,value in case.items():
        if key.strip().lower() in EXCLUDED or key.startswith('_'): continue
        try:
            x=float(value)
            if not math.isfinite(x):continue
            result[key]=x
        except (TypeError,ValueError):continue
    return result

@dataclass
class Outcome:
    label:str
    explanation:str
    tools:list
    duration:float
    error:str=''
    calls:int=0


def investigate(case,provider,max_tools=3):
    feats=features_for(case)
    if not feats:raise ValueError('Case has no usable numeric features')
    initial={k:v for k,v in feats.items() if group_of(k)=='other'}
    # Always expose a small, consistent initial evidence payload even if other group is empty.
    if not initial: initial=dict(list(sorted(feats.items()))[:3])
    seen=[]; history=[{'role':'system','content':SYSTEM},{'role':'user','content':json.dumps({'task':'Classify this flow','initial_evidence':initial},sort_keys=True)}]
    started=time.perf_counter(); calls=0
    try:
        for turn in range(max_tools+3):
            action=provider.next_action(history,tool_enabled=len(seen)<max_tools)
            calls+=1
            if action['kind']=='tool':
                group=action.get('group','')
                if group not in TOOL_GROUPS:raise ValueError('Unknown tool category: '+str(group))
                if len(seen)>=max_tools:raise ValueError('Model exceeded tool budget')
                evidence={k:v for k,v in feats.items() if group_of(k)==group}
                seen.append(group)
                history.append({'role':'assistant','content':None,'tool_call':{'name':TOOL_SCHEMA['name'],'arguments':{'group':group}}})
                history.append({'role':'tool','name':TOOL_SCHEMA['name'],'content':json.dumps(evidence,sort_keys=True)})
            elif action['kind']=='final':
                label=str(action.get('label','')).strip().upper()
                
                if label not in ('ATTACK', 'BENIGN'):
                    history.append({
                        'role': 'user',
                        'content': (
                            'Your previous response did not contain a valid classification. '
                            'Return ONLY a JSON object with exactly two fields: '
                            '"label" (ATTACK or BENIGN) and "explanation". '
                            'Do not call tools. Base your decision on the evidence already provided.'
                        )
                    })
                    retry = provider.next_action(history, tool_enabled=False)
                    calls += 1
                    if retry.get('kind') != 'final':
                        raise ValueError('Formatting retry did not produce a final response')
                    label = str(retry.get('label', '')).strip().upper()
                    if label not in ('ATTACK', 'BENIGN'):
                        raise ValueError('Invalid label after formatting retry: ' + repr(label))
                    action = retry

                return Outcome(label,str(action.get('explanation',''))[:1200],seen,round(time.perf_counter()-started,5),calls=calls)
            else:raise ValueError('Invalid provider action')
        raise ValueError('Agent exceeded maximum turns')
    except Exception as exc:
        return Outcome('INVALID','',seen,round(time.perf_counter()-started,5),error=f'{type(exc).__name__}: {exc}',calls=calls)

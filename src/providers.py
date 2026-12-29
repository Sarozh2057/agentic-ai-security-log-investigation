"""Provider adapters. Real network calls only when an operator supplies credentials.
Ollama uses its local REST interface; OpenAI/Gemini use OpenAI-compatible
chat endpoints; Anthropic uses its native Messages API.
"""
import os, json, requests
from .agent import TOOL_SCHEMA

class Provider:
    def __init__(self,config):
        self.provider=config['provider'];self.model=config['model'];self.temperature=config.get('temperature',0)
        self._last_usage={}
        if self.model.startswith('REPLACE_'):raise ValueError('Set real model IDs in config')
    def _post(self,url,headers,payload):
        response=requests.post(url,headers=headers,json=payload,timeout=180)
        if not response.ok:raise RuntimeError(f'{self.provider} HTTP {response.status_code}: {response.text[:400]}')
        return response.json()
    def next_action(self,history,tool_enabled=True):
        if self.provider=='anthropic':return self._anthropic(history,tool_enabled)
        return self._openai_style(history,tool_enabled)
    def _openai_style(self,history,tool_enabled):
        urls={
          'ollama':os.environ.get('OLLAMA_BASE_URL','http://localhost:11434').rstrip('/')+'/v1/chat/completions',
          'openai':'https://api.openai.com/v1/chat/completions',
          'gemini':'https://generativelanguage.googleapis.com/v1beta/openai/chat/completions'
        }
        if self.provider not in urls:raise ValueError('Unsupported provider: '+self.provider)
        keys={'openai':'OPENAI_API_KEY','gemini':'GEMINI_API_KEY'}
        key=os.environ.get(keys[self.provider],'') if self.provider in keys else 'ollama'
        if not key:raise RuntimeError('Missing environment variable '+keys[self.provider])
        messages=[]; pending_id=None
        for h in history:
            if h['role']=='assistant' and 'tool_call' in h:
                call=h['tool_call'];pending_id='call_'+str(len(messages))
                messages.append({'role':'assistant','content':None,'tool_calls':[{'id':pending_id,'type':'function','function':{'name':call['name'],'arguments':json.dumps(call['arguments'])}}]})
            elif h['role']=='tool':
                messages.append({'role':'tool','tool_call_id':pending_id,'content':h['content']})
            else:messages.append({'role':h['role'],'content':h['content']})
        payload={'model':self.model,'messages':messages,'temperature':self.temperature}
        
        if self.provider == 'ollama' and not tool_enabled:
            payload['response_format'] = {
                'type': 'json_schema',
                'json_schema': {
                    'name': 'final_detection',
                    'strict': True,
                    'schema': {
                        'type': 'object',
                        'properties': {
                            'label': {
                                'type': 'string',
                                'enum': ['ATTACK', 'BENIGN']
                            },
                            'explanation': {'type': 'string'}
                        },
                        'required': ['label', 'explanation'],
                        'additionalProperties': False
                    }
                }
            }

        if tool_enabled:
            payload['tools']=[{'type':'function','function':TOOL_SCHEMA}];payload['tool_choice']='auto'
        response=self._post(urls[self.provider],{'Authorization':'Bearer '+key,'Content-Type':'application/json'},payload)
        self._last_usage=response.get('usage') or {}
        msg=response['choices'][0]['message']
        tools=msg.get('tool_calls') or []
        if tools:
            args=json.loads(tools[0]['function']['arguments'])
            return {'kind':'tool','group':args.get('group','')}
        try:output=json.loads(msg.get('content') or '{}')
        except json.JSONDecodeError:return {'kind':'final','label':'INVALID','explanation':'Invalid JSON'}
        return {'kind':'final','label':output.get('label',''),'explanation':output.get('explanation','')}
    def _anthropic(self,history,tool_enabled):
        key=os.environ.get('ANTHROPIC_API_KEY')
        if not key:raise RuntimeError('Missing environment variable ANTHROPIC_API_KEY')
        messages=[]; pending_id=None;system=''
        for h in history:
            if h['role']=='system':system=h['content']
            elif h['role']=='assistant' and 'tool_call' in h:
                pending_id='tool_'+str(len(messages))
                call=h['tool_call']
                messages.append({'role':'assistant','content':[{'type':'tool_use','id':pending_id,'name':call['name'],'input':call['arguments']}]})
            elif h['role']=='tool':
                messages.append({'role':'user','content':[{'type':'tool_result','tool_use_id':pending_id,'content':h['content']}]})
            else:messages.append({'role':h['role'],'content':h['content']})
        payload={'model':self.model,'system':system,'messages':messages,'max_tokens':512,'temperature':self.temperature}
        if tool_enabled:payload['tools']=[{'name':TOOL_SCHEMA['name'],'description':TOOL_SCHEMA['description'],'input_schema':TOOL_SCHEMA['parameters']}]
        response=self._post('https://api.anthropic.com/v1/messages',{'x-api-key':key,'anthropic-version':'2023-06-01','content-type':'application/json'},payload)
        self._last_usage=response.get('usage') or {}
        blocks=response.get('content',[])
        for b in blocks:
            if b.get('type')=='tool_use':return {'kind':'tool','group':b['input'].get('group','')}
        raw=''.join(b.get('text','') for b in blocks if b.get('type')=='text')
        try:o=json.loads(raw)
        except json.JSONDecodeError:o={}
        return {'kind':'final','label':o.get('label',''),'explanation':o.get('explanation','')}

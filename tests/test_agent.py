import unittest
from src.agent import investigate,features_for,group_of
from analysis.evaluate import agreement,tool_agreement

class ScriptedProvider:
    def __init__(self):self.count=0
    def next_action(self,history,tool_enabled=True):
        self.count+=1
        if self.count==1:return {'kind':'tool','group':'flags'}
        return {'kind':'final','label':'ATTACK','explanation':'SYN flag evidence'}

class TestAgent(unittest.TestCase):
    def test_label_leakage(self):
        case={'Label':'DDoS','ground_truth':'ATTACK','case_id':'CASE1','Destination Port':80,'SYN Flag Count':40,'Timestamp':'some date'}
        feats=features_for(case)
        self.assertNotIn('Label',feats)
        self.assertNotIn('ground_truth',feats)
        self.assertNotIn('case_id',feats)
        self.assertNotIn('Timestamp',feats)
    def test_tool_selection(self):
        result=investigate({'Destination Port':80,'SYN Flag Count':40,'ground_truth':'BENIGN'},ScriptedProvider())
        self.assertEqual(result.tools,['flags'])
        self.assertEqual(result.label,'ATTACK')
        self.assertEqual(result.calls,2)
    def test_agreement(self):
        self.assertAlmostEqual(agreement(['ATTACK']*4+['BENIGN']),0.6)
        self.assertAlmostEqual(agreement(['ATTACK']*3),1.0)
        self.assertAlmostEqual(agreement(['ATTACK','BENIGN','ATTACK']),1/3)
    def test_tool_jaccard(self):
        self.assertAlmostEqual(tool_agreement([['flags'],['flags']]),1.0)
        self.assertAlmostEqual(tool_agreement([['flags'],['timing']]),0)
if __name__=='__main__':unittest.main()

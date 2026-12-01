import os
import subprocess
import pytest
from config import EMBER_PYTHON

@pytest.mark.integration
@pytest.mark.skipif(os.environ.get("MALGUARD_RUN_INTEGRATION") != "1",reason="Requires legacy worker environment")
def test_legacy_training_helpers(pe_file,tmp_path):
    code = """
import copy, json, pathlib, sys
import numpy as np
from vendor.ember_features import PEFeatureExtractor
from training.prepare_ember import load_features
from training.train_ember import choose_threshold, evaluate
raw=PEFeatureExtractor(feature_version=2,print_feature_warning=False).raw_features(pathlib.Path(sys.argv[1]).read_bytes())
records=[]
for i in range(20):
    row=copy.deepcopy(raw)
    row['sha256']=format(i,'064x')
    row['label']=i%2
    records.append(row)
records += [copy.deepcopy(records[0])]
extra=copy.deepcopy(raw);extra['label']=-1;extra['sha256']='f'*64;records.append(extra)
path=pathlib.Path(sys.argv[2])/'tiny.jsonl'
path.write_text(''.join(json.dumps(row)+'\\n' for row in records),encoding='utf-8')
X,y,seen=load_features([path],8)
X2,y2,_=load_features([path],8)
assert X.shape==(8,2381) and len(seen)==20
assert np.array_equal(X,X2) and np.array_equal(y,y2)
threshold=choose_threshold(np.array([0,0,1,1]),np.array([.1,.2,.8,.9]))
assert threshold==.8
report=evaluate(np.array([0,0,1,1]),np.array([.1,.2,.8,.9]),threshold)
assert report['false_positive_rate']==0 and report['recall']==1
assert report['pr_auc_average_precision']==1
print('legacy training helpers passed')
"""
    result=subprocess.run([str(EMBER_PYTHON),"-B","-c",code,str(pe_file),str(tmp_path)],
                          capture_output=True,text=True,encoding="utf-8",errors="replace",timeout=45)
    assert result.returncode == 0, result.stdout+result.stderr

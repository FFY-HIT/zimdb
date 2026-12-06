#!/usr/bin/env python3
from pathlib import Path
from copy import deepcopy
import json, os
from joint_model import *
from test_selection import Abstract
ROOT=Path(__file__).resolve().parent

def main():
    data=json.loads((ROOT/'fixtures/spine.json').read_text())
    hardcaps=[]
    for cap in [1,2,3,512]:
        m=Model(data,plan_cap=cap);assert all(len(o.plans)<=cap for o in m.owners)
        hardcaps.append({'cap':cap,'max_retained':max(len(o.plans) for o in m.owners),
                         'truncated_owners':m.truncated_owners})
    bad=deepcopy(data);bad['flags']&=~16
    try:Model(bad)
    except ValueError as e:assert 'compact' in str(e)
    else:raise AssertionError('noncompact not rejected')
    # Admission-only synthetic logical page: large outside-page S sharing could
    # fit a source image, but the conservative fixed3 model admission rejects it.
    rows=[]
    for i in range(2100):
        owner=f'q{i:04d}'.encode()
        relative=bytes([len(owner)])+owner
        key=bytes(x+1 for x in owner)+b'\0'
        labels=[f'ns{i:04d}'.encode(),b'a'*63,b'b'*63]
        target=b''.join(bytes([len(x)])+x for x in labels)+b'\0'
        rows.append(dict(key=key.hex(),relative=relative.hex(),type=2,**{'class':1},
                         ttl=3600,multiplicity=1,rdata=target.hex()))
    oversized=dict(flags=16,origin_hex='00',pages=[dict(records=rows)])
    try:Model(oversized,plan_cap=1)
    except ValueError as e:assert 'raw page bound' in str(e)
    else:raise AssertionError('oversized raw page admitted')
    # Paid opening fee status is required even when both prefixes have empty
    # future-open masks: exact42, cap1 can safely certify only [41,81].
    m=Abstract([Feature('L',40,0,None),Feature('S',1,1,None),
                Feature('T',1,1,None),Feature('L',100,0,None)],
               [[{0},{1}],[{2},{3}]],budget=2)
    exact=frontier_dp(m,state_cap=4096);limited=frontier_dp(m,state_cap=1)
    assert exact['cost']==42 and exact['optimal']
    assert limited['lower_bound']<=42<=limited['cost'] and not limited['optimal']
    # L identity must include T/inline choice; T dependency cannot be omitted.
    m=Model(data)
    for o in m.owners:
        for p in o.plans:
            if p.l is not None:
                pg,rs,shared=m.features[p.l].payload
                for i in shared:assert m.lookup[('G',b'T'+rs[i].data)] in p.features
    result=dict(status='PASS',hard_caps=hardcaps,noncompact='REJECTED',
       raw_page_admission='REJECTED',L_T_dependencies='PASS',
       opening_status_regression={'exact':42,'limited_lower':limited['lower_bound'],
                                   'limited_upper':limited['cost']},
       scope='admission and algorithm regression tests; oversized case is not a native compression benchmark')
    out=Path(os.environ.get('ZIMDB_JOINT_RUN_DIR',str(ROOT/'.run')))/'results'
    out.mkdir(parents=True,exist_ok=True)
    (out/'admission.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result))
if __name__=='__main__':main()


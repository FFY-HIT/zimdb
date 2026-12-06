#!/usr/bin/env python3
from pathlib import Path
import base64,json,random
from run_experiments import *
def build_custom(name,text,provenance):
    zone=FIX/(name+'.zone');image=FIX/(name+'.zim')
    if not zone.exists():zone.write_text(text)
    if not image.exists():
        run([BASE,'build','--zone',zone,'--origin','fixture.','--out',image,'--work',FIX/(name+'.work'),
             '--loader','legacy','--page-layout','columnar','--ns-templates','1','--nsec3-links','1',
             '--index','cow','--key-codec','compact','--codec','zstd','--pool','none'])
    return dict(name=name,image=image,zone=zone,page_start=0,page_count=None,provenance=provenance,seed=20261129)
def main():
    r=random.Random(20261129);sig=base64.b64encode(r.randbytes(64)).decode()
    zero='0'*32;one='1'*32
    lines=[
      'signed.fixture. 3600 IN NS ns.signed.fixture.',
      'signed.fixture. 3600 CH NS ns.signed.fixture.',
      'signed.fixture. 7200 IN NS ns.signed.fixture.',
      'signed.fixture. 3600 IN RRSIG NS 8 2 3600 20300101000000 20200101000000 12345 signer.fixture. '+sig,
      'signed.fixture. 3600 IN DS 12345 8 2 '+r.randbytes(32).hex(),
      'raw.fixture. 60 IN TYPE65280 \\# 32 '+r.randbytes(32).hex(),
      f'{zero}.fixture. 3600 IN NSEC3 1 0 5 - {one} A NS SOA RRSIG DNSKEY NSEC3PARAM',
      f'{one}.fixture. 3600 IN NSEC3 1 0 5 - {zero} A NS SOA RRSIG DNSKEY NSEC3PARAM',
      'longowner.fixture. 3600 IN NS '+('a'*63)+'.'+('b'*63)+'.longowner.fixture.',
    ]
    lines.append(lines[0]) # multiplicity 2
    ds=build_custom('format_metadata', '\n'.join(lines)+'\n',
       'synthetic format-correctness fixture; signatures are opaque bytes, NOT DNSSEC-validity evidence')
    results=[campaign(ds,3,4096)]
    lines=[]
    for i in range(512):
        owner=f'cross{i:04d}.fixture.'
        for j in range(3):lines.append(f'{owner} 3600 IN NS ns{j}.'+('x'*48)+'.net.')
    ds=build_custom('cross_page_sharing','\n'.join(lines)+'\n',
                    'synthetic repeated-NS multi-page sharing fixture')
    result=campaign(ds,3,4096)
    assert result['pages']>1
    results.append(result)
    save(RESULTS/'format_checks.json',results)
    print(json.dumps({'status':'PASS','datasets':len(results),'multi_page_count':result['pages']}))
if __name__=='__main__':main()


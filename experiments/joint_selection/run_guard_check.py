#!/usr/bin/env python3
import base64,random,json
from run_experiments import *
from run_format_checks import build_custom
def main():
    rng=random.Random(20261129)
    hashes=[base64.b32hexencode(rng.randbytes(20)).decode().lower() for _ in range(64)]
    lines=[f'{h}.fixture. 3600 IN NSEC3 1 0 5 - {hashes[(i+1)%len(hashes)]} A NS SOA RRSIG DNSKEY'
           for i,h in enumerate(hashes)]
    ds=build_custom('nsec3_guard','\n'.join(lines)+'\n',
      'synthetic page-link stress; tests strict physical-size fallback, not DNSSEC validity')
    result=campaign(ds,3,4096)
    assert result['portfolio']['candidate_image_bytes']>result['portfolio']['legacy_image_bytes']
    assert result['portfolio']['chosen']=='legacy'
    save(RESULTS/'guard_check.json',result)
    print(json.dumps({'status':'PASS','portfolio':result['portfolio']}))
if __name__=='__main__':main()


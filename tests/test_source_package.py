#!/usr/bin/env python3
"""Source presence/identity checks. Does not execute recorded laboratory runners."""
import ast
import hashlib
import json
from pathlib import Path
import re
import sys
import tarfile

ROOT=Path(__file__).resolve().parents[1]

def sha(raw):return hashlib.sha256(raw).hexdigest()

def main():
    manifest=json.loads((ROOT/'docs/SOURCE_MANIFEST_20261206.json').read_text(encoding='utf-8'))
    for row in [*manifest['core'],manifest['joint_model']]:
        assert sha((ROOT/row['path']).read_bytes())==row['sha256'],row['path']
    pending=['native_zone.cpp'];seen=set()
    while pending:
        name=pending.pop()
        if name in seen:continue
        seen.add(name)
        raw=(ROOT/'experiments/queryable_zone'/name).read_bytes()
        pending.extend(x.decode() for x in re.findall(rb'^\s*#\s*include\s*"([^"\r\n]+)"',raw,re.M))
    assert len(seen)==20
    adapter=json.loads((ROOT/'adapters/zimcurrent/SOURCE_PROVENANCE.json').read_text(encoding='utf-8'))
    for row in adapter['files']:
        assert sha((ROOT/'adapters/zimcurrent'/row['destination']).read_bytes())==row['packaged_sha256'],row['destination']

    files=[p for p in ROOT.rglob('*.py') if not {'.git','__pycache__','.run','build','work'}.intersection(p.relative_to(ROOT).parts)]
    local={p.stem for p in files};external={'dns'};unresolved=[]
    for p in files:
        tree=ast.parse(p.read_text(encoding='utf-8-sig'),filename=str(p))
        imports=[]
        for node in ast.walk(tree):
            if isinstance(node,ast.Import):imports.extend(a.name.split('.')[0] for a in node.names)
            elif isinstance(node,ast.ImportFrom) and node.module and node.level==0:imports.append(node.module.split('.')[0])
        for name in imports:
            if name not in sys.stdlib_module_names and name not in local and name not in external:
                unresolved.append([p.relative_to(ROOT).as_posix(),name])
    assert not unresolved,unresolved
    frozen=json.loads((ROOT/'reproduction/frozen_controls/MANIFEST.json').read_text(encoding='utf-8'))
    for row in frozen['archives']:
        path=ROOT/row['path'];assert sha(path.read_bytes())==row['sha256'],row['path']
        expected={m['path']:m for m in row['members']}
        with tarfile.open(path,'r:gz') as tar:
            names=set()
            for m in tar:
                if not m.isfile():continue
                names.add(m.name);data=tar.extractfile(m).read()
                assert m.size==expected[m.name]['bytes'] and sha(data)==expected[m.name]['sha256'],m.name
            assert names==set(expected)
    for obsolete in ['builder','libbogi23','ops','ops_client','adapters/dnsrocks','adapters/bind']:
        assert not (ROOT/obsolete).exists(),obsolete
    print(json.dumps(dict(status='PASS_SOURCE_PACKAGE',core_include_files=len(seen),
                         exact_adapter_sources=len(adapter['files']),python_files=len(files),
                         frozen_source_archives=len(frozen['archives']),
                         recorded_runners_require_declared_lab_environment=True)))

if __name__=='__main__':main()

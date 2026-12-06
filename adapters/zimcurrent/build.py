#!/usr/bin/env python3
"""Build the read-only adapters without modifying any supplied host source tree."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('target', choices=['bridge', 'bind', 'pdns', 'dnsrocks'])
    p.add_argument('--out', required=True, type=Path)
    p.add_argument('--cc', default=os.environ.get('CC', 'cc'))
    p.add_argument('--cxx', default=os.environ.get('CXX', 'c++'))
    p.add_argument('--include', action='append', default=[], type=Path)
    p.add_argument('--library-dir', action='append', default=[], type=Path)
    p.add_argument('--bind-source', type=Path)
    p.add_argument('--pdns-source', type=Path)
    p.add_argument('--pdns-build', type=Path)
    p.add_argument('--dnsrocks-source', type=Path)
    a = p.parse_args()
    out = a.out.resolve()
    # Keep generated/vendored host sources out of the publication directory.
    if out == HERE or HERE in out.parents:
        p.error('--out must be outside adapters/zimcurrent')
    out.mkdir(parents=True, exist_ok=True)
    if (out / (a.target + '-commands.json')).exists():
        p.error('This target already has a command ledger in --out; use a fresh output directory')
    commands = []

    def run(argv, cwd=None, env=None):
        proc = subprocess.run([str(x) for x in argv], cwd=cwd, env=env, capture_output=True, text=True)
        commands.append(dict(argv=[str(x) for x in argv], cwd=str(cwd) if cwd else None,
                             stdout=proc.stdout, stderr=proc.stderr, exit_status=proc.returncode))
        (out / (a.target + '-commands.json')).write_text(json.dumps(commands, indent=2) + '\n')
        sys.stdout.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        if proc.returncode:
            raise SystemExit(proc.returncode)

    include = ['-I' + str(x.resolve()) for x in a.include]
    libraries = ['-L' + str(x.resolve()) for x in a.library_dir]
    bridge_include = ['-I' + str(HERE / 'bridge')]
    link = ['-L' + str(out), '-Wl,-rpath,$ORIGIN', '-lzimcurrent', '-lldns']

    if a.target == 'bridge':
        run([a.cxx, '-std=c++17', '-O2', '-fPIC', '-shared', '-pthread',
             *bridge_include, *include, HERE / 'bridge/zr_bridge.cpp',
             '-Wl,-soname,libzimcurrent.so', *libraries,
             '-lldns', '-lzstd', '-llz4', '-lcrypto', '-o', out / 'libzimcurrent.so'])
        return
    if not (out / 'libzimcurrent.so').is_file():
        p.error('Build target bridge into this --out first')

    if a.target == 'bind':
        if not a.bind_source:
            p.error('--bind-source is required (matching BIND source/header ABI)')
        host = a.bind_source.resolve()
        flags = [a.cc, '-std=gnu11', '-O2', '-fPIC', '-D_GNU_SOURCE', '-DRCU_MEMBARRIER',
                 '-include', 'urcu.h', '-include', 'urcu/wfcqueue.h',
                 '-I' + str(HERE / 'bind/include'),
                 '-I' + str(host / 'lib/dns/include'), '-I' + str(host / 'lib/isc/include'), *include]
        objects = []
        for name in ['driver', 'instance', 'zone', 'db', 'log', 'current_bind_reader']:
            obj = out / ('bind_' + name + '.o')
            run([*flags, '-c', HERE / 'bind/src' / (name + '.c'), '-o', obj])
            objects.append(obj)
        run([a.cc, '-shared', '-o', out / 'bind_current_dyndb.so', *objects,
             *libraries, *link, '-lurcu', '-lpthread'])
    elif a.target == 'pdns':
        if not a.pdns_source or not a.pdns_build:
            p.error('--pdns-source and --pdns-build are required')
        host = a.pdns_source.resolve()
        run([a.cxx, '-std=c++17', '-O2', '-fPIC', '-shared', '-pthread', '-DPDNS_AUTH',
             '-I' + str(a.pdns_build.resolve()), '-I' + str(host), '-I' + str(host / 'pdns'),
             *bridge_include, *include, HERE / 'powerdns/pdns_zimcurrent.cc',
             *libraries, *link, '-o', out / 'libzimcurrentbackend.so'])
    else:
        if not a.dnsrocks_source:
            p.error('--dnsrocks-source is required (dnsrocks Go module root)')
        host = a.dnsrocks_source.resolve()
        stage = out / 'dnsrocks-work'
        if stage.exists():
            p.error('dnsrocks-work already exists; use a fresh --out')
        if not (host / 'go.mod').is_file() or not (host / 'db/db.go').is_file():
            p.error('--dnsrocks-source is not a DNSrocks module root')
        shutil.copytree(host, stage, ignore=shutil.ignore_patterns('.git', 'build', '__pycache__', '*.o'))
        dbfile = stage / 'db/db.go'
        text = dbfile.read_text()
        marker = '\tcase "cdb":'
        if 'case "zimcurrent":' in text:
            p.error('Host source already contains zimcurrent registration; use an unmodified checkout')
        if text.count(marker) != 1:
            p.error('Unsupported db.Open registration layout; inspect the pinned upstream revision')
        text = text.replace(marker, '\tcase "zimcurrent":\n\t\topenfunc = openZimCurrent\n' + marker)
        dbfile.write_text(text)
        shutil.copy2(HERE / 'dnsrocks/zimcurrent.go', stage / 'db/zimcurrent.go')
        shutil.copy2(HERE / 'bridge/zr_bridge.h', stage / 'db/zr_bridge.h')
        env = os.environ.copy()
        # CGO handles quoted fields, but reject these names rather than guess shell escaping.
        if any(ch.isspace() or ch in "'\"" for ch in str(out)):
            p.error('DNSrocks --out must not contain whitespace or quotes')
        env['CGO_ENABLED'] = '1'
        env['CGO_LDFLAGS'] = (env.get('CGO_LDFLAGS', '') + ' -L' + str(out)
                             + ' -Wl,-rpath,' + str(out)).strip()
        run(['go', 'build', '-mod=readonly', '-o', out / 'dnsrocks-zimcurrent', './cmd/dnsrocks'],
            cwd=stage, env=env)


if __name__ == '__main__':
    main()

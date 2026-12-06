#!/usr/bin/env python3
"""Check both supported CURRENT representations without using private data."""
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile


def main():
    repo = Path(__file__).resolve().parents[2]
    # Load only the standalone assertion. Other validator helpers need dnspython.
    import ast
    source = repo / 'experiments/queryable_zone/validate_updates.py'
    parsed = ast.parse(source.read_text(encoding='utf-8'))
    function = next(n for n in parsed.body if isinstance(n, ast.FunctionDef)
                    and n.name == 'assert_current')
    env = {'Path': Path}
    exec(compile(ast.Module(body=[function], type_ignores=[]), str(source), 'exec'), env)
    check = env['assert_current']
    with tempfile.TemporaryDirectory(prefix='zimdb-current-check-') as folder:
        root = Path(folder)
        generation = root / 'gen1.zgen'
        generation.write_bytes(b'ZIMGEN1\0' + bytes(range(256)))
        pointer = root / 'TEXT_CURRENT'
        pointer.write_text(generation.name + '\n', encoding='utf-8')
        check(pointer, generation)

        current = root / 'CURRENT'
        current.hardlink_to(generation)
        marker = root / 'CURRENT.zimdb-current-alias'
        marker.write_bytes(b'ZIMCUR1\nCURRENT\n')
        check(current, generation)

        def rejects():
            try:
                check(current, generation)
            except AssertionError:
                return
            raise AssertionError('Invalid alias was accepted')

        marker.unlink()
        rejects()
        marker.write_bytes(b'ZIMCUR1\nOTHER\n')
        rejects()
        marker.write_bytes(b'ZIMCUR1\nCURRENT\n')
        current.unlink()
        shutil.copyfile(generation, current)
        rejects()  # Equal bytes are insufficient for a generation inode alias.
    print(json.dumps({'status': 'PASS_CURRENT_PUBLICATION_REPRESENTATIONS',
                      'valid_cases': 2, 'invalid_cases': 3}))


if __name__ == '__main__':
    main()

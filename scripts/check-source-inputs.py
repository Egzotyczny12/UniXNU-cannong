#!/usr/bin/env python3
"""Check staged Git blobs, not ignored build output or submodule contents."""
from pathlib import Path
import subprocess
import tomllib

ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN = {'.ipsw', '.dmg', '.img', '.dtb', '.dtbo', '.adt', '.macho', '.bin', '.efi', '.fd', '.zip', '.elf'}


def check_blob(path, data):
    p = Path(path)
    if p.parts[0] in ('out', 'Build', 'local-evidence') or p.suffix.lower() in FORBIDDEN:
        raise ValueError('binary/generated input in Git index: ' + path)
    if len(data) > 1024 * 1024 or b'\0' in data:
        raise ValueError('oversized/binary staged blob: ' + path)
    try: data.decode('utf-8')
    except UnicodeDecodeError as error: raise ValueError('non-text staged blob: ' + path) from error


def main():
    index = subprocess.check_output(['git', '-C', ROOT, 'ls-files', '--stage', '-z'])
    count = 0
    for line in index.split(b'\0'):
        if not line: continue
        meta, name = line.split(b'\t', 1); mode, oid, stage = meta.decode().split()
        if stage != '0': raise ValueError('unmerged Git index')
        if mode == '160000':
            pin = tomllib.loads((ROOT / 'loader/mapple/loader.toml').read_text())['upstream_revision']
            if name.decode() != 'external/mapple_loader' or oid != pin:
                raise ValueError('unexpected/unpinned source gitlink')
            continue
        if mode not in ('100644', '100755'): raise ValueError('unexpected staged file mode')
        size = int(subprocess.check_output(['git', '-C', ROOT, 'cat-file', '-s', oid]))
        if size > 1024 * 1024: raise ValueError('oversized staged blob: ' + name.decode())
        check_blob(name.decode(), subprocess.check_output(['git', '-C', ROOT, 'cat-file', 'blob', oid]))
        count += 1
    print(f'Source-only Git index verified: {count} small text blobs; pinned gitlinks skipped')


if __name__ == '__main__': main()

#!/usr/bin/env python3
"""Validate preparation offline; --require-qualified returns 2 while gaps remain."""
import argparse
import importlib.util
import json
from pathlib import Path
import sys
import tomllib

from boot_preparation import bounded, digest, prepare, validate_lk
from mapple_container import validate as validate_mapple_container

ROOT = Path(__file__).resolve().parents[1]


def load_mapple():
    spec = importlib.util.spec_from_file_location('mapple', ROOT / 'scripts/mapple-loader.py')
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


def artifact_inputs(directory, evidence):
    report = json.loads(bounded(directory, 'device/out/mapple/integration-report.json').read_text())
    kernel = bounded(directory, 'UniXNU/out/cannong/ios-16.7.16-20H392/cannong/kernel/kernel.macho')
    data = kernel.read_bytes(); native = json.loads(kernel.with_suffix('.json').read_text())
    reference = evidence['reference_build']
    if (report.get('device_revision') != reference['device_revision'] or
            report.get('github_run_id') != str(reference['run_id']) or
            digest(data) != reference['native_sha256'] or
            digest(data) != report['kernel']['native_sha256'] or
            digest(data) != native.get('candidate_sha256') or digest(data) != native.get('native_sha256') or
            native.get('mode') != 'native-only' or native.get('prelink_skipped') is not True or
            native.get('kernelcache_kexts_added') is not False):
        raise ValueError('artifact provenance/native hash mismatch')
    mapple = load_mapple()
    payload, info = mapple.stage(data, '-v keepsyms=1')
    if digest(payload) != report['kernel']['payload_sha256'] or info['segments'] != report['kernel']['segments']:
        raise ValueError('artifact segment/payload mismatch')
    container_check = validate_mapple_container(payload, data, report)
    image = bounded(directory, 'device/out/mapple/cannong-shim.diagnostic-only').read_bytes()
    elf = bounded(directory, 'device/out/mapple/cannong-shim.elf')
    if digest(image) != reference['shim_sha256'] or digest(image) != report['shim']['image_sha256'] or \
            digest(elf.read_bytes()) != report['shim']['elf_sha256'] or report['shim']['handoff_enabled'] is not False:
        raise ValueError('artifact shim provenance/gate mismatch')
    if 'cannong_handoff_ready' not in mapple.elf_audit(elf): raise ValueError('artifact handoff gate missing')
    kernel_info = dict(report['kernel'], mapple_container=container_check)
    return kernel_info, report['shim'], image


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-dir', type=Path)
    parser.add_argument('--active-fdt', type=Path)
    parser.add_argument('--observed-fdt', type=Path,
                        help='check the separately recorded Linux/recovery FDT observation; never qualifies LK')
    parser.add_argument('--out', type=Path, default=ROOT / 'out/boot-preparation')
    parser.add_argument('--require-qualified', action='store_true')
    args = parser.parse_args()
    out = args.out.resolve()
    if not out.is_relative_to(ROOT / 'out'): raise ValueError('output must stay inside repository out/')
    for path in (args.artifact_dir, args.active_fdt, args.observed_fdt):
        if path and not path.resolve().is_relative_to(ROOT.parent): raise ValueError('input outside workspace')
    config = tomllib.loads((ROOT / 'loader/mapple/loader.toml').read_text())
    evidence = json.loads(bounded(ROOT, config['preparation']['evidence']).read_text())
    kernel, shim, image = artifact_inputs(args.artifact_dir.resolve(), evidence) if args.artifact_dir else (None, None, None)
    result = prepare(ROOT, config, out, kernel_info=kernel, shim_info=shim,
                     active_fdt=args.active_fdt, observed_fdt=args.observed_fdt, shim_image=image)
    print(json.dumps(dict(preparation_valid=True, hardware_qualified=False, handoff_enabled=False,
                         readiness=result['readiness'], blockers=len(result['blockers']),
                         report=str(out / 'preparation-report.json')), indent=2))
    if args.require_qualified:
        print('Handoff remains disabled. Missing qualifications:\n' + '\n'.join(result['blockers']), file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

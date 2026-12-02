"""Read-only inspection helpers for the small cannong boot-chain images."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

from boot_preparation import fdt_nodes

MAX_IMAGE = 160 * 1024 * 1024
DT_TABLE_MAGIC = 0xD7B7AB1E


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def _fdt_summary(blob):
    nodes, reservations = fdt_nodes(blob)
    root = nodes['/']
    def text(props, key):
        return props.get(key, b'').rstrip(b'\0').decode('ascii', 'replace')
    def integer(props, key, default=0):
        return int.from_bytes(props.get(key, default.to_bytes(4, 'big')), 'big')
    ac, sc = integer(root, '#address-cells', 2), integer(root, '#size-cells', 1)
    memories = []
    for path, props in nodes.items():
        if props.get('device_type') == b'memory\0' and 'reg' in props:
            stride = (ac + sc) * 4
            if not stride or len(props['reg']) % stride:
                raise ValueError('invalid FDT memory reg tuples')
            for pos in range(0, len(props['reg']), stride):
                raw = props['reg'][pos:pos + stride]
                memories.append(dict(base=int.from_bytes(raw[:ac * 4], 'big'),
                                     size=int.from_bytes(raw[ac * 4:], 'big')))
    fixed, dynamic = [], []
    for path, props in nodes.items():
        if not path.startswith('/reserved-memory/') or path.count('/') != 2 or props.get('status') == b'disabled\0':
            continue
        if 'reg' in props:
            rm = nodes.get('/reserved-memory', {})
            rac, rsc = integer(rm, '#address-cells', ac), integer(rm, '#size-cells', sc)
            stride = (rac + rsc) * 4
            if not stride or len(props['reg']) % stride:
                raise ValueError('invalid FDT reserved-memory reg tuples')
            for pos in range(0, len(props['reg']), stride):
                raw = props['reg'][pos:pos + stride]
                fixed.append(dict(name=path, base=int.from_bytes(raw[:rac * 4], 'big'),
                                  size=int.from_bytes(raw[rac * 4:], 'big')))
        elif 'size' in props:
            dynamic.append(dict(name=path, size=integer(props, 'size'),
                                alignment=integer(props, 'alignment')))
    cpus = [text(props, 'compatible') for path, props in nodes.items()
            if path.startswith('/cpus/') and props.get('device_type') == b'cpu\0']
    gics = [props for props in nodes.values() if b'arm,gic-v3\0' in props.get('compatible', b'')]
    timers = [props for props in nodes.values() if b'arm,armv8-timer\0' in props.get('compatible', b'')]
    chosen = nodes.get('/chosen', {})
    gic_regs = []
    for path, props in nodes.items():
        if props not in gics or 'reg' not in props:
            continue
        parent = nodes.get(path.rsplit('/', 1)[0] or '/', {})
        gac, gsc = integer(parent, '#address-cells', ac), integer(parent, '#size-cells', sc)
        stride = (gac + gsc) * 4
        if not stride or len(props['reg']) % stride:
            raise ValueError('invalid FDT GIC reg tuples')
        for pos in range(0, len(props['reg']), stride):
            raw = props['reg'][pos:pos + stride]
            gic_regs.append(dict(base=int.from_bytes(raw[:gac * 4], 'big'),
                                 size=int.from_bytes(raw[gac * 4:], 'big')))
    rm = nodes.get('/reserved-memory', {})
    rac, rsc = integer(rm, '#address-cells', ac), integer(rm, '#size-cells', sc)
    dynamic_details = []
    for path, props in nodes.items():
        if path.startswith('/reserved-memory/') and path.count('/') == 2 and \
                props.get('status') != b'disabled\0' and 'size' in props and 'reg' not in props:
            dynamic_details.append(dict(name=path, size=integer(props, 'size'),
                                        alignment=integer(props, 'alignment')))
    psci = nodes.get('/psci', {})
    fragments = [props for path, props in nodes.items() if path.startswith('/fragment@')]
    fragment_targets = [integer(props, 'target') for props in fragments if 'target' in props]
    return dict(model=text(root, 'model'), compatible=text(root, 'compatible').split('\0'),
                memory=memories, fixed_reservations=fixed, dynamic_reservations=dynamic_details,
                mblock_info_present='mblock_info' in nodes.get('/memory', {}),
                cpu_count=len(cpus), cpu_compatible=sorted(set(cpus)),
                gic_count=len(gics), gic_compatible=[text(g, 'compatible') for g in gics], gic_reg=gic_regs,
                gic_redistributor_regions=[integer(g, '#redistributor-regions') for g in gics],
                timer_count=len(timers), timer_clock_frequency_fdt=[integer(t, 'clock-frequency') for t in timers],
                psci_method=text(psci, 'method'),
                chosen_bootargs_present='bootargs' in chosen,
                chosen_initrd_properties=sorted(k for k in ('linux,initrd-start', 'linux,initrd-end') if k in chosen),
                chosen_kaslr_seed_bytes=len(chosen.get('kaslr-seed', b'')),
                overlay_fragment_nodes=len(fragments), overlay_target_properties=len(fragment_targets),
                overlay_target_values=sorted(set(fragment_targets)),
                overlay_fragments_without_target=sum('target' not in props for props in fragments),
                overlay_symbols_properties=len(nodes.get('/__symbols__', {})),
                overlay_fixups_properties=len(nodes.get('/__fixups__', {})),
                overlay_local_fixups_properties=len(nodes.get('/__local_fixups__', {})),
                fdt_reservation_map_entries=len(reservations))


def find_fdts(blob):
    """Return structurally valid FDT blobs found in a bounded image."""
    found, pos = [], 0
    while True:
        pos = blob.find(b'\xd0\x0d\xfe\xed', pos)
        if pos < 0:
            return found
        if pos + 8 <= len(blob):
            size = struct.unpack_from('>I', blob, pos + 4)[0]
            if 40 <= size <= len(blob) - pos:
                candidate = blob[pos:pos + size]
                try:
                    summary = _fdt_summary(candidate)
                except (ValueError, KeyError, struct.error, UnicodeError):
                    pass
                else:
                    found.append(dict(offset=pos, size=size, fdt_sha256=sha256(candidate), **summary))
        pos += 4


def parse_android_boot_v2(blob):
    if len(blob) < 1660 or blob[:8] != b'ANDROID!':
        raise ValueError('invalid/truncated Android boot image')
    fields = struct.unpack_from('<10I', blob, 8)
    kernel_size, kernel_addr, ramdisk_size, ramdisk_addr, second_size, second_addr, tags_addr, page_size, version, os_version = fields
    if version != 2 or page_size < 512 or page_size & (page_size - 1):
        raise ValueError('unsupported Android boot header version/page size')
    recovery_dtbo_size = struct.unpack_from('<I', blob, 1632)[0]
    recovery_dtbo_offset = struct.unpack_from('<Q', blob, 1636)[0]
    header_size = struct.unpack_from('<I', blob, 1644)[0]
    dtb_size, dtb_addr = struct.unpack_from('<II', blob, 1648)
    align = lambda value: (value + page_size - 1) & -page_size
    kernel_off = page_size
    ramdisk_off = align(kernel_off + kernel_size)
    second_off = align(ramdisk_off + ramdisk_size)
    if recovery_dtbo_size:
        if recovery_dtbo_offset < align(second_off + second_size) or recovery_dtbo_offset + recovery_dtbo_size > len(blob):
            raise ValueError('Android recovery_dtbo bounds invalid')
        recovery_dtbo = parse_dt_table(blob[recovery_dtbo_offset:recovery_dtbo_offset + recovery_dtbo_size])
        dtb_off = align(recovery_dtbo_offset + recovery_dtbo_size)
    else:
        recovery_dtbo = None
        dtb_off = align(second_off + second_size)
    if not kernel_size or not ramdisk_size or header_size < 1660 or header_size > page_size or \
            dtb_size < 40 or dtb_off + dtb_size > len(blob):
        raise ValueError('Android boot image payload bounds invalid')
    embedded = blob[dtb_off:dtb_off + dtb_size]
    if embedded[:4] == b'\xd7\xb7\xab\x1e':
        dtb_table = parse_dt_table(embedded)
        if len(dtb_table['entries']) != 1:
            raise ValueError('Android boot image DTB table must contain one base tree')
        tree = dtb_table['entries'][0]
    elif embedded[:4] == b'\xd0\x0d\xfe\xed':
        fdt_size = struct.unpack_from('>I', embedded, 4)[0]
        if fdt_size > len(embedded):
            raise ValueError('Android boot image FDT exceeds declared DTB region')
        tree = dict(size=fdt_size, fdt_sha256=sha256(embedded[:fdt_size]), **_fdt_summary(embedded[:fdt_size]))
        dtb_table = None
    else:
        raise ValueError('Android boot image does not contain a recognized FDT/DT table')
    return dict(header_version=version, page_size=page_size, os_version_packed=os_version,
                kernel_size=kernel_size, kernel_addr=kernel_addr, ramdisk_size=ramdisk_size,
                ramdisk_addr=ramdisk_addr, second_size=second_size, tags_addr=tags_addr,
                recovery_dtbo_size=recovery_dtbo_size, recovery_dtbo_offset=recovery_dtbo_offset,
                recovery_dtbo=recovery_dtbo, header_size=header_size,
                dtb_size=dtb_size, dtb_addr=dtb_addr, dtb_offset=dtb_off, dtb_table=dtb_table,
                dtb_fdt_size=tree['size'], dtb_fdt_sha256=tree['fdt_sha256'],
                cmdline=blob[64:576].split(b'\0', 1)[0].decode('ascii', 'replace'), fdt=tree)


def parse_lk_entry_stub(blob):
    """Audit the fixed early AArch32 LK copy/entry stub, not its later handoff."""
    if len(blob) < 0x330 or struct.unpack_from('<I', blob)[0] != 0x58881688:
        raise ValueError('invalid/truncated cannong LK header/stub')
    image_size, = struct.unpack_from('<I', blob, 4)
    if image_size != 0x164cac:
        raise ValueError('unrecognized LK early-stub copy size')
    offsets = (0x200, 0x22c, 0x230, 0x234, 0x238, 0x23c,
               0x258, 0x25c, 0x264, 0x26c, 0x310)
    words = {offset: struct.unpack_from('<I', blob, offset)[0] for offset in offsets}
    expected = {0x22c: 0xee110f10, 0x230: 0xe3c00a0b, 0x234: 0xe3c00005,
                0x238: 0xe3800002, 0x23c: 0xee010f10, 0x258: 0xe4903004,
                0x25c: 0xe4813004, 0x264: 0x1afffffb, 0x26c: 0xe12fff10}
    if any(words[offset] != value for offset, value in expected.items()):
        raise ValueError('LK early entry instruction sequence differs from audited image')
    branch = words[0x200]
    branch_target = 0x200 + 8 + ((branch & 0xffffff) << 2)
    if branch >> 24 != 0xea or branch_target != 0x224:
        raise ValueError('LK early branch does not target audited entry stub')
    debug_word, copy_target, copy_end, post_copy_target = struct.unpack_from('<4I', blob, 0x270)
    if (debug_word, copy_target, copy_end, post_copy_target) != \
            (0x4c400020, 0x4c400000, 0x4c564cac, 0x4c400080):
        raise ValueError('LK early stub literal values differ from audited image')
    blx = words[0x310]
    if blx >> 28 != 0xf or ((blx >> 25) & 7) != 5:
        raise ValueError('LK early C-entry branch is not ARM BLX immediate')
    imm = ((blx & 0xffffff) << 2) | (((blx >> 24) & 1) << 1)
    if imm & (1 << 25):
        imm -= 1 << 26
    c_entry_raw = 0x310 + 8 + imm
    copy_bytes = copy_end - copy_target
    if copy_bytes != image_size or c_entry_raw < 0x200 or c_entry_raw >= 0x200 + copy_bytes:
        raise ValueError('LK copy window does not contain its early C entry')
    return dict(raw_stub_offset='0x200', instruction_set='AArch32 ARM, then BLX to Thumb C entry',
                initial_exception_level=None, final_exception_level=None,
                sctlr_el1_or_el2_state=None, sctlr_bits_cleared_mask='0xb005',
                sctlr_bits_set_mask='0x2',
                sctlr_target_register='CP15 SCTLR; exact EL mapping is not proven',
                copy_source_raw_offset='0x200', copy_target_pa=hex(copy_target),
                copy_size=hex(copy_bytes), copy_end_exclusive=hex(copy_end),
                post_copy_branch_pa=hex(post_copy_target), c_entry_raw_offset=hex(c_entry_raw),
                c_entry_pa=hex(copy_target + c_entry_raw - 0x200),
                final_linux_entry_confirmed=False, final_x0_x3=None,
                final_wdt_l2_cache_mmu_sequence_confirmed=False,
                final_psci_smc_confirmed=False)


def parse_dt_table(blob):
    if len(blob) < 32 or struct.unpack_from('>I', blob)[0] != DT_TABLE_MAGIC:
        raise ValueError('invalid Android DT table magic/header')
    magic, total, header_size, entry_size, count, entries_off, page_size, version = struct.unpack_from('>8I', blob)
    payload_floor = entries_off + count * entry_size
    if total > len(blob) or total < header_size or header_size < 32 or entry_size < 32 or \
            count > 4096 or entries_off < header_size or entries_off + count * entry_size > total or \
            not page_size or page_size & (page_size - 1):
        raise ValueError('invalid Android DT table bounds')
    entries = []
    for index in range(count):
        pos = entries_off + index * entry_size
        size, offset, ident, rev, *custom = struct.unpack_from('>8I', blob, pos)
        if size < 40 or offset < max(header_size, payload_floor) or offset + size > total:
            raise ValueError('invalid Android DT table entry bounds')
        if any(not (offset + size <= old['offset'] or old['offset'] + old['size'] <= offset) for old in entries):
            raise ValueError('overlapping Android DT table entries')
        data = blob[offset:offset + size]
        summary = _fdt_summary(data)
        entries.append(dict(index=index, size=size, offset=offset, id=ident, revision=rev,
                            custom=custom, fdt_sha256=sha256(data), **summary))
    return dict(total_size=total, header_size=header_size, entry_size=entry_size,
                entry_count=count, entries_offset=entries_off, page_size=page_size,
                version=version, entries=entries)


def inspect_images(images_dir):
    """Inspect only named boot-chain files; deliberately ignores super/userdata."""
    images_dir = Path(images_dir).resolve()
    if not images_dir.is_relative_to(Path(__file__).resolve().parents[2]):
        raise ValueError('firmware input must stay inside the current workspace')
    names = ('lk.img', 'boot.img', 'dtbo.img', 'recovery.img', 'preloader_cannong.bin')
    files, contents = {}, {}
    for name in names:
        path = images_dir / name
        if not path.is_file():
            files[name] = dict(present=False)
            continue
        size = path.stat().st_size
        if size > MAX_IMAGE:
            raise ValueError('selected image exceeds inspection cap: ' + name)
        data = path.read_bytes()
        contents[name] = data
        files[name] = dict(present=True, size_bytes=size, sha256=sha256(data))
    if not all(name in contents for name in ('lk.img', 'boot.img', 'dtbo.img', 'recovery.img')):
        raise ValueError('required boot-chain image missing')
    lk_fdts = find_fdts(contents['lk.img'])
    lk_stub = parse_lk_entry_stub(contents['lk.img'])
    lk_stub['source_image_sha256'] = files['lk.img']['sha256']
    boot = parse_android_boot_v2(contents['boot.img'])
    recovery = parse_android_boot_v2(contents['recovery.img'])
    dtbo = parse_dt_table(contents['dtbo.img'])
    return dict(files=files, lk=dict(valid_fdt_candidates=lk_fdts,
                                    static_entry_stub=lk_stub), boot=boot,
                recovery=recovery, dtbo=dtbo,
                interpretation_limits=['LK FDT bytes do not prove active LK FDT or entry state',
                    'Android boot load addresses do not define custom XNU handoff ownership',
                    'static images do not expose live EL/MMU/cache/MPIDR/GIC/timer register state'])


def validate_record(record):
    """Validate tracked text evidence; observations never qualify the handoff."""
    if not isinstance(record, dict) or record.get('schema_version') != 1 or \
            record.get('status') != 'OBSERVED_ONLY' or record.get('jump_authorized') is not False:
        raise ValueError('stock firmware evidence must remain OBSERVED_ONLY and jump-disabled')
    package = record.get('package', {})
    if (package.get('device'), package.get('build_number'), package.get('userdata_version')) != \
            ('cannong', 'V14.0.4.0.SJEMIXM', '20231020.0000.00'):
        raise ValueError('stock firmware identity does not match recorded cannong package')
    files = record.get('files', {})
    allow = {'lk.img', 'boot.img', 'dtbo.img', 'recovery.img', 'preloader_cannong.bin'}
    if set(files) != allow:
        raise ValueError('stock evidence file set must contain only selected boot-chain files')
    for name, item in files.items():
        if not isinstance(item, dict) or type(item.get('size_bytes')) is not int or item['size_bytes'] <= 0 or \
                not re.fullmatch(r'[0-9a-f]{64}', str(item.get('sha256', ''))) or \
                not re.fullmatch(r'[0-9a-f]{32}', str(item.get('manifest_md5', ''))) or \
                item.get('manifest_md5_verified') is not True:
            raise ValueError('invalid stock image size/hash: ' + name)
    base = record.get('stock_fdt', {})
    if base.get('sha256') != record.get('comparisons', {}).get('prebuilt_dtb_fdt_sha256') or \
            base.get('sha256') != record.get('lk', {}).get('embedded_fdt_sha256') or \
            base.get('sha256') != record.get('boot', {}).get('embedded_fdt_sha256') or \
            base.get('sha256') != record.get('recovery', {}).get('embedded_fdt_sha256'):
        raise ValueError('stock LK/boot/recovery/base prebuilt FDT digests disagree')
    if base.get('model') != 'MT6853' or base.get('memory') != [dict(base=0x40000000, size=0x3e605000)] or \
            base.get('fixed_reservations') or len(base.get('dynamic_reservations', [])) != 9:
        raise ValueError('stock base FDT structural observations conflict')
    overlay = record.get('dtbo', {})
    if overlay.get('embedded_fdt_sha256') != record.get('comparisons', {}).get('prebuilt_dtbo_fdt_sha256') or \
            overlay.get('embedded_fdt_sha256') != record.get('recovery', {}).get('recovery_overlay_fdt_sha256'):
        raise ValueError('stock and prebuilt DTBO/recovery overlay digests disagree')
    if (overlay.get('fragment_nodes'), overlay.get('fragment_target_properties'),
            overlay.get('fragment_target_values'), overlay.get('fragments_without_target'),
            overlay.get('symbols_properties'), overlay.get('fixups_properties'),
            overlay.get('local_fixups_properties'), overlay.get('merge_or_target_resolution_verified')) != \
            (361, 65, [0xffffffff], 296, 124, 62, 0, False):
        raise ValueError('stock DTBO overlay structure/qualification observations conflict')
    if (overlay.get('fragment_nodes'), overlay.get('fragment_target_properties'),
            overlay.get('fragment_target_values'), overlay.get('fragments_without_target'),
            overlay.get('symbols_properties'), overlay.get('fixups_properties'),
            overlay.get('local_fixups_properties'), overlay.get('merge_or_target_resolution_verified')) != \
            (361, 65, [0xffffffff], 296, 124, 62, 0, False):
        raise ValueError('stock DTBO overlay structure/qualification observations conflict')
    if (overlay.get('fragment_nodes'), overlay.get('fragment_target_properties'),
            overlay.get('fragment_target_values'), overlay.get('fragments_without_target'),
            overlay.get('symbols_properties'), overlay.get('fixups_properties'),
            overlay.get('local_fixups_properties'), overlay.get('merge_or_target_resolution_verified')) != \
            (361, 65, [0xffffffff], 296, 124, 62, 0, False):
        raise ValueError('stock DTBO overlay structure/qualification observations conflict')
    if (overlay.get('fragment_nodes'), overlay.get('fragment_target_properties'),
            overlay.get('fragment_target_values'), overlay.get('fragments_without_target'),
            overlay.get('symbols_properties'), overlay.get('fixups_properties'),
            overlay.get('local_fixups_properties'), overlay.get('merge_or_target_resolution_verified')) != \
            (361, 65, [0xffffffff], 296, 124, 62, 0, False):
        raise ValueError('stock DTBO overlay structure/qualification observations conflict')
    adb = record.get('comparisons', {}).get('adb_recovery_fdt', {})
    if adb.get('memory') == base.get('memory') or adb.get('fdt_sha256') == base.get('sha256') or \
            adb.get('model') != 'MT6853T' or adb.get('fixed_reservations') != 21 or \
            adb.get('dynamic_reservations') != 11:
        raise ValueError('distinct stock baseline and ADB recovery snapshots were conflated')
    if record.get('lk', {}).get('entry_state_confirmed') is not False or \
            not record.get('remaining_blockers'):
        raise ValueError('static firmware evidence cannot claim LK entry qualification')
    stub = record.get('lk', {}).get('static_entry_stub', {})
    if (stub.get('source_image_sha256'), stub.get('instruction_set'),
            stub.get('sctlr_bits_cleared_mask'), stub.get('sctlr_bits_set_mask'),
            stub.get('copy_target_pa'), stub.get('copy_size'), stub.get('copy_end_exclusive'),
            stub.get('post_copy_branch_pa'), stub.get('c_entry_raw_offset'), stub.get('c_entry_pa'),
            stub.get('final_linux_entry_confirmed'), stub.get('final_x0_x3'),
            stub.get('initial_exception_level'), stub.get('final_exception_level'),
            stub.get('final_wdt_l2_cache_mmu_sequence_confirmed'), stub.get('final_psci_smc_confirmed')) != \
            (files['lk.img']['sha256'], 'AArch32 ARM, then BLX to Thumb C entry',
             '0xb005', '0x2', '0x4c400000', '0x164cac', '0x4c564cac',
             '0x4c400080', '0x26790', '0x4c426590', False, None, None, None, False, False):
        raise ValueError('LK early-stub evidence missing or overclaims final handoff')
    lk2 = record.get('scatter', {}).get('partitions', {}).get('lk2', [])
    if not lk2 or any(item.get('file_name') != 'lk.img' for item in lk2):
        raise ValueError('scatter must record that lk2 uses the lk.img package file')
    if record.get('boot', {}).get('ramdisk_addr') != adb.get('initrd', {}).get('start'):
        raise ValueError('boot-header ramdisk base differs from recorded recovery initrd base')
    allocations = adb.get('mblock_allocations', {})
    for key, field in (('kernel_addr_mb', 'kernel_addr'), ('dtb_kernel_addr_mb', 'dtb_addr'),
                       ('ramdisk_addr_mb', 'ramdisk_addr')):
        if allocations.get(key, {}).get('base') != record.get('boot', {}).get(field):
            raise ValueError('Android boot header address differs from observed recovery mblock: ' + key)
    return dict(status='OBSERVED_ONLY', package=package['build_number'],
                selected_images=len(files), stock_fdt_matches_prebuilt=True,
                recovery_overlay_matches_prebuilt=True, lk_entry_qualified=False,
                lk_early_stub=stub, jump_authorized=False,
                remaining_blockers=record['remaining_blockers'])


def load_record(path):
    return validate_record(json.loads(Path(path).read_text()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--images-dir', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(inspect_images(args.images_dir), indent=2))


if __name__ == '__main__':
    raise SystemExit(main())

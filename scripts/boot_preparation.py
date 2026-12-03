"""Offline Apple ADT / memory / LK contracts. Never authorizes a kernel jump."""
import hashlib
import json
from pathlib import Path
import re
import struct
import tomllib

PAGE = 4096
BOOT_ARGS = struct.Struct('<HH4x10QI4xQI608s4x2Q')
ROLES = ('lk_resident', 'shim', 'payload', 'fdt', 'xnu_memory', 'kernel', 'adt', 'boot_args')
CHILDREN = ('kernel', 'adt', 'boot_args')
REVIEWS = {
    'adt': {'boot_cpu', 'timebase', 'gic_binding', 'early_platform', 'identity', 'entropy', 'nvram_proxy'},
    'memory': {'system_ram_snapshot', 'dynamic_reservations', 'physical_alignment', 'ownership_across_lk'},
    'lk': {'entry_snapshot', 'physical_placement', 'dtb_initrd_handoff', 'cache_transition', 'watchdog_diagnostics', 'recovery'},
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def align(n, step=PAGE):
    return (n + step - 1) & -step


def bounded(root, path):
    p = (root / path).resolve()
    if not p.is_relative_to(root.resolve()):
        raise ValueError('input path escapes its declared workspace')
    return p


def fdt_nodes(blob):
    """Strict v17 FDT reader, including the header's reservation map."""
    if len(blob) < 40:
        raise ValueError('truncated FDT header')
    magic, total, so, names, reserve, version, compatible, _, ns, ss = struct.unpack_from('>10I', blob)
    if magic != 0xd00dfeed or version != 17 or compatible > 17 or not 40 <= total <= len(blob):
        raise ValueError('invalid FDT header')
    if so & 3 or reserve & 7 or min(so, names, reserve) < 40 or so + ss > total or names + ns > total:
        raise ValueError('invalid FDT block bounds')
    stack, nodes, at, limit = [], {}, so, so + ss
    while at + 4 <= limit:
        token, = struct.unpack_from('>I', blob, at); at += 4
        if token == 1:
            end = blob.find(b'\0', at, limit)
            if end < 0 or len(stack) >= 64:
                raise ValueError('invalid FDT node')
            name = blob[at:end].decode('ascii')
            if '/' in name or (not stack and name):
                raise ValueError('invalid FDT node name')
            path = ('/' + '/'.join(stack[1:] + [name])) if stack else '/'
            if path in nodes or len(nodes) > 65536:
                raise ValueError('duplicate/excess FDT node')
            nodes[path] = {}; stack.append(name); at = align(end + 1, 4)
        elif token == 2:
            if not stack: raise ValueError('unbalanced FDT')
            stack.pop()
        elif token == 3:
            if not stack or at + 8 > limit: raise ValueError('FDT property without node')
            length, offset = struct.unpack_from('>II', blob, at); at += 8
            end = blob.find(b'\0', names + offset, names + ns) if offset < ns else -1
            if end < 0 or end == names + offset or at + length > limit:
                raise ValueError('truncated FDT property or empty property name')
            key = blob[names + offset:end].decode('ascii')
            path = '/' + '/'.join(stack[1:])
            if key in nodes[path]: raise ValueError('duplicate FDT property')
            nodes[path][key] = blob[at:at + length]; at = align(at + length, 4)
        elif token == 9:
            if stack or '/' not in nodes: raise ValueError('incomplete FDT')
            reserved = []
            while reserve + 16 <= total:
                base, size = struct.unpack_from('>QQ', blob, reserve); reserve += 16
                if not base and not size:
                    blocks = [('header', 0, 40), ('structure', so, so + ss),
                              ('strings', names, names + ns),
                              ('reservation map', struct.unpack_from('>I', blob, 16)[0], reserve)]
                    for index, (left_name, left_start, left_end) in enumerate(blocks):
                        for right_name, right_start, right_end in blocks[index + 1:]:
                            if left_start < right_end and right_start < left_end:
                                raise ValueError('overlapping FDT ' + left_name + ' and ' + right_name + ' blocks')
                    return nodes, reserved
                if base + size >= 1 << 64: raise ValueError('FDT reservation overflow')
                reserved.append(dict(base=base, size=size))
            raise ValueError('unterminated FDT reservation map')
        elif token != 4:
            raise ValueError('unknown FDT token')
    raise ValueError('missing FDT end')


def cells(raw):
    if len(raw) % 4: raise ValueError('partial FDT cell')
    return [int.from_bytes(raw[i:i + 4], 'big') for i in range(0, len(raw), 4)]


def ranges(raw, ac, sc):
    if ac not in (1, 2) or sc not in (0, 1, 2): raise ValueError('unsupported FDT cells')
    stride = 4 * (ac + sc)
    if len(raw) % stride: raise ValueError('partial FDT register tuple')
    return [dict(base=int.from_bytes(raw[i:i + ac * 4], 'big'),
                 size=int.from_bytes(raw[i + ac * 4:i + stride], 'big')) for i in range(0, len(raw), stride)]


def recovery_initrd(chosen):
    start = chosen['linux,initrd-start']
    end = chosen['linux,initrd-end']
    if len(start) not in (4, 8) or len(end) != len(start):
        raise ValueError('inconsistent recovery initrd pointer widths')
    first = int.from_bytes(start, 'big')
    limit = int.from_bytes(end, 'big')
    if limit <= first:
        raise ValueError('empty or inverted recovery initrd')
    return dict(start=first, end_exclusive=limit, property_bytes=len(start))


def recovery_mblocks(raw, fixed):
    """Decode only the record layout cross-checked in the pinned recovery FDT."""
    if len(raw) != 22552 or struct.unpack_from('<III', raw, 3080) != (0x99999999, 2, 31):
        raise ValueError('unexpected recovery mblock table')
    records = {}
    for offset in range(3096, 3096 + 31 * 152, 152):
        base, size = struct.unpack_from('<QQ', raw, offset)
        label = raw[offset + 20:offset + 148].split(b'\0', 1)[0].decode('ascii')
        if not label or label in records or not size:
            raise ValueError('invalid recovery mblock record')
        records[label] = dict(base=base, size=size)
    for region in fixed:
        label = region['name'].rsplit('/', 1)[1].split('-', 2)[2]
        if records.get(label) != dict(base=region['base'], size=region['size']):
            raise ValueError('mblock disagrees with reserved-memory: ' + label)
    return records


def parse_proc_iomem_system_ram(text):
    """Parse top-level Linux System RAM rows as inclusive ranges."""
    result = []
    for line in text.splitlines():
        if 'System RAM' not in line:
            continue
        match = re.fullmatch(r'([0-9a-fA-F]+)-([0-9a-fA-F]+) : System RAM', line)
        if not match:
            raise ValueError('malformed /proc/iomem System RAM row')
        start, last = (int(value, 16) for value in match.groups())
        if last < start or last >= 1 << 64:
            raise ValueError('invalid /proc/iomem System RAM range')
        result.append(dict(base=start, size=last - start + 1))
    if not result:
        raise ValueError('/proc/iomem has no System RAM rows')
    previous_end = -1
    for item in result:
        start, end = interval(item, 'System RAM')
        if start < previous_end:
            raise ValueError('/proc/iomem System RAM rows overlap or are unsorted')
        previous_end = end
    return result


def validate_adb_snapshot(snapshot, observed_fdt=None):
    """Validate read-only Linux/recovery observations without treating them as LK state."""
    if not isinstance(snapshot, dict):
        raise ValueError('ADB snapshot must be an object')
    if snapshot.get('schema_version') != 1 or snapshot.get('scope') != 'linux-recovery-only':
        raise ValueError('ADB snapshot schema/scope is not recognized')
    fdt = snapshot.get('fdt', {})
    if not isinstance(fdt, dict): raise ValueError('ADB snapshot FDT record must be an object')
    sha = fdt.get('sha256', '')
    if not isinstance(sha, str) or len(sha) != 64 or any(c not in '0123456789abcdef' for c in sha):
        raise ValueError('invalid ADB snapshot FDT digest')
    if type(fdt.get('bytes')) is not int or fdt['bytes'] < 40:
        raise ValueError('invalid ADB snapshot FDT length')
    hardware = fdt.get('hardware')
    if not isinstance(hardware, dict) or not isinstance(hardware.get('memory'), list) or not hardware['memory'] or \
            not isinstance(hardware.get('fixed_reservations'), list) or \
            not isinstance(hardware.get('dynamic_reservations'), list) or \
            not isinstance(hardware.get('cpus'), list) or \
            type(hardware.get('gic_redistributor_regions')) is not int or \
            type(hardware.get('gic_stride_declared')) is not bool or \
            type(hardware.get('timer_frequency_fdt')) is not int or \
            hardware.get('model') != 'MT6853T' or \
            hardware.get('compatible') != ['mediatek,MT6853']:
        raise ValueError('ADB snapshot FDT identity mismatch')
    platform = fdt.get('gic_timer_platform')
    if not isinstance(platform, dict) or platform.get('schema_version') != 1 or \
            platform.get('status') != 'OBSERVED_ONLY' or platform.get('runtime_qualified') is not False:
        raise ValueError('ADB FDT GIC/timer platform record is missing or overqualified')
    gic, timer = platform.get('gic'), platform.get('timer')
    if not isinstance(gic, dict) or not isinstance(timer, dict) or \
            gic.get('count') != 1 or gic.get('compatible') != ['arm,gic-v3'] or \
            gic.get('reg') != hardware.get('gic_reg') or \
            gic.get('redistributor_regions') != hardware.get('gic_redistributor_regions') or \
            gic.get('redistributor_stride_present') != hardware.get('gic_stride_declared') or \
            not isinstance(gic.get('interrupt_cells'), int) or gic['interrupt_cells'] <= 0 or \
            gic.get('interrupt_controller_present') is not True or \
            timer.get('count') != 1 or timer.get('compatible') != ['arm,armv8-timer'] or \
            timer.get('clock_frequency_fdt_hz') != hardware.get('timer_frequency_fdt') or \
            timer.get('interrupt_cells') != hardware.get('timer_interrupts') or \
            timer.get('interrupt_parent_matches_gic') is not True or \
            timer.get('usable_as_xnu_timebase') is not False or \
            platform.get('qualifications') != dict(gic_mmio_access=False,
                timer_counter_frequency_measured=False, xnu_timebase_semantics=False):
        raise ValueError('ADB FDT GIC/timer platform values disagree with hardware record')
    channels = fdt.get('diagnostic_channels')
    if not isinstance(channels, dict) or channels.get('schema_version') != 1 or \
            channels.get('status') != 'OBSERVED_ONLY' or channels.get('fdt_sha256') != sha or \
            channels.get('writable_marker_qualified') is not False:
        raise ValueError('ADB diagnostic-channel evidence is missing, mismatched, or overqualified')
    if channels.get('console_arguments') != ['tty0', 'ttyS0,921600n1'] or channels.get('stdout_path') is not None:
        raise ValueError('ADB console-path observation differs from the recovery FDT')
    serial = channels.get('serial_candidates')
    if not isinstance(serial, list) or [(item.get('path'), item.get('reg')) for item in serial] != [
            ('/serial@11002000', [dict(base=0x11002000, size=0x1000)]),
            ('/serial@11003000', [dict(base=0x11003000, size=0x1000)])] or \
            any(item.get('compatible') != ['mediatek,mt6577-uart'] or
                item.get('clock_names') != ['baud', 'bus'] or
                item.get('status_property_present') is not False or
                item.get('pinctrl_properties') != [] for item in serial) or \
            channels.get('serial_aliases') != {}:
        raise ValueError('ADB serial candidates differ from the observed MT6853 FDT')
    pstore = channels.get('mediatek_pstore')
    if not isinstance(pstore, list) or len(pstore) != 1 or pstore[0].get('reg') != [
            dict(base=0x4d010000, size=0xe0000)] or pstore[0].get('no_map') is not True:
        raise ValueError('ADB pstore reservation differs from the observed FDT')
    framebuffer = channels.get('framebuffer_candidates')
    if not isinstance(framebuffer, list) or len(framebuffer) != 1 or \
            framebuffer[0].get('path') != '/reserved-memory/mblock-20-framebuffer' or \
            framebuffer[0].get('compatible') != 'mediatek,framebuffer' or \
            framebuffer[0].get('reg') != [dict(base=0x7be80000, size=0x1d80000)] or \
            framebuffer[0].get('status_property_present') is not False or \
            framebuffer[0].get('no_map') is not False:
        raise ValueError('ADB framebuffer reservation differs from the observed FDT')
    capture = snapshot.get('capture', {})
    if not isinstance(capture, dict): raise ValueError('ADB snapshot capture metadata must be an object')
    if capture.get('bootmode') != 'recovery' or capture.get('product_device') != 'cannon' or \
            capture.get('board_platform') != 'mt6853' or capture.get('shell_uid') != 0:
        raise ValueError('ADB snapshot does not match the identified root recovery target')
    if observed_fdt is not None:
        if digest(observed_fdt) != sha or len(observed_fdt) != fdt['bytes'] or extract_fdt(observed_fdt) != hardware:
            raise ValueError('provided recovery FDT differs from recorded ADB snapshot')
        if extract_gic_timer_fdt(observed_fdt) != platform:
            raise ValueError('provided recovery FDT GIC/timer nodes differ from their record')
        if summarize_diagnostic_channels(observed_fdt) != channels:
            raise ValueError('provided recovery FDT diagnostic channels differ from their record')
    ram = snapshot.get('proc_iomem_system_ram', [])
    if not isinstance(ram, list) or not ram:
        raise ValueError('ADB snapshot lacks positive /proc/iomem RAM ranges')
    bank = interval(hardware['memory'][0], 'ADB snapshot DRAM')
    previous_end, total = -1, 0
    for item in ram:
        if not isinstance(item, dict): raise ValueError('ADB System RAM range must be an object')
        start, end = interval(item, 'ADB snapshot System RAM')
        if start < previous_end or start < bank[0] or end > bank[1]:
            raise ValueError('ADB snapshot System RAM is overlapping or outside its FDT bank')
        previous_end, total = end, total + item['size']
    if total != snapshot.get('proc_iomem_total_bytes'):
        raise ValueError('ADB snapshot /proc/iomem total mismatch')
    cpu = snapshot.get('linux_cpu', {})
    if not isinstance(cpu, dict): raise ValueError('ADB CPU observation must be an object')
    cpu_ids = cpu.get('online_ids')
    parts = cpu.get('part_by_processor')
    if cpu_ids != list(range(8)) or not isinstance(parts, dict) or \
            set(parts) != {str(i) for i in cpu_ids}:
        raise ValueError('ADB CPU online/topology observation is incomplete')
    part_by_compatible = {'arm,cortex-a55': 0xd05, 'arm,cortex-a76': 0xd0b}
    try:
        expected_parts = [part_by_compatible[item['compatible']] for item in hardware['cpus']]
    except (KeyError, TypeError):
        raise ValueError('ADB snapshot FDT has an unsupported CPU topology')
    if len(expected_parts) != len(cpu_ids):
        raise ValueError('Linux CPU count differs from the recovery FDT topology')
    if [parts[str(i)] for i in cpu_ids] != expected_parts:
        raise ValueError('Linux CPU part IDs disagree with the recovery FDT topology')
    irqs = snapshot.get('linux_gic_irq_observations', [])
    if not isinstance(irqs, list) or not all(isinstance(item, dict) for item in irqs):
        raise ValueError('Linux GIC IRQ observations must be a list of objects')
    if not all(type(item.get('intid')) is int and isinstance(item.get('device'), str) and
               isinstance(item.get('controller'), str) for item in irqs):
        raise ValueError('Linux GIC IRQ observation has invalid fields')
    if {(item.get('intid'), item.get('device'), item.get('controller')) for item in irqs} != {
            (27, 'arch_timer', 'GICv3'), (265, 'mtk-clkevt', 'GICv3')}:
        raise ValueError('Linux GIC timer interrupt observations are incomplete')
    timer = snapshot.get('linux_timer', {})
    if not isinstance(timer, dict): raise ValueError('Linux timer observation must be an object')
    if timer.get('current_clocksource') != 'arch_sys_counter' or timer.get('counter_frequency_measured') is not False:
        raise ValueError('Linux timer observation overstates its frequency evidence')
    if snapshot.get('lk_handoff_qualified') is not False:
        raise ValueError('ADB snapshot cannot qualify LK handoff')
    return dict(status='OBSERVED_ONLY', scope='Linux recovery snapshot; not LK handoff evidence',
                fdt_sha256=sha, fdt_bytes=fdt['bytes'], dram_bank_bytes=bank[1] - bank[0],
                fixed_reservations=len(hardware['fixed_reservations']),
                dynamic_reservation_requests=len(hardware['dynamic_reservations']),
                capture_mode=capture['bootmode'], device_model=capture['product_model'],
                board_platform=capture['board_platform'], bootloader_property=capture['bootloader_property'],
                kernel_release=capture['kernel_release'],
                system_release=capture.get('system_release'),
                build_metadata_consistent=(str(capture.get('system_release')) in capture.get('build_fingerprint', '')),
                system_ram_ranges=len(ram), system_ram_total_bytes=total,
                online_cpus=cpu_ids, cpu_part_ids=parts,
                gic_redistributor_regions=hardware['gic_redistributor_regions'],
                gic_stride_declared=hardware['gic_stride_declared'],
                timer_fdt_frequency_hz=hardware['timer_frequency_fdt'],
                linux_clocksource=timer['current_clocksource'],
                timer_counter_frequency_measured=False,
                gic_linux_irq_observations=snapshot.get('linux_gic_irq_observations', []),
                fdt_gic_timer_platform=platform,
                diagnostic_channels=channels,
                capture=capture, fdt=fdt, system_ram_intervals=ram,
                linux_cpu=cpu, linux_timer=timer,
                blockers=['LK entry registers and physical placements are not observed',
                          'System RAM and reservations are from the currently running Linux recovery, not LK',
                          'Linux clocksource/FDT timer frequency do not measure XNU timebase semantics',
                          'GIC Linux IRQ routing does not qualify Apple ADT or XNU early interrupt support'])


def validate_fastboot_observation(observation):
    """Validate read-only LK Fastboot metadata; no image dump or handoff evidence."""
    if not isinstance(observation, dict) or observation.get('schema_version') != 1 or \
            observation.get('scope') != 'fastboot-readonly-metadata':
        raise ValueError('Fastboot observation schema/scope is not recognized')
    device = observation.get('device')
    slots = observation.get('slots')
    fetch = observation.get('fetch')
    partitions = observation.get('partitions')
    if not all(isinstance(item, dict) for item in (device, slots, fetch, partitions)):
        raise ValueError('Fastboot observation records must be objects')
    if device.get('product') != 'cannong' or device.get('kernel') != 'lk' or device.get('is_userspace') is not False:
        raise ValueError('Fastboot observation does not identify cannong LK')
    if type(device.get('unlocked')) is not bool or type(device.get('secure')) is not bool:
        raise ValueError('Fastboot lock/security state is invalid')
    if not all(isinstance(device.get(key), str) and device[key] for key in
               ('hardware_revision', 'bootloader_version_direct', 'bootloader_version_getvar_all')):
        raise ValueError('Fastboot hardware/bootloader version metadata is incomplete')
    expected_sizes = {'lk': 0x800000, 'lk2': 0x800000, 'boot': 0x4000000,
                      'dtbo': 0x2000000, 'recovery': 0x8000000, 'preloader': 0x400000}
    for name, size in expected_sizes.items():
        item = partitions.get(name)
        if not isinstance(item, dict) or item.get('size') != size or item.get('type') != 'raw data':
            raise ValueError('Fastboot partition metadata mismatch: ' + name)
    if type(slots.get('slot_count')) is not int or slots.get('slot_count') != 0 or \
            slots.get('current_slot_variable_supported') is not False or \
            slots.get('ab_suffixed_partitions_found') is not False:
        raise ValueError('Fastboot slot metadata differs from this device snapshot')
    queries = observation.get('partition_queries')
    if not isinstance(queries, dict) or queries.get('dtb_partition_size_variable_supported') is not False or \
            not isinstance(queries.get('unsupported_variables'), list) or not queries['unsupported_variables']:
        raise ValueError('Fastboot unsupported partition variables are not recorded')
    if fetch.get('attempted_partition') != 'lk' or fetch.get('supported') is not False or \
            not isinstance(fetch.get('error'), str) or not fetch['error'] or observation.get('images_read') != []:
        raise ValueError('Fastboot fetch result is invalid or claims an image was read')
    if observation.get('serial') != 'redacted' or observation.get('unlock_token') != 'redacted':
        raise ValueError('Fastboot observation must not store device identifiers or unlock tokens')
    return dict(status='OBSERVED_ONLY', product=device['product'], bootloader=device['kernel'],
                bootloader_version_direct=device['bootloader_version_direct'],
                bootloader_version_getvar_all=device['bootloader_version_getvar_all'],
                version_sources_match=device['bootloader_version_direct'] == device['bootloader_version_getvar_all'],
                unlocked=device['unlocked'], secure=device['secure'], hardware_revision=device['hardware_revision'],
                slots=slots, partitions=partitions, fetch_supported=False,
                fetch_error=fetch['error'], images_read=[],
                blockers=['Fastboot fetch is unsupported; no LK/boot/DTBO image was read',
                          'Fastboot variables do not expose LK entry registers or memory ownership'])


def extract_fdt(blob):
    nodes, reserved_map = fdt_nodes(blob)
    root = nodes['/']
    scalar = lambda props, key, default: int.from_bytes(props.get(key, struct.pack('>I', default)), 'big')
    ac, sc = scalar(root, '#address-cells', 2), scalar(root, '#size-cells', 1)
    memory = [r for p, n in nodes.items() if p.count('/') == 1 and n.get('device_type') == b'memory\0'
              for r in ranges(n['reg'], ac, sc)]
    rm = nodes.get('/reserved-memory', {})
    rac, rsc = scalar(rm, '#address-cells', ac), scalar(rm, '#size-cells', sc)
    fixed, dynamic = [], []
    for path, props in nodes.items():
        if not path.startswith('/reserved-memory/') or path.count('/') != 2 or props.get('status') == b'disabled\0':
            continue
        if 'reg' in props:
            fixed.extend(dict(name=path, **r) for r in ranges(props['reg'], rac, rsc))
        elif 'size' in props:
            dynamic.append(dict(name=path, size=int.from_bytes(props['size'], 'big'),
                                alignment=int.from_bytes(props.get('alignment', b'\x00'), 'big'),
                                alloc_ranges=ranges(props.get('alloc-ranges', b''), rac, rsc)))
    cpu_nodes = nodes.get('/cpus', {})
    cpus = [dict(affinity=ranges(n['reg'], scalar(cpu_nodes, '#address-cells', 1), 0)[0]['base'],
                 compatible=n['compatible'].rstrip(b'\0').decode())
            for p, n in nodes.items() if p.startswith('/cpus/') and n.get('device_type') == b'cpu\0']
    gics = [(p, n) for p, n in nodes.items() if b'arm,gic-v3\0' in n.get('compatible', b'')]
    if len(memory) != 1 or len(gics) != 1 or len(cpus) != 8:
        raise ValueError('unexpected cannong recovery topology')
    gic_path, gic = gics[0]
    parent = nodes[gic_path.rsplit('/', 1)[0] or '/']
    timer = next(n for n in nodes.values() if b'arm,armv8-timer\0' in n.get('compatible', b''))
    chosen = nodes['/chosen']
    affinities = {n['phandle']: int.from_bytes(n['reg'], 'big') for p, n in nodes.items()
                  if p.startswith('/cpus/') and n.get('device_type') == b'cpu\0'}
    core_map = {p.removeprefix('/cpus/cpu-map/'): affinities[n['cpu']] for p, n in nodes.items()
                if p.startswith('/cpus/cpu-map/') and 'cpu' in n}
    if sorted(core_map.values()) != sorted(cpu['affinity'] for cpu in cpus):
        raise ValueError('incomplete or duplicate recovery CPU map')
    return dict(model=root['model'].rstrip(b'\0').decode(),
                compatible=root['compatible'].rstrip(b'\0').decode().split('\0'),
                recovery_initrd=recovery_initrd(chosen), cpu_map=core_map,
                recovery_mblocks=recovery_mblocks(nodes['/memory']['mblock_info'], fixed),
                boot_cpuid_phys_header=struct.unpack_from('>I', blob, 28)[0],
                kaslr_seed_bytes=len(chosen.get('kaslr-seed', b'')),
                gic_redistributor_regions=int.from_bytes(gic['#redistributor-regions'], 'big'),
                gic_stride_declared='redistributor-stride' in gic,
                memory=memory, fixed_reservations=fixed, dynamic_reservations=dynamic,
                header_reservations=reserved_map, cpus=cpus,
                gic_reg=ranges(gic['reg'], scalar(parent, '#address-cells', ac), scalar(parent, '#size-cells', sc)),
                timer_frequency_fdt=int.from_bytes(timer['clock-frequency'], 'big'),
                timer_interrupts=cells(timer['interrupts']),
                psci_method=nodes['/psci']['method'].rstrip(b'\0').decode())


def extract_gic_timer_fdt(blob):
    """Extract FDT-declared GIC/timer wiring without claiming runtime operation."""
    nodes, _ = fdt_nodes(blob)
    compatible = lambda props: props.get('compatible', b'').rstrip(b'\0').decode('ascii', 'replace').split('\0')
    gics = [(path, props) for path, props in nodes.items() if 'arm,gic-v3' in compatible(props)]
    timers = [(path, props) for path, props in nodes.items() if 'arm,armv8-timer' in compatible(props)]
    if len(gics) != 1 or len(timers) != 1:
        raise ValueError('FDT must contain exactly one GICv3 and one ARMv8 timer')
    gic_path, gic = gics[0]
    timer_path, timer = timers[0]
    parent = nodes.get(gic_path.rsplit('/', 1)[0] or '/', {})
    scalar = lambda props, key: int.from_bytes(props[key], 'big') if len(props.get(key, b'')) == 4 else None
    ac, sc = scalar(parent, '#address-cells'), scalar(parent, '#size-cells')
    if ac not in (1, 2) or sc not in (1, 2) or 'reg' not in gic:
        raise ValueError('GIC FDT address/size cells or reg are invalid')
    gic_reg = ranges(gic['reg'], ac, sc)
    if not gic_reg or any(item['size'] <= 0 or item['base'] + item['size'] >= 1 << 64 for item in gic_reg):
        raise ValueError('GIC FDT reg contains an empty or overflowing range')
    gic_phandle = scalar(gic, 'phandle')
    linux_phandle = scalar(gic, 'linux,phandle')
    if gic_phandle is not None and linux_phandle is not None and gic_phandle != linux_phandle:
        raise ValueError('GIC phandle properties disagree')
    if gic_phandle is None:
        gic_phandle = linux_phandle
    gic_cells = scalar(gic, '#interrupt-cells')
    regions = scalar(gic, '#redistributor-regions')
    stride_present = 'redistributor-stride' in gic
    stride = scalar(gic, 'redistributor-stride') if stride_present else None
    if stride_present and stride is None:
        raise ValueError('GIC redistributor-stride has invalid width')
    frequency = scalar(timer, 'clock-frequency')
    if frequency is None or frequency <= 0:
        raise ValueError('ARMv8 timer FDT clock-frequency is missing or invalid')
    interrupts_raw = timer.get('interrupts', b'')
    interrupts = cells(interrupts_raw)
    if not gic_cells or len(interrupts) == 0 or len(interrupts) % gic_cells:
        raise ValueError('timer interrupt cells do not match GIC #interrupt-cells')
    parent_raw = timer.get('interrupt-parent', b'')
    timer_parent = int.from_bytes(parent_raw, 'big') if len(parent_raw) == 4 else None
    if parent_raw and timer_parent is None:
        raise ValueError('timer interrupt-parent has invalid width')
    return dict(schema_version=1, status='OBSERVED_ONLY',
                gic=dict(path=gic_path, compatible=compatible(gic), count=len(gics),
                         phandle=gic_phandle, interrupt_cells=gic_cells,
                         interrupt_controller_present='interrupt-controller' in gic and
                         gic['interrupt-controller'] == b'', reg=gic_reg,
                         redistributor_regions=regions,
                         redistributor_regions_present=regions is not None,
                         redistributor_stride=stride,
                         redistributor_stride_present=stride_present),
                timer=dict(path=timer_path, compatible=compatible(timer), count=len(timers),
                           clock_frequency_fdt_hz=frequency,
                           interrupt_parent_phandle=timer_parent,
                           interrupt_parent_matches_gic=(timer_parent is not None and
                                                         gic_phandle is not None and
                                                         timer_parent == gic_phandle),
                           interrupt_cells=interrupts,
                           interrupt_count=len(interrupts) // gic_cells,
                           usable_as_xnu_timebase=False),
                runtime_qualified=False,
                qualifications=dict(gic_mmio_access=False, timer_counter_frequency_measured=False,
                                    xnu_timebase_semantics=False))


def summarize_diagnostic_channels(blob):
    """Record candidate output paths from an FDT; never treats them as writable/qualified."""
    nodes, _ = fdt_nodes(blob)
    root = nodes['/']
    scalar = lambda props, key, default: int.from_bytes(props.get(key, struct.pack('>I', default)), 'big')
    ac, sc = scalar(root, '#address-cells', 2), scalar(root, '#size-cells', 1)
    chosen = nodes.get('/chosen', {})
    bootargs = chosen.get('bootargs', b'').rstrip(b'\0').decode('ascii', 'replace')
    console_args = re.findall(r'(?:^|\s)console=([^\s]+)', bootargs)
    serial, pstore, framebuffers = [], [], []
    for path, props in nodes.items():
        compatible = props.get('compatible', b'').rstrip(b'\0').decode('ascii', 'replace').split('\0')
        parent = nodes.get(path.rsplit('/', 1)[0] or '/', {})
        if 'mediatek,mt6577-uart' in compatible and 'reg' in props:
            pac, psc = scalar(parent, '#address-cells', ac), scalar(parent, '#size-cells', sc)
            serial.append(dict(path=path, compatible=compatible,
                               reg=ranges(props['reg'], pac, psc),
                               clock_names=props.get('clock-names', b'').rstrip(b'\0').decode('ascii', 'replace').split('\0') if props.get('clock-names') else [],
                               status=props.get('status', b'').rstrip(b'\0').decode('ascii', 'replace') or None,
                               status_property_present='status' in props,
                               pinctrl_properties=sorted(k for k in props if k.startswith('pinctrl'))))
        if path.startswith('/reserved-memory/') and props.get('compatible') == b'mediatek,pstore\0' and 'reg' in props:
            rac, rsc = scalar(parent, '#address-cells', ac), scalar(parent, '#size-cells', sc)
            pstore.append(dict(path=path, compatible='mediatek,pstore',
                               reg=ranges(props['reg'], rac, rsc),
                               no_map='no-map' in props))
        if props.get('compatible') == b'mediatek,framebuffer\0' and 'reg' in props:
            rac, rsc = scalar(parent, '#address-cells', ac), scalar(parent, '#size-cells', sc)
            framebuffers.append(dict(path=path, compatible='mediatek,framebuffer',
                                     reg=ranges(props['reg'], rac, rsc),
                                     status=props.get('status', b'').rstrip(b'\0').decode('ascii', 'replace') or None,
                                     status_property_present='status' in props,
                                     no_map='no-map' in props))
    aliases = nodes.get('/aliases', {})
    return dict(schema_version=1, status='OBSERVED_ONLY', fdt_sha256=digest(blob),
                console_arguments=console_args,
                stdout_path=chosen.get('stdout-path', b'').rstrip(b'\0').decode('ascii', 'replace') or None,
                serial_candidates=serial,
                serial_aliases={k: v.rstrip(b'\0').decode('ascii', 'replace')
                                for k, v in aliases.items() if 'serial' in k.lower() or 'uart' in k.lower()},
                mediatek_pstore=pstore,
                framebuffer_candidates=framebuffers,
                writable_marker_qualified=False)


def marker_readiness(channels, *, fastboot_fetch_supported):
    """Conservative design decision based on FDT candidates and read-only fetch result."""
    if not isinstance(channels, dict) or channels.get('schema_version') != 1 or \
            channels.get('status') != 'OBSERVED_ONLY' or channels.get('writable_marker_qualified') is not False:
        raise ValueError('diagnostic channel evidence must remain observation-only')
    if type(fastboot_fetch_supported) is not bool:
        raise ValueError('Fastboot fetch status must be boolean')
    serial = channels.get('serial_candidates')
    if not isinstance(serial, list) or [(item.get('path'), item.get('reg')) for item in serial] != [
            ('/serial@11002000', [dict(base=0x11002000, size=0x1000)]),
            ('/serial@11003000', [dict(base=0x11003000, size=0x1000)])] or \
            channels.get('stdout_path') is not None or channels.get('serial_aliases') != {}:
        raise ValueError('UART output path is not a verified recovery-FDT candidate')
    pstore = channels.get('mediatek_pstore')
    if not isinstance(pstore, list) or len(pstore) != 1 or pstore[0].get('no_map') is not True or \
            pstore[0].get('reg') != [dict(base=0x4d010000, size=0xe0000)]:
        raise ValueError('pstore cannot be excluded from marker scratch use')
    framebuffers = channels.get('framebuffer_candidates')
    if not isinstance(framebuffers, list):
        raise ValueError('framebuffer candidates must remain a list')
    return dict(status='BLOCKED', marker_write_enabled=False,
                candidate='FDT-described MediaTek UART console; no register writes are enabled',
                proposed_text_protocol='CN-SHIM:v1:<stage>\\r\\n',
                console_arguments=channels.get('console_arguments', []),
                serial_candidates=channels.get('serial_candidates', []),
                framebuffer_candidates=framebuffers,
                pstore_reuse_allowed=False, fastboot_partition_fetch_supported=fastboot_fetch_supported,
                ram_readback_supported=False,
                blockers=['physical UART TX/RX/GND pin mapping and adapter capture are unconfirmed',
                          'ttyS0-to-FDT-node mapping and MT6853 UART register/clock initialization are not qualified for the shim',
                          'the mediatek,pstore range is reserved/no-map and is not an approved scratch marker area',
                          'the framebuffer range is reserved in FDT; LK display initialization and pixel format are not confirmed',
                          'no RAM readback interface is confirmed'] +
                         ([] if fastboot_fetch_supported else ['Fastboot fetch is unsupported; no RAM readback path is confirmed']))


def adt_node(name, properties=None, children=()):
    props = {'name': name.encode('ascii') + b'\0', **(properties or {})}
    if len(props) > 256 or len(children) > 256: raise ValueError('excess ADT entries')
    result = bytearray(struct.pack('<II', len(props), len(children)))
    for key, raw in props.items():
        if not key or len(key.encode('ascii')) > 31 or '\0' in key or len(raw) > 1048576:
            raise ValueError('invalid Apple ADT property')
        result.extend(struct.pack('<32sI', key.encode(), len(raw)))
        result.extend(raw); result.extend(bytes(-len(raw) % 4))
    return bytes(result) + b''.join(children)


def read_adt(blob):
    if not 8 <= len(blob) <= 4 * 1048576: raise ValueError('invalid ADT size')
    nodes = {}
    def visit(at, parent, depth):
        if depth > 32 or at + 8 > len(blob) or len(nodes) > 256: raise ValueError('truncated/excess ADT')
        np, nc = struct.unpack_from('<II', blob, at); at += 8
        if np > 256 or nc > 256: raise ValueError('excess ADT counts')
        props = {}
        for _ in range(np):
            if at + 36 > len(blob): raise ValueError('truncated ADT property header')
            key, size = struct.unpack_from('<32sI', blob, at); at += 36
            nul = key.find(b'\0')
            if nul <= 0 or any(key[nul:]) or size & 0x80000000 or at + align(size, 4) > len(blob):
                raise ValueError('invalid ADT property name/length')
            key = key[:nul].decode('ascii')
            if key in props: raise ValueError('duplicate ADT property')
            props[key] = blob[at:at + size]
            if any(blob[at + size:at + align(size, 4)]): raise ValueError('nonzero ADT padding')
            at += align(size, 4)
        name = props.get('name', b'')
        if not name.endswith(b'\0') or b'\0' in name[:-1] or b'/' in name: raise ValueError('invalid ADT node name')
        name = name[:-1].decode('ascii')
        path = '/' if depth == 0 else parent.rstrip('/') + '/' + name
        if not name or path in nodes: raise ValueError('duplicate/empty ADT node')
        nodes[path] = props
        for _ in range(nc): at = visit(at, path, depth + 1)
        return at
    if visit(0, '', 0) != len(blob): raise ValueError('trailing ADT bytes')
    return nodes


def candidate_adt(evidence):
    hw = evidence['hardware']
    cpus = [adt_node('cpu' + str(i), {'device_type': b'cpu\0', 'reg': struct.pack('<I', cpu['affinity']),
                                    'compatible': cpu['compatible'].encode() + b'\0'}) for i, cpu in enumerate(hw['cpus'])]
    # This is an address translation candidate derived solely from the two GIC
    # regions consumed by ArmCpu. It does NOT qualify the SoC-wide bus or the
    # third FDT GIC tuple. Do not copy Apple MMIO timer properties into this tree.
    regions = hw['gic_reg'][:2]
    base = min(r['base'] for r in regions)
    span = max(r['base'] + r['size'] for r in regions) - base
    gic = adt_node('intc', {'compatible': b'arm,gic-v3\0',
                          'reg': b''.join(struct.pack('<QQ', r['base'] - base, r['size']) for r in regions)})
    bus = adt_node('arm-io', {'device_type': b'arm-io\0', '#address-cells': struct.pack('<I', 2),
                            '#size-cells': struct.pack('<I', 2), 'ranges': struct.pack('<QQQ', 0, base, span)}, [gic])
    return adt_node('device-tree', {'model': b'Xiaomi Redmi Note 9T (cannong)\0',
                                   'compatible': b'xiaomi,cannong\0mediatek,MT6853\0'},
                    [adt_node('chosen', children=[adt_node('memory-map')]), adt_node('cpus', children=cpus),
                     bus, adt_node('psci', {'method': hw['psci_method'].encode() + b'\0'}),
                     adt_node('defaults'), adt_node('options')])


def adt_data_package(evidence, adt_report, memory_report, lk_report, linux_snapshot_report, fastboot_report):
    """Machine-readable ADT inputs split by evidence source and runtime gaps."""
    hw = evidence['hardware']
    confirmed = {
        'cpu_topology_from_recovery_fdt': {'cluster_map': hw['cpu_map'], 'cpus': hw['cpus']},
        'psci_from_recovery_fdt': {'method': hw['psci_method']},
        'gic_from_recovery_fdt': {
            'registers': hw['gic_reg'],
            'redistributor_regions': hw['gic_redistributor_regions'],
            'redistributor_stride_present': hw['gic_stride_declared'],
            'apple_adt_mapping': adt_report['gic_mapping'],
        },
        'gic_binding_from_local_mt6853_dts': {
            'compatible': 'arm,gic-v3',
            'third_register_label': 'INTPOL',
        },
        'timer_fdt_observation': {
            'frequency_hz': hw['timer_frequency_fdt'],
            'interrupt_cells': hw['timer_interrupts'],
            'usable_as_xnu_timebase': False,
            'apple_adt_mapping': adt_report['timer_mapping'],
        },
        'recovery_fdt_gic_timer_platform': linux_snapshot_report['fdt_gic_timer_platform'],
        'recovery_only': {
            'initrd': hw['recovery_initrd'],
            'fixed_reservations': hw['fixed_reservations'],
            'dynamic_reservation_requests': hw['dynamic_reservations'],
            'mblock_info': hw['recovery_mblocks'],
        },
        'dram_bank': hw['memory'],
        'linux_recovery_snapshot': linux_snapshot_report,
    }
    runtime = [
        'LK CurrentEL, SCTLR_EL1, MPIDR_EL1 and shim entry physical address',
        'live FDT physical address, size and initrd properties at LK handoff',
        'System RAM interval snapshot and active dynamic reservation placements',
        'LK/shim/payload/XNU ownership and lifetimes',
        'LK boot CPU MPIDR/affinity, XNU CPU identity and measured counter frequency',
        'GIC redistributor frame layout and early XNU interrupt path',
        'runtime entropy, volatile NVRAM proxy, watchdog state and recovery procedure',
    ]
    return dict(schema_version=1, status='offline-candidate', qualified=False,
                confirmed=confirmed, runtime_required=runtime,
                fastboot_readonly_observation=fastboot_report,
                validation=dict(adt=adt_report, memory=memory_report, lk=lk_report),
                jump_authorized=False)


def review_blocks(table, prefix):
    if table.get('schema_version') != 1 or set(table.get('reviews', {})) != REVIEWS[prefix]:
        raise ValueError(prefix + ': missing/unknown qualification reviews or schema')
    blockers = []
    for name, item in table['reviews'].items():
        if type(item.get('verified')) is not bool or not isinstance(item.get('evidence'), str):
            raise ValueError(prefix + ': invalid review record')
        if not item['verified'] or not item['evidence'].strip():
            blockers.append(prefix + '.' + name)
    return blockers


def validate_adt(blob, config, evidence, recovery_platform=None):
    nodes = read_adt(blob); hw = evidence['hardware']
    if config.get('format') != 'apple-adt-little-endian' or nodes['/']['name'] != b'device-tree\0':
        raise ValueError('wrong ADT root/format')
    missing = []
    for path in ('/chosen', '/chosen/memory-map', '/cpus', '/arm-io', '/arm-io/intc', '/psci', '/defaults', '/options'):
        if path not in nodes: raise ValueError('required ADT node missing: ' + path)
    cpus = [props for p, props in nodes.items() if p.startswith('/cpus/')]
    if len(cpus) != len(hw['cpus']): raise ValueError('ADT CPU count differs from FDT evidence')
    for props, observed in zip(cpus, hw['cpus']):
        if props.get('reg') != struct.pack('<I', observed['affinity']) or props.get('device_type') != b'cpu\0':
            raise ValueError('ADT CPU affinity/type differs from FDT evidence')
    running = [p for p in cpus if p.get('state') == b'running\0']
    if len(running) != 1: missing.append('adt.boot_cpu_state_and_affinity')
    if any(len(p.get('timebase-frequency', b'')) != 4 or p.get('timebase-frequency') == bytes(4) for p in cpus):
        missing.append('adt.qualified_timebase_frequency')
    if nodes['/psci'].get('method') != hw['psci_method'].encode() + b'\0': raise ValueError('wrong ADT PSCI conduit')
    if len(nodes['/arm-io'].get('ranges', b'')) != 24 or len(nodes['/arm-io/intc'].get('reg', b'')) != 32:
        raise ValueError('ArmCpu bus/GIC property widths do not match selected driver')
    if nodes['/arm-io/intc'].get('compatible') != b'arm,gic-v3\0':
        raise ValueError('wrong ADT GIC driver binding')
    child, physical, size = struct.unpack('<3Q', nodes['/arm-io']['ranges'])
    gic = struct.unpack('<4Q', nodes['/arm-io/intc']['reg'])
    selected = hw['gic_reg'][:2]
    expected_base = min(r['base'] for r in selected)
    expected_span = max(r['base'] + r['size'] for r in selected) - expected_base
    if child != 0 or physical != expected_base or size != expected_span:
        raise ValueError('ADT ArmCpu ranges is not the exact translation derived from the two mapped GIC tuples')
    for i, r in enumerate(hw['gic_reg'][:2]):
        if gic[i * 2] < child or gic[i * 2] - child + gic[i * 2 + 1] > size or \
                (physical + gic[i * 2] - child, gic[i * 2 + 1]) != (r['base'], r['size']):
            raise ValueError('ADT GIC translation differs from MT6853 FDT')
    chosen = nodes['/chosen']
    if len(chosen.get('random-seed', b'')) < 64 or not any(chosen.get('random-seed', b'')):
        missing.append('adt.runtime_entropy_policy_and_seed')
    if len(chosen.get('nvram-bank-size', b'')) != 4 or not chosen.get('nvram-proxy-data'):
        missing.append('adt.volatile_nvram_proxy_for_ArmDTPlatform')
    if recovery_platform is not None:
        if recovery_platform.get('status') != 'OBSERVED_ONLY' or recovery_platform.get('runtime_qualified') is not False:
            raise ValueError('recovery GIC/timer platform record is not observation-only')
        observed_gic = recovery_platform.get('gic', {})
        observed_timer = recovery_platform.get('timer', {})
        if observed_gic.get('compatible') != ['arm,gic-v3'] or observed_timer.get('compatible') != ['arm,armv8-timer']:
            raise ValueError('recovery platform record lacks the expected GIC/timer binding')
        if observed_timer.get('usable_as_xnu_timebase') is not False:
            raise ValueError('FDT timer declaration cannot qualify the XNU timebase')
        if observed_timer.get('interrupt_parent_matches_gic') is not True:
            missing.append('fdt.timer_interrupt_parent_runtime_confirmation')
    gic_mapping = dict(status='FDT_TRANSLATION_CHECKED', source_register_count=len(hw['gic_reg']),
                       apple_adt_register_count=2, source_indices=[0, 1],
                       translated_ranges=[dict(offset=gic[i * 2], size=gic[i * 2 + 1]) for i in range(2)],
                       third_source_tuple_role='INTPOL' if len(hw['gic_reg']) > 2 else None,
                       runtime_qualified=False)
    timer_mapping = dict(status='OBSERVED_NOT_MAPPED', source='recovery FDT' if recovery_platform else 'evidence FDT',
                         frequency_hz=(recovery_platform or {}).get('timer', {}).get('clock_frequency_fdt_hz', hw['timer_frequency_fdt']),
                         interrupt_cells=(recovery_platform or {}).get('timer', {}).get('interrupt_cells', hw['timer_interrupts']),
                         copied_to_apple_adt=False, usable_as_xnu_timebase=False,
                         runtime_qualified=False)
    return dict(structure_valid=True, format='Apple ADT little-endian', bytes=len(blob), nodes=len(nodes),
                sha256=digest(blob), qualified=False, gic_mapping=gic_mapping, timer_mapping=timer_mapping,
                blockers=sorted(set(missing + review_blocks(config, 'adt'))))


def interval(item, label):
    base, size = item.get('base'), item.get('size')
    if type(base) is not int or type(size) is not int or base <= 0 or size <= 0 or base + size >= 1 << 64:
        raise ValueError(label + ': invalid base/size')
    return base, base + size


def overlaps(a, b): return a[0] < b[1] and b[0] < a[1]


def validate_memory(plan, evidence, *, kernel_span=None, adt_size=None, shim_size=None, payload_size=None):
    if plan.get('page_size') != PAGE or set(plan.get('regions', {})) != set(ROLES):
        raise ValueError('memory page size/region roles differ from the loader')
    hw = evidence['hardware']; bank = interval(hw['memory'][0], 'observed DRAM')
    forbidden = [interval(r, 'reservation') for r in hw['fixed_reservations'] + hw['header_reservations'] + evidence['unexplained_iomem_gaps']]
    assigned, blockers = {}, review_blocks(plan, 'memory')
    for role in ROLES:
        item = plan.get('regions', {}).get(role)
        if item is None: raise ValueError('memory plan is missing role ' + role)
        if ('base' in item) != ('size' in item): raise ValueError('partial memory assignment: ' + role)
        if 'base' not in item:
            blockers.append('memory.region.' + role); continue
        value = interval(item, role)
        if value[0] % PAGE or value[1] % PAGE or value[0] < bank[0] or value[1] > bank[1]:
            raise ValueError('misaligned/out-of-DRAM memory region: ' + role)
        if any(overlaps(value, r) for r in forbidden): raise ValueError('memory overlaps reserved/unknown range: ' + role)
        if item.get('verified') is not True or not item.get('evidence', '').strip(): blockers.append('memory.unverified.' + role)
        assigned[role] = value
    outside = ('lk_resident', 'shim', 'payload', 'fdt', 'xnu_memory')
    for i, a in enumerate(outside):
        for b in outside[i + 1:]:
            if a in assigned and b in assigned and overlaps(assigned[a], assigned[b]):
                raise ValueError('memory region overlap: ' + a + '/' + b)
    for i, a in enumerate(CHILDREN):
        if a in assigned and 'xnu_memory' in assigned and not (assigned['xnu_memory'][0] <= assigned[a][0] < assigned[a][1] <= assigned['xnu_memory'][1]):
            raise ValueError(a + ' lies outside XNU-owned memory')
        for b in CHILDREN[i + 1:]:
            if a in assigned and b in assigned and overlaps(assigned[a], assigned[b]): raise ValueError('XNU child regions overlap')
    sizes = dict(kernel=kernel_span, adt=align(adt_size) if adt_size else None, shim=shim_size,
                 payload=align(payload_size) if payload_size else None, boot_args=PAGE)
    for role, minimum in sizes.items():
        if role in assigned and minimum is not None and assigned[role][1] - assigned[role][0] < minimum:
            raise ValueError('memory region too small: ' + role)
    # The current upstream loader uses fixed relative placement, not an allocator.
    layout = None
    if kernel_span is not None and adt_size is not None:
        layout = dict(kernel_offset=0, kernel_span=kernel_span, adt_offset=kernel_span, adt_bytes=adt_size,
                      boot_args_offset=align(kernel_span + adt_size), boot_args_bytes=PAGE,
                      top_of_kernel_data_offset=align(kernel_span + adt_size) + PAGE)
        if all(r in assigned for r in ('xnu_memory', 'kernel', 'adt', 'boot_args')):
            base = assigned['xnu_memory'][0]
            if (assigned['kernel'][0], assigned['adt'][0], assigned['boot_args'][0]) != \
                    (base, base + kernel_span, base + layout['boot_args_offset']):
                raise ValueError('assigned offsets differ from shim loader placement')
            if base + layout['top_of_kernel_data_offset'] > assigned['xnu_memory'][1]: raise ValueError('boot_args exceeds XNU window')
    else: blockers.append('memory.native_kernel_extent')
    # Missing positive System RAM evidence is not replaced by the enclosing bank.
    allowed = plan.get('system_ram', [])
    if not allowed: blockers.append('memory.confirmed_system_ram_ranges')
    ram_intervals = []
    for r in allowed:
        value = interval(r, 'System RAM')
        if not bank[0] <= value[0] < value[1] <= bank[1]: raise ValueError('System RAM exceeds DRAM bank')
        if any(overlaps(value, previous) for previous in ram_intervals):
            raise ValueError('System RAM intervals overlap')
        if r.get('verified') is not True or not r.get('evidence', '').strip():
            blockers.append('memory.unverified_system_ram')
        ram_intervals.append(value)
    for role, value in assigned.items():
        if allowed and not any(interval(r, 'System RAM')[0] <= value[0] < value[1] <= interval(r, 'System RAM')[1] for r in allowed):
            raise ValueError('assigned region lacks positive System RAM coverage: ' + role)
    dynamic = plan.get('dynamic_allocations', [])
    resolved_dynamic = []
    known_names = {r['name'] for r in hw['dynamic_reservations']}
    if any(r.get('name') not in known_names for r in dynamic): raise ValueError('unknown dynamic allocation name')
    for r in hw['dynamic_reservations']:
        matches = [a for a in dynamic if a.get('name') == r['name']]
        if not matches:
            blockers.append('memory.dynamic.' + r['name']); continue
        if len(matches) != 1 or matches[0].get('verified') is not True or not matches[0].get('evidence', '').strip():
            raise ValueError('unverified/duplicate dynamic reservation')
        item = matches[0]; value = interval(item, r['name'])
        if not bank[0] <= value[0] < value[1] <= bank[1]: raise ValueError('dynamic reservation outside observed DRAM')
        if item['size'] < r['size'] or r['alignment'] and item['base'] % r['alignment']:
            raise ValueError('dynamic reservation size/alignment mismatch')
        if r['alloc_ranges'] and not any(a['base'] <= value[0] < value[1] <= a['base'] + a['size'] for a in r['alloc_ranges']):
            raise ValueError('dynamic reservation outside alloc-ranges')
        if any(overlaps(value, v) for v in assigned.values()): raise ValueError('memory overlaps dynamic reservation')
        if any(overlaps(value, v) for v in forbidden): raise ValueError('dynamic reservation intersects fixed/unknown memory')
        if any(overlaps(value, v) for v in resolved_dynamic): raise ValueError('dynamic reservations overlap each other')
        resolved_dynamic.append(value)
    return dict(structure_valid=True, qualified=False, blockers=sorted(set(blockers)), relative_layout=layout,
                assigned_regions={k: dict(base=v[0], size=v[1] - v[0]) for k, v in assigned.items()})


def validate_lk(contract, plan, *, image=None, payload_size=None):
    expected = contract['required']
    required = dict(current_el=1, little_endian=True, mmu_enabled=False, dcache_enabled=False, icache_enabled=False,
                    x0_role='physical-live-fdt', fdt_alignment=8, text_offset=0)
    if expected != required: raise ValueError('LK requirements drift from compiled cannong shim')
    blockers = review_blocks(contract, 'lk')
    observed = contract.get('observed', {})
    for key in required:
        if key not in observed: blockers.append('lk.observed.' + key)
        elif type(observed[key]) is not type(required[key]) or observed[key] != required[key]:
            raise ValueError('LK observed state violates shim entry: ' + key)
    if 'sctlr_el1' not in observed: blockers.append('lk.observed.sctlr_el1')
    elif type(observed['sctlr_el1']) is not int or not 0 <= observed['sctlr_el1'] < 1 << 64 or observed['sctlr_el1'] & 0x1005:
        raise ValueError('LK SCTLR_EL1 has MMU/cache enabled')
    regions = plan.get('regions', {})
    for key, role in (('entry_pa', 'shim'), ('x0_fdt_pa', 'fdt'), ('initrd_start', 'payload')):
        if key not in observed: blockers.append('lk.observed.' + key); continue
        if 'base' not in regions.get(role, {}): blockers.append('lk.memory_binding.' + key); continue
        value = regions[role]['base']
        if type(observed[key]) is not int or observed[key] != value: raise ValueError('LK pointer/memory plan mismatch: ' + key)
    for key in ('initrd_end', 'fdt_total_size', 'initrd_property_bytes'):
        if key not in observed: blockers.append('lk.observed.' + key)
        elif type(observed[key]) is not int or observed[key] <= 0: raise ValueError('invalid LK field: ' + key)
    if 'initrd_property_bytes' in observed and observed['initrd_property_bytes'] not in (4, 8):
        raise ValueError('initrd properties must have 4/8 bytes for upstream fdt_chosen_u64')
    if 'initrd_end' in observed and 'base' in regions.get('payload', {}):
        base, end = interval(regions['payload'], 'payload')
        if not base < observed['initrd_end'] <= end or payload_size and observed['initrd_end'] < base + payload_size:
            raise ValueError('LK initrd length exceeds allocation or truncates payload')
    if 'fdt_total_size' in observed and 'size' in regions.get('fdt', {}) and observed['fdt_total_size'] > regions['fdt']['size']:
        raise ValueError('LK FDT exceeds its allocation')
    if image is not None:
        if len(image) < 64 or image[56:60] != b'ARM\x64' or struct.unpack_from('<Q', image, 8)[0] != 0 or \
                struct.unpack_from('<Q', image, 16)[0] != len(image) or struct.unpack_from('<Q', image, 24)[0] != 10:
            raise ValueError('shim arm64 Image header differs from LK contract')
    return dict(structure_valid=True, qualified=False, image_header_checked=image is not None, blockers=sorted(set(blockers)))


def readiness_matrix(blockers, passed=()):
    """Report successful structural checks without qualifying the hardware handoff."""
    blocked = sorted(set(blockers))
    blocked_ids = set(blocked)
    conditions = [
        {'id': name, 'status': 'BLOCKED', 'reason': name}
        for name in blocked
    ]
    conditions.extend(
        {'id': name, 'status': 'READY', 'reason': 'structural validation passed'}
        for name in sorted(set(passed) - blocked_ids)
    )
    conditions.append({
        'id': 'xnu_handoff',
        'status': 'BLOCKED',
        'reason': 'handoff is disabled in loader configuration and this tool has no enable path',
    })
    return dict(status='BLOCKED', jump_authorized=False, conditions=conditions)


def prepare(root, loader_config, out, *, kernel_info=None, shim_info=None, active_fdt=None,
            observed_fdt=None, shim_image=None):
    paths = loader_config['preparation']
    evidence = json.loads(bounded(root, paths['evidence']).read_text())
    adb_snapshot = json.loads(bounded(root, paths['adb_observation']).read_text())
    linux_snapshot = validate_adb_snapshot(adb_snapshot,
                                           observed_fdt.read_bytes() if observed_fdt is not None else None)
    fastboot_observation = json.loads(bounded(root, paths['fastboot_observation']).read_text())
    fastboot_report = validate_fastboot_observation(fastboot_observation)
    marker = marker_readiness(linux_snapshot['diagnostic_channels'],
                              fastboot_fetch_supported=fastboot_report['fetch_supported'])
    from firmware_evidence import load_record
    firmware_report = load_record(bounded(root, paths['stock_firmware']))
    adt_cfg, memory_cfg, lk_cfg = [tomllib.loads(bounded(root, paths[k]).read_text()) for k in ('adt', 'memory', 'lk')]
    if loader_config['handoff_enabled'] or any(loader_config[k] for k in ('physical_base', 'memory_size', 'adt_size')):
        raise ValueError('this stage cannot enable a runtime handoff')
    if active_fdt is not None:
        data = active_fdt.read_bytes()
        if digest(data) != evidence['active_fdt_sha256'] or extract_fdt(data) != evidence['hardware']:
            raise ValueError('active FDT differs from recorded cannong evidence')
    candidate = candidate_adt(evidence)
    adt = validate_adt(candidate, adt_cfg, evidence, linux_snapshot['fdt_gic_timer_platform'])
    kernel_span = None
    if kernel_info:
        segs = kernel_info['segments']
        kernel_span = align(max(s['vmaddr'] + s['vmsize'] for s in segs)) - min(s['vmaddr'] for s in segs)
    memory = validate_memory(memory_cfg, evidence, kernel_span=kernel_span, adt_size=len(candidate),
                             shim_size=shim_info.get('image_bytes') if shim_info else None,
                             payload_size=kernel_info.get('payload_bytes') if kernel_info else None)
    lk = validate_lk(lk_cfg, memory_cfg, image=shim_image,
                     payload_size=kernel_info.get('payload_bytes') if kernel_info else None)
    blockers = sorted(set(adt['blockers'] + memory['blockers'] + lk['blockers']))
    package = adt_data_package(evidence, adt, memory, lk, linux_snapshot, fastboot_report)
    readiness = readiness_matrix(blockers, ('adt_structure', 'memory_layout_structure',
                                             'lk_contract_structure',
                                             *(['mapple_container_structure'] if kernel_info and kernel_info.get('mapple_container', {}).get('valid') else [])))
    report = dict(schema_version=1, mode='offline-preparation-only', hardware_qualified=False,
                  handoff_enabled=False, boot_verified=False, active_fdt_checked=active_fdt is not None,
                  adb_snapshot=linux_snapshot, adb_snapshot_fdt_checked=observed_fdt is not None,
                  fastboot_observation=fastboot_report,
                  stock_firmware=firmware_report,
                  diagnostic_marker=marker,
                  inputs=dict(native_sha256=kernel_info.get('native_sha256') if kernel_info else None,
                              kernel_entry_va=kernel_info.get('entry_va') if kernel_info else None,
                              shim_sha256=digest(shim_image) if shim_image is not None else None,
                              active_fdt_sha256=evidence['active_fdt_sha256']),
                  evidence_sha256=digest(bounded(root, paths['evidence']).read_bytes()),
                  apple_adt=adt, memory=memory, lk=lk, adt_data_package=package,
                  mapple_container=kernel_info.get('mapple_container') if kernel_info else None,
                  readiness=readiness, blockers=blockers,
                  boot_args_abi=dict(revision=2, version=2, bytes=BOOT_ARGS.size,
                                     virtBase_offset=8, physBase_offset=16, deviceTreeP_offset=96,
                                     deviceTreeP_kind='virtual', entry_x0_kind='physical-boot-args',
                                     CommandLine_offset=108, bootFlags_offset=720))
    out.mkdir(parents=True, exist_ok=True)
    (out / 'cannong.candidate.adt').write_bytes(candidate)
    (out / 'cannong.adt-data.json').write_text(json.dumps(package, indent=2) + '\n')
    (out / 'preparation-report.json').write_text(json.dumps(report, indent=2) + '\n')
    return report

"""Package and verify an offline diagnostic-only ARM64 shim Image."""
import hashlib
import json
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]
IMAGE_NAME = 'cannong-shim-test.Image'
MANIFEST_NAME = 'manifest.json'
MAX_IMAGE_BYTES = 16 * 1024 * 1024
ARM64_IMAGE_MAGIC = b'ARM\x64'
REQUIRED_SYMBOLS = {'_head', 'shim_main', 'cannong_handoff_ready', 'loader_boot'}
PRECONDITION_IDS = (
    'lk_entry_exit_contract',
    'lk_load_address_contract',
    'ram_ownership_and_window',
    'apple_adt_gic_timer',
    'diagnostics_and_recovery',
)

EXPECTED_UARTS = [
    dict(path='/serial@11002000', compatible=['mediatek,mt6577-uart'],
         reg=[dict(base=0x11002000, size=0x1000)], clock_names=['baud', 'bus'],
         status=None, status_property_present=False, pinctrl_properties=[]),
    dict(path='/serial@11003000', compatible=['mediatek,mt6577-uart'],
         reg=[dict(base=0x11003000, size=0x1000)], clock_names=['baud', 'bus'],
         status=None, status_property_present=False, pinctrl_properties=[]),
]
EXPECTED_PSTORE = [dict(path='/reserved-memory/mblock-18-pstore', compatible='mediatek,pstore',
                        reg=[dict(base=0x4d010000, size=0xe0000)], no_map=True)]
EXPECTED_FRAMEBUFFER = [dict(path='/reserved-memory/mblock-20-framebuffer',
                             compatible='mediatek,framebuffer',
                             reg=[dict(base=0x7be80000, size=0x1d80000)], status=None,
                             status_property_present=False, no_map=False)]


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def inspect_image(image):
    if not isinstance(image, bytes) or len(image) < 64 or len(image) > MAX_IMAGE_BYTES:
        raise ValueError('shim Image length is outside supported bounds')
    if image[56:60] != ARM64_IMAGE_MAGIC:
        raise ValueError('shim Image ARM64 Linux header magic is invalid')
    text_offset, image_size, flags = struct.unpack_from('<QQQ', image, 8)
    if text_offset != 0 or image_size != len(image) or flags != 0xA:
        raise ValueError('shim Image header does not match the linked image extent')
    code0, code1 = struct.unpack_from('<II', image)
    if code1 != 0 or code0 & 0xfc000000 != 0x14000000:
        raise ValueError('shim Image header does not begin with a valid AArch64 branch')
    branch_imm = code0 & 0x03ffffff
    if branch_imm & (1 << 25):
        branch_imm -= 1 << 26
    branch_target = branch_imm * 4
    if branch_target < 64 or branch_target >= len(image) or branch_target & 3:
        raise ValueError('shim Image header branch target is outside the image')
    if any(image[32:56]) or any(image[60:64]):
        raise ValueError('shim Image reserved header fields are nonzero')
    return dict(format='AArch64 Linux Image header', bytes=len(image), text_offset=text_offset,
                image_size=image_size, flags=flags, magic='ARM64',
                header_branch_target_offset=branch_target)


def diagnostic_channel_manifest(channels, marker):
    """Normalize recovery-FDT candidates while preserving their unqualified state."""
    if not isinstance(channels, dict) or channels.get('schema_version') != 1 or \
            channels.get('status') != 'OBSERVED_ONLY' or \
            channels.get('writable_marker_qualified') is not False:
        raise ValueError('diagnostic channel source must remain OBSERVED_ONLY')
    fdt_sha = channels.get('fdt_sha256')
    if not isinstance(fdt_sha, str) or len(fdt_sha) != 64 or any(c not in '0123456789abcdef' for c in fdt_sha):
        raise ValueError('diagnostic channel FDT digest is invalid')
    if channels.get('serial_candidates') != EXPECTED_UARTS or \
            channels.get('console_arguments') != ['tty0', 'ttyS0,921600n1'] or \
            channels.get('stdout_path') is not None or channels.get('serial_aliases') != {}:
        raise ValueError('recovery UART candidates or console binding differ from recorded FDT')
    if channels.get('mediatek_pstore') != EXPECTED_PSTORE:
        raise ValueError('recovery pstore candidate differs from recorded FDT')
    if channels.get('framebuffer_candidates') != EXPECTED_FRAMEBUFFER:
        raise ValueError('recovery framebuffer candidate differs from recorded FDT')
    if not isinstance(marker, dict) or marker.get('status') != 'BLOCKED' or \
            marker.get('marker_write_enabled') is not False or \
            marker.get('pstore_reuse_allowed') is not False or \
            marker.get('framebuffer_candidates') != EXPECTED_FRAMEBUFFER or \
            marker.get('serial_candidates') != EXPECTED_UARTS:
        raise ValueError('diagnostic readiness must remain blocked for every candidate channel')
    blockers = marker.get('blockers')
    if not isinstance(blockers, list) or not blockers or not all(isinstance(x, str) and x for x in blockers):
        raise ValueError('diagnostic channel qualification blockers are missing')
    return dict(schema_version=1, source='cannong recovery FDT', source_fdt_sha256=fdt_sha,
                status='OBSERVED_ONLY', output_channel_ready=False,
                writable_marker_qualified=False,
                uart=dict(status='CANDIDATE_ONLY', candidates=channels['serial_candidates'],
                          console_arguments=channels['console_arguments'],
                          stdout_path=None, serial_aliases={},
                          ttyS0_node_mapping='UNCONFIRMED', register_output_enabled=False),
                pstore=dict(status='RESERVED_NO_MAP', candidates=channels['mediatek_pstore'],
                            scratch_use_allowed=False),
                framebuffer=dict(status='FDT_CANDIDATE_ONLY', candidates=channels['framebuffer_candidates'],
                                 initialization_confirmed=False, format_confirmed=False,
                                 output_use_allowed=False),
                recovery=dict(fastboot_partition_fetch_supported=marker.get('fastboot_partition_fetch_supported') is True,
                              ram_readback_supported=marker.get('ram_readback_supported') is True,
                              recovery_route_qualified=False),
                blockers=blockers)


def _validate_diagnostic_channel_manifest(record):
    if not isinstance(record, dict) or record.get('schema_version') != 1 or \
            record.get('status') != 'OBSERVED_ONLY' or record.get('output_channel_ready') is not False or \
            record.get('writable_marker_qualified') is not False:
        raise ValueError('package diagnostic channels are missing or overqualified')
    fdt_sha = record.get('source_fdt_sha256')
    if not isinstance(fdt_sha, str) or len(fdt_sha) != 64 or any(c not in '0123456789abcdef' for c in fdt_sha):
        raise ValueError('package diagnostic channel FDT digest is invalid')
    reference_path = ROOT / 'loader/mapple/boot/adb-observation.json'
    reference = json.loads(reference_path.read_text())['fdt']
    if fdt_sha != reference.get('sha256') or fdt_sha != reference.get('diagnostic_channels', {}).get('fdt_sha256'):
        raise ValueError('package diagnostic channels are not bound to the recorded recovery FDT')
    fastboot = json.loads((ROOT / 'loader/mapple/boot/fastboot-observation.json').read_text())
    fetch_supported = fastboot.get('fetch', {}).get('supported')
    if type(fetch_supported) is not bool:
        raise ValueError('recorded Fastboot fetch status is missing or invalid')
    try:
        from . import boot_preparation
    except ImportError:
        import boot_preparation
    expected_marker = boot_preparation.marker_readiness(
        reference['diagnostic_channels'], fastboot_fetch_supported=fetch_supported)
    uart, pstore, framebuffer, recovery = (record.get(k) for k in ('uart', 'pstore', 'framebuffer', 'recovery'))
    if not isinstance(uart, dict) or uart.get('status') != 'CANDIDATE_ONLY' or \
            uart.get('candidates') != EXPECTED_UARTS or \
            uart.get('console_arguments') != ['tty0', 'ttyS0,921600n1'] or \
            uart.get('stdout_path') is not None or uart.get('serial_aliases') != {} or \
            uart.get('ttyS0_node_mapping') != 'UNCONFIRMED' or \
            uart.get('register_output_enabled') is not False:
        raise ValueError('package UART record is missing or overqualified')
    if not isinstance(pstore, dict) or pstore.get('status') != 'RESERVED_NO_MAP' or \
            pstore.get('candidates') != EXPECTED_PSTORE or pstore.get('scratch_use_allowed') is not False:
        raise ValueError('package pstore record is missing or overqualified')
    if not isinstance(framebuffer, dict) or framebuffer.get('status') != 'FDT_CANDIDATE_ONLY' or \
            framebuffer.get('candidates') != EXPECTED_FRAMEBUFFER or \
            framebuffer.get('initialization_confirmed') is not False or \
            framebuffer.get('format_confirmed') is not False or framebuffer.get('output_use_allowed') is not False:
        raise ValueError('package framebuffer record is missing or overqualified')
    if not isinstance(recovery, dict) or recovery.get('recovery_route_qualified') is not False or \
            recovery.get('fastboot_partition_fetch_supported') is not fetch_supported or \
            recovery.get('ram_readback_supported') is not expected_marker['ram_readback_supported']:
        raise ValueError('package recovery route is overqualified')
    blockers = record.get('blockers')
    if not isinstance(blockers, list) or blockers != expected_marker['blockers']:
        raise ValueError('package diagnostic blockers are missing')


def build_preconditions(preparation):
    """Group the preparation report's real blockers into shim-only prerequisites."""
    if not isinstance(preparation, dict) or preparation.get('handoff_enabled') is not False:
        raise ValueError('shim-only prerequisites require handoff disabled')
    readiness = preparation.get('readiness')
    blockers = preparation.get('blockers')
    marker = preparation.get('diagnostic_marker')
    if not isinstance(readiness, dict) or readiness.get('jump_authorized') is not False or \
            readiness.get('status') != 'BLOCKED' or not isinstance(blockers, list) or \
            not isinstance(marker, dict) or marker.get('status') != 'BLOCKED':
        raise ValueError('preparation report does not preserve the blocked readiness gate')
    ids = sorted(set(x for x in blockers if isinstance(x, str) and x))
    marker_blockers = marker.get('blockers')
    if not ids or not isinstance(marker_blockers, list) or not marker_blockers:
        raise ValueError('preparation report lacks explicit prerequisite blockers')
    groups = [
        ('lk_entry_exit_contract', 'LK entry state, arguments, EL/cache state and handoff remain unqualified.',
         [x for x in ids if x == 'lk.entry_snapshot' or x.startswith('lk.observed.') or
          x in ('lk.cache_transition', 'lk.dtb_initrd_handoff')]),
        ('lk_load_address_contract', 'No LK-to-shim load address, entry or recovery contract is qualified.',
         [x for x in ids if x in ('lk.physical_placement', 'lk.observed.entry_pa', 'lk.recovery')]),
        ('ram_ownership_and_window', 'RAM window, reservations and ownership across LK are not qualified.',
         [x for x in ids if x.startswith('memory.')]),
        ('apple_adt_gic_timer', 'Apple ADT and MT6853 GIC/timer operation are not runtime-qualified.',
         [x for x in ids if x.startswith('adt.')]),
        ('diagnostics_and_recovery', 'No diagnostic output or recovery route is qualified.',
         [x for x in ids if x in ('lk.watchdog_diagnostics', 'lk.recovery')]),
    ]
    result = []
    for condition_id, reason, condition_blockers in groups:
        evidence = marker_blockers if condition_id == 'diagnostics_and_recovery' else []
        if not condition_blockers and not evidence:
            raise ValueError('preparation report has no blocker evidence for ' + condition_id)
        result.append(dict(id=condition_id, status='BLOCKED', verified=False, reason=reason,
                           blocker_ids=condition_blockers, evidence_gaps=evidence))
    return result


def _validate_preconditions(conditions):
    if not isinstance(conditions, list) or [c.get('id') for c in conditions if isinstance(c, dict)] != list(PRECONDITION_IDS):
        raise ValueError('shim-only prerequisite matrix is incomplete or unordered')
    allowed_blockers = {
        'lk_entry_exit_contract': lambda value: value == 'lk.entry_snapshot' or value.startswith('lk.observed.') or
            value in ('lk.cache_transition', 'lk.dtb_initrd_handoff'),
        'lk_load_address_contract': lambda value: value in
            ('lk.physical_placement', 'lk.observed.entry_pa', 'lk.recovery'),
        'ram_ownership_and_window': lambda value: value.startswith('memory.'),
        'apple_adt_gic_timer': lambda value: value.startswith('adt.'),
        'diagnostics_and_recovery': lambda value: value in ('lk.watchdog_diagnostics', 'lk.recovery'),
    }
    for condition in conditions:
        if not isinstance(condition, dict):
            raise ValueError('shim-only prerequisite entry is malformed')
        condition_id = condition['id']
        blocker_ids = condition.get('blocker_ids')
        evidence_gaps = condition.get('evidence_gaps')
        if condition.get('status') != 'BLOCKED' or condition.get('verified') is not False or \
                not isinstance(condition.get('reason'), str) or not condition['reason'] or \
                not isinstance(blocker_ids, list) or not isinstance(evidence_gaps, list) or \
                any(not isinstance(value, str) or not value for value in blocker_ids + evidence_gaps) or \
                len(set(blocker_ids)) != len(blocker_ids) or \
                any(not allowed_blockers[condition_id](value) for value in blocker_ids):
            raise ValueError('shim-only prerequisite was removed, verified, or lacks evidence')
        if condition_id == 'diagnostics_and_recovery':
            if not blocker_ids or not evidence_gaps:
                raise ValueError('diagnostics prerequisite lacks source blocker IDs or observed evidence gaps')
        elif not blocker_ids or evidence_gaps:
            raise ValueError('shim-only prerequisite blocker IDs do not match its evidence class')


def verify_shim_only_package(package_dir):
    package_dir = Path(package_dir).resolve()
    if not package_dir.is_relative_to((ROOT / 'out').resolve()):
        raise ValueError('shim-only package must stay inside repository out/')
    manifest_path = package_dir / MANIFEST_NAME
    image_path = package_dir / IMAGE_NAME
    manifest = json.loads(manifest_path.read_text())
    image = image_path.read_bytes()
    header = inspect_image(image)
    if manifest.get('schema_version') != 2 or manifest.get('artifact_type') != 'cannong-shim-only-test-image':
        raise ValueError('shim-only package manifest schema/type is invalid')
    if manifest.get('board') != 'cannong' or manifest.get('soc') != 'MT6853' or \
            manifest.get('image_format') != header['format'] or \
            manifest.get('shim_symbols') != sorted(REQUIRED_SYMBOLS) or \
            manifest.get('entry_offset') != 0 or manifest.get('entry_symbol') != '_head' or \
            manifest.get('runtime_state') != 'NOT_RUN':
        raise ValueError('shim-only package identity, symbols, or runtime status is invalid')
    elf_digest = manifest.get('shim_elf_sha256')
    if not isinstance(elf_digest, str) or len(elf_digest) != 64 or any(
            char not in '0123456789abcdef' for char in elf_digest):
        raise ValueError('shim-only package ELF digest is invalid')
    if manifest.get('image') != IMAGE_NAME or manifest.get('image_bytes') != len(image) or \
            manifest.get('image_sha256') != sha256(image) or manifest.get('image_header') != header:
        raise ValueError('shim-only package image differs from its manifest')
    if manifest.get('xnu_payload_included') is not False or \
            manifest.get('jump_authorized') is not False or manifest.get('handoff_enabled') is not False:
        raise ValueError('shim-only package attempts to include XNU or enable handoff')
    if manifest.get('load_contract_status') != 'UNQUALIFIED' or manifest.get('load_address') is not None:
        raise ValueError('shim-only package must not claim a qualified LK/recovery load address')
    _validate_diagnostic_channel_manifest(manifest.get('diagnostic_channels'))
    _validate_preconditions(manifest.get('unverified_preconditions'))
    return dict(valid=True, status='OFFLINE_IMAGE_VALIDATED', image=IMAGE_NAME,
                image_bytes=len(image), image_sha256=sha256(image), xnu_payload_included=False,
                jump_authorized=False, handoff_enabled=False,
                diagnostic_channels_status='OBSERVED_ONLY',
                unverified_preconditions=[c['id'] for c in manifest['unverified_preconditions']],
                load_contract_status='UNQUALIFIED')


def create_shim_only_package(image_path, elf_sha256, symbols, output_dir, *,
                             diagnostic_channels, preparation, handoff_enabled=False):
    if handoff_enabled is not False:
        raise ValueError('shim-only package requires the handoff gate disabled')
    if not isinstance(symbols, set) or not REQUIRED_SYMBOLS <= symbols:
        raise ValueError('shim ELF is missing a required entry, shim, or handoff-gate symbol')
    if not isinstance(elf_sha256, str) or len(elf_sha256) != 64 or any(
            char not in '0123456789abcdef' for char in elf_sha256):
        raise ValueError('shim ELF SHA-256 is invalid')
    output_dir = Path(output_dir).resolve()
    image_path = Path(image_path).resolve()
    out_root = (ROOT / 'out').resolve()
    if not output_dir.is_relative_to(out_root) or not image_path.is_relative_to(out_root):
        raise ValueError('shim-only package must stay inside repository out/')
    image = image_path.read_bytes()
    header = inspect_image(image)
    diagnostic_record = diagnostic_channel_manifest(
        diagnostic_channels, preparation.get('diagnostic_marker') if isinstance(preparation, dict) else None)
    preconditions = build_preconditions(preparation)
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / IMAGE_NAME).write_bytes(image)
    manifest = dict(schema_version=2, artifact_type='cannong-shim-only-test-image',
                    board='cannong', soc='MT6853', image=IMAGE_NAME,
                    image_format=header['format'], image_bytes=len(image),
                    image_sha256=sha256(image), image_header=header,
                    entry_offset=0, entry_symbol='_head',
                    shim_elf_sha256=elf_sha256, shim_symbols=sorted(REQUIRED_SYMBOLS),
                    xnu_payload_included=False, jump_authorized=False,
                    handoff_enabled=False, load_address=None,
                    load_contract_status='UNQUALIFIED', runtime_state='NOT_RUN',
                    diagnostic_channels=diagnostic_record,
                    unverified_preconditions=preconditions,
                    behavior='shim validates CTX1/FDT when entered, records diagnostics in BSS, and stops with WFE',
                    note='Not a boot.img or LK/recovery command; no device load address or entry contract is asserted.')
    (output_dir / MANIFEST_NAME).write_text(json.dumps(manifest, indent=2) + '\n')
    return verify_shim_only_package(output_dir)

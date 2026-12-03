import copy
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import boot_preparation as boot

EVIDENCE = json.loads((ROOT / 'loader/mapple/boot/evidence.json').read_text())

def config(name):
    return tomllib.loads((ROOT / 'loader/mapple/boot' / name).read_text())


def synthetic_plan():
    # Synthetic validation fixture only. These are NOT assignments for the phone.
    plan = config('memory.toml')
    placements = dict(xnu_memory=(0x41000000, 0x2000000), kernel=(0x41000000, 0xee8000),
                      adt=(0x41ee8000, 0x1000), boot_args=(0x41ee9000, 0x1000),
                      shim=(0x45000000, 0x14000), payload=(0x46000000, boot.align(14764592)),
                      fdt=(0x48000000, 0x40000), lk_resident=(0x49000000, 0x100000))
    for key, (base, size) in placements.items():
        plan['regions'][key].update(base=base, size=size, verified=True, evidence='synthetic unit fixture')
    plan['system_ram'] = [dict(base=0x40000000, size=0x100000000, verified=True, evidence='synthetic unit fixture')]
    return plan


def memory_check(plan, evidence=EVIDENCE):
    return boot.validate_memory(plan, evidence, kernel_span=0xee8000, adt_size=2428,
                                shim_size=0x14000, payload_size=14764592)


class ReadinessMatrixTests(unittest.TestCase):
    def test_every_blocker_is_reported_and_handoff_always_blocked(self):
        matrix = boot.readiness_matrix(['lk.entry', 'memory.ram', 'lk.entry'], ['adt_structure'])
        self.assertEqual(matrix['status'], 'BLOCKED')
        self.assertFalse(matrix['jump_authorized'])
        statuses = {item['id']: item['status'] for item in matrix['conditions']}
        self.assertEqual(statuses['lk.entry'], 'BLOCKED')
        self.assertEqual(statuses['memory.ram'], 'BLOCKED')
        self.assertEqual(statuses['adt_structure'], 'READY')
        self.assertEqual(statuses['xnu_handoff'], 'BLOCKED')

    def test_empty_input_still_cannot_authorize_handoff(self):
        matrix = boot.readiness_matrix([])
        self.assertFalse(matrix['jump_authorized'])
        self.assertEqual(matrix['conditions'], [{
            'id': 'xnu_handoff', 'status': 'BLOCKED',
            'reason': 'handoff is disabled in loader configuration and this tool has no enable path'}])


class RecoveryEvidenceTests(unittest.TestCase):
    def test_android_snapshot_is_separate_from_lk_entry(self):
        hw = EVIDENCE['hardware']
        self.assertEqual(hw['recovery_initrd'], dict(start=0x47c80000, end_exclusive=0x495dcfe2, property_bytes=4))
        self.assertEqual(config('lk-contract.toml')['observed'], {})
        self.assertEqual(hw['cpu_map']['cluster1/core0'], 0x600)
        self.assertEqual(len(hw['recovery_mblocks']), 31)
        self.assertEqual(hw['recovery_mblocks']['logo_db_addr_pa']['size'], 0x1000000)
        self.assertEqual(hw['gic_redistributor_regions'], 1)
        self.assertFalse(hw['gic_stride_declared'])

    def test_reject_inconsistent_initrd_width(self):
        with self.assertRaisesRegex(ValueError, 'widths'):
            boot.recovery_initrd({'linux,initrd-start': bytes(4), 'linux,initrd-end': bytes(8)})


class AdbObservationTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = json.loads((ROOT / 'loader/mapple/boot/adb-observation.json').read_text())

    def test_proc_iomem_parser_converts_inclusive_sorted_rows(self):
        self.assertEqual(boot.parse_proc_iomem_system_ram(
            '40000000-40ffffff : System RAM\n  40080000-400fffff : Kernel code\n'
            '41000000-41ffffff : System RAM\n'),
            [dict(base=0x40000000, size=0x1000000), dict(base=0x41000000, size=0x1000000)])

    def test_proc_iomem_parser_rejects_malformed_overlapping_or_missing_rows(self):
        for sample in ('System RAM', '40000000-3fffffff : System RAM',
                       '40000000-40ffffff : System RAM\n40080000-41ffffff : System RAM', ''):
            with self.subTest(sample=sample), self.assertRaises(ValueError):
                boot.parse_proc_iomem_system_ram(sample)

    def test_current_recovery_snapshot_is_valid_but_not_lk_qualification(self):
        report = boot.validate_adb_snapshot(self.snapshot)
        self.assertEqual(report['status'], 'OBSERVED_ONLY')
        self.assertEqual(report['system_ram_ranges'], 18)
        self.assertEqual(report['online_cpus'], list(range(8)))
        self.assertEqual(report['cpu_part_ids']['0'], 0xd05)
        self.assertEqual(report['cpu_part_ids']['6'], 0xd0b)
        self.assertEqual(report['gic_linux_irq_observations'][0]['intid'], 27)
        self.assertEqual(report['gic_linux_irq_observations'][1]['intid'], 265)
        self.assertEqual(report['capture_mode'], 'recovery')
        self.assertEqual(report['bootloader_property'], 'unknown')
        self.assertFalse(report['build_metadata_consistent'])
        self.assertFalse(report['timer_counter_frequency_measured'])
        platform = report['fdt_gic_timer_platform']
        self.assertEqual(platform['gic']['reg'], [
            dict(base=0x0c000000, size=0x40000),
            dict(base=0x0c040000, size=0x200000),
            dict(base=0x0c53d668, size=0x100)])
        self.assertEqual(platform['timer']['clock_frequency_fdt_hz'], 13_000_000)
        self.assertEqual(platform['timer']['interrupt_count'], 4)
        self.assertTrue(platform['timer']['interrupt_parent_matches_gic'])
        self.assertFalse(platform['timer']['usable_as_xnu_timebase'])
        self.assertFalse(platform['runtime_qualified'])
        self.assertFalse(self.snapshot['lk_handoff_qualified'])
        channels = report['diagnostic_channels']
        self.assertEqual(channels['console_arguments'], ['tty0', 'ttyS0,921600n1'])
        self.assertEqual(channels['serial_candidates'][0]['path'], '/serial@11002000')
        self.assertEqual(channels['framebuffer_candidates'], [dict(
            path='/reserved-memory/mblock-20-framebuffer', compatible='mediatek,framebuffer',
            reg=[dict(base=0x7be80000, size=0x1d80000)], status=None,
            status_property_present=False, no_map=False)])
        marker = boot.marker_readiness(channels, fastboot_fetch_supported=False)
        self.assertEqual(marker['status'], 'BLOCKED')
        self.assertFalse(marker['marker_write_enabled'])
        self.assertEqual(marker['proposed_text_protocol'], 'CN-SHIM:v1:<stage>\\r\\n')
        self.assertFalse(marker['pstore_reuse_allowed'])
        self.assertFalse(marker['fastboot_partition_fetch_supported'])
        self.assertFalse(marker['ram_readback_supported'])
        self.assertEqual(marker['framebuffer_candidates'], channels['framebuffer_candidates'])
        self.assertIn('framebuffer range is reserved', marker['blockers'][3])

    def test_marker_evidence_cannot_be_promoted_to_a_writable_path(self):
        bad = copy.deepcopy(self.snapshot)
        bad['fdt']['diagnostic_channels']['writable_marker_qualified'] = True
        with self.assertRaisesRegex(ValueError, 'overqualified'):
            boot.validate_adb_snapshot(bad)
        channels = self.snapshot['fdt']['diagnostic_channels']
        with self.assertRaisesRegex(ValueError, 'observation-only'):
            boot.marker_readiness({**channels, 'status': 'READY'}, fastboot_fetch_supported=False)
        bad = copy.deepcopy(self.snapshot)
        bad['fdt']['diagnostic_channels']['framebuffer_candidates'][0]['reg'][0]['base'] += 0x1000
        with self.assertRaisesRegex(ValueError, 'framebuffer reservation'):
            boot.validate_adb_snapshot(bad)

    def test_optional_fdt_input_must_match_snapshot_digest_and_structure(self):
        with self.assertRaisesRegex(ValueError, 'differs from recorded'):
            boot.validate_adb_snapshot(self.snapshot, bytes(self.snapshot['fdt']['bytes']))
        for malformed in (None, [], {**self.snapshot, 'fdt': None},
                          {**self.snapshot, 'proc_iomem_system_ram': None}):
            with self.subTest(malformed=type(malformed).__name__), self.assertRaises(ValueError):
                boot.validate_adb_snapshot(malformed)

    def test_recovery_snapshot_fdt_is_distinct_and_variable_fields_do_not_replace_baseline(self):
        current = self.snapshot['fdt']['hardware']
        baseline = EVIDENCE['hardware']
        self.assertNotEqual(self.snapshot['fdt']['sha256'], EVIDENCE['active_fdt_sha256'])
        current_cma = next(r for r in current['dynamic_reservations'] if r['name'].endswith('zone-movable-cma-memory'))
        baseline_cma = next(r for r in baseline['dynamic_reservations'] if r['name'].endswith('zone-movable-cma-memory'))
        self.assertNotEqual(current_cma['size'], baseline_cma['size'])
        self.assertIn('/reserved-memory/reserve-memory-ssmr', {r['name'] for r in current['dynamic_reservations']})
        self.assertNotIn('/reserved-memory/reserve-memory-ssmr', {r['name'] for r in baseline['dynamic_reservations']})
        bad = copy.deepcopy(self.snapshot); bad['lk_handoff_qualified'] = True
        with self.assertRaisesRegex(ValueError, 'cannot qualify LK'):
            boot.validate_adb_snapshot(bad)


class FastbootObservationTests(unittest.TestCase):
    def setUp(self):
        self.observation = json.loads((ROOT / 'loader/mapple/boot/fastboot-observation.json').read_text())

    def test_partition_metadata_and_fetch_denial_are_reported_without_handoff_authority(self):
        report = boot.validate_fastboot_observation(self.observation)
        self.assertEqual(report['status'], 'OBSERVED_ONLY')
        self.assertEqual(report['partitions']['lk']['size'], 0x800000)
        self.assertEqual(report['partitions']['dtbo']['size'], 0x2000000)
        self.assertFalse(report['fetch_supported'])
        self.assertEqual(report['images_read'], [])
        self.assertFalse(report['version_sources_match'])
        self.assertTrue(report['unlocked'])
        self.assertFalse(report['secure'])

    def test_fastboot_snapshot_rejects_claimed_read_images_or_private_tokens(self):
        bad = copy.deepcopy(self.observation); bad['images_read'] = ['lk.img']
        with self.assertRaises(ValueError): boot.validate_fastboot_observation(bad)
        bad = copy.deepcopy(self.observation); bad['unlock_token'] = 'copied-token'
        with self.assertRaises(ValueError): boot.validate_fastboot_observation(bad)
        bad = copy.deepcopy(self.observation); bad['fetch']['supported'] = True
        with self.assertRaises(ValueError): boot.validate_fastboot_observation(bad)


class AdtTests(unittest.TestCase):
    def setUp(self):
        self.blob = boot.candidate_adt(EVIDENCE)

    def test_real_apple_format_and_selected_driver_bindings(self):
        nodes = boot.read_adt(self.blob)
        self.assertEqual(nodes['/']['name'], b'device-tree\0')
        self.assertEqual(struct.unpack('<I', nodes['/cpus/cpu7']['reg'])[0], 0x700)
        self.assertEqual(struct.unpack('<3Q', nodes['/arm-io']['ranges']), (0, 0xc000000, 0x240000))
        result = boot.validate_adt(self.blob, config('adt.toml'), EVIDENCE)
        self.assertTrue(result['structure_valid'])
        self.assertFalse(result['qualified'])
        self.assertIn('adt.qualified_timebase_frequency', result['blockers'])
        self.assertNotIn('timebase-frequency', nodes['/cpus/cpu0'])
        self.assertNotIn('state', nodes['/cpus/cpu0'])
        self.assertNotIn('chip-id', nodes['/chosen'])
        self.assertNotIn('random-seed', nodes['/chosen'])

    def test_gic_translation_and_timer_omission_are_reported_explicitly(self):
        snapshot = json.loads((ROOT / 'loader/mapple/boot/adb-observation.json').read_text())
        platform = snapshot['fdt']['gic_timer_platform']
        result = boot.validate_adt(self.blob, config('adt.toml'), EVIDENCE, platform)
        self.assertEqual(result['gic_mapping']['status'], 'FDT_TRANSLATION_CHECKED')
        self.assertEqual(result['gic_mapping']['source_register_count'], 3)
        self.assertEqual(result['gic_mapping']['apple_adt_register_count'], 2)
        self.assertEqual(result['gic_mapping']['source_indices'], [0, 1])
        self.assertEqual(result['gic_mapping']['third_source_tuple_role'], 'INTPOL')
        self.assertEqual(result['timer_mapping']['status'], 'OBSERVED_NOT_MAPPED')
        self.assertEqual(result['timer_mapping']['frequency_hz'], 13_000_000)
        self.assertFalse(result['timer_mapping']['copied_to_apple_adt'])
        self.assertFalse(result['timer_mapping']['usable_as_xnu_timebase'])
        self.assertFalse(result['timer_mapping']['runtime_qualified'])

    def test_rejects_noncanonical_gic_bus_span_and_overqualified_timer(self):
        old = struct.pack('<3Q', 0, 0x0c000000, 0x240000)
        self.assertEqual(self.blob.count(old), 1)
        changed_span = self.blob.replace(old, struct.pack('<3Q', 0, 0x0c000000, 0x250000))
        with self.assertRaisesRegex(ValueError, 'exact translation'):
            boot.validate_adt(changed_span, config('adt.toml'), EVIDENCE)
        snapshot = json.loads((ROOT / 'loader/mapple/boot/adb-observation.json').read_text())
        platform = copy.deepcopy(snapshot['fdt']['gic_timer_platform'])
        platform['timer']['usable_as_xnu_timebase'] = True
        with self.assertRaisesRegex(ValueError, 'cannot qualify'):
            boot.validate_adt(self.blob, config('adt.toml'), EVIDENCE, platform)

    def test_rejects_truncation_trailing_data_and_fdt(self):
        for blob in (self.blob[:-1], self.blob + bytes(4), bytes.fromhex('d00dfeed') + bytes(40)):
            with self.assertRaises(ValueError): boot.read_adt(blob)

    def test_rejects_duplicate_children_and_long_property(self):
        duplicate = boot.adt_node('device-tree', children=[boot.adt_node('cpus'), boot.adt_node('cpus')])
        with self.assertRaises(ValueError): boot.read_adt(duplicate)
        with self.assertRaises(ValueError): boot.adt_node('node', {'x' * 32: b''})

    def test_rejects_changed_gic_translation(self):
        old = struct.pack('<3Q', 0, 0xc000000, 0x240000)
        self.assertEqual(self.blob.count(old), 1)
        blob = self.blob.replace(old, struct.pack('<3Q', 0, 0x10000000, 0x240000))
        with self.assertRaises(ValueError): boot.validate_adt(blob, config('adt.toml'), EVIDENCE)

    def test_cannot_remove_required_review_to_hide_missing_hardware(self):
        cfg = config('adt.toml'); del cfg['reviews']['timebase']
        with self.assertRaises(ValueError): boot.validate_adt(self.blob, cfg, EVIDENCE)


class MemoryTests(unittest.TestCase):
    def test_pending_addresses_are_not_allocated_from_total_dram(self):
        result = memory_check(config('memory.toml'))
        self.assertEqual(result['assigned_regions'], {})
        self.assertFalse(result['qualified'])
        self.assertIn('memory.confirmed_system_ram_ranges', result['blockers'])
        self.assertEqual(result['relative_layout']['top_of_kernel_data_offset'], 0xeea000)

    def test_synthetic_nonoverlap_and_relative_loader_layout(self):
        result = memory_check(synthetic_plan())
        self.assertEqual(result['relative_layout']['boot_args_offset'], 0xee9000)
        self.assertFalse(result['qualified'])  # Dynamic reservation ownership is still missing.
        self.assertTrue(any(x.startswith('memory.dynamic.') for x in result['blockers']))

    def test_fixed_unknown_and_framebuffer_ranges_cannot_be_overridden_by_system_ram(self):
        for base in (0x70000000, 0x8e000000, 0x7be80000):
            plan = synthetic_plan(); plan['regions']['xnu_memory']['base'] = base
            with self.assertRaises(ValueError): memory_check(plan)

    def test_shim_payload_and_xnu_must_not_overlap(self):
        plan = synthetic_plan(); plan['regions']['payload']['base'] = plan['regions']['shim']['base']
        with self.assertRaises(ValueError): memory_check(plan)

    def test_bad_sizes_alignment_overflow_and_missing_roles(self):
        for role, key, value in (('shim', 'size', 4096), ('shim', 'base', 0x45000001),
                                 ('kernel', 'size', 4096), ('fdt', 'base', (1 << 64) - 4096),
                                 ('shim', 'base', True)):
            plan = synthetic_plan(); plan['regions'][role][key] = value
            with self.assertRaises(ValueError): memory_check(plan)
        plan = synthetic_plan(); del plan['regions']['payload']
        with self.assertRaises(ValueError): memory_check(plan)

    def test_wrong_adt_boot_args_offsets_are_rejected(self):
        plan = synthetic_plan()
        plan['regions']['adt']['base'] += 8192; plan['regions']['boot_args']['base'] += 8192
        with self.assertRaises(ValueError): memory_check(plan)

    def test_positive_system_ram_evidence_is_required(self):
        plan = synthetic_plan()
        plan['system_ram'] = [dict(base=0x41000000, size=0x1000000, verified=True, evidence='synthetic')]
        with self.assertRaises(ValueError): memory_check(plan)

    def test_system_ram_ranges_must_be_disjoint(self):
        plan = synthetic_plan()
        plan['system_ram'] = [
            dict(base=0x41000000, size=0x1000000, verified=True, evidence='synthetic'),
            dict(base=0x41800000, size=0x1000000, verified=True, evidence='synthetic')]
        with self.assertRaisesRegex(ValueError, 'overlap'):
            memory_check(plan)

    def test_dynamic_reservation_intersection_is_rejected(self):
        plan = synthetic_plan()
        r = next(r for r in EVIDENCE['hardware']['dynamic_reservations'] if 'consys-' in r['name'])
        plan['dynamic_allocations'] = [dict(name=r['name'], base=0x41000000, size=r['size'],
                                            verified=True, evidence='synthetic')]
        with self.assertRaises(ValueError): memory_check(plan)

    def test_dynamic_alloc_ranges_do_not_make_outside_dram_usable(self):
        plan = synthetic_plan()
        r = next(r for r in EVIDENCE['hardware']['dynamic_reservations'] if 'zone-movable' in r['name'])
        plan['dynamic_allocations'] = [dict(name=r['name'], base=0x140000000, size=r['size'],
                                            verified=True, evidence='synthetic')]
        with self.assertRaises(ValueError): memory_check(plan)


class LkTests(unittest.TestCase):
    def test_recovery_fdt_is_not_treated_as_an_entry_snapshot(self):
        result = boot.validate_lk(config('lk-contract.toml'), config('memory.toml'))
        self.assertIn('lk.observed.x0_fdt_pa', result['blockers'])
        self.assertIn('lk.observed.current_el', result['blockers'])
        self.assertFalse(result['qualified'])

    def test_el2_cache_enabled_or_wrong_initrd_format_rejected(self):
        for key, value in (('current_el', 2), ('sctlr_el1', 1), ('sctlr_el1', 0x1000),
                           ('initrd_property_bytes', 16)):
            lk = config('lk-contract.toml'); lk['observed'][key] = value
            with self.assertRaises(ValueError): boot.validate_lk(lk, synthetic_plan())

    def test_actual_payload_end_need_not_equal_page_rounded_allocation(self):
        lk, plan = config('lk-contract.toml'), synthetic_plan()
        lk['observed'] = dict(lk['required'], sctlr_el1=0, entry_pa=plan['regions']['shim']['base'],
                              x0_fdt_pa=plan['regions']['fdt']['base'], fdt_total_size=253104,
                              initrd_start=plan['regions']['payload']['base'],
                              initrd_end=plan['regions']['payload']['base'] + 14764592,
                              initrd_property_bytes=8)
        self.assertTrue(boot.validate_lk(lk, plan, payload_size=14764592)['structure_valid'])
        lk['observed']['initrd_end'] -= 1
        with self.assertRaises(ValueError): boot.validate_lk(lk, plan, payload_size=14764592)

    def test_rejects_header_and_pointer_mismatch(self):
        with self.assertRaises(ValueError): boot.validate_lk(config('lk-contract.toml'), synthetic_plan(), image=bytes(64))
        lk = config('lk-contract.toml'); lk['observed']['x0_fdt_pa'] = 0x48000008
        with self.assertRaises(ValueError): boot.validate_lk(lk, synthetic_plan())

    def test_boot_args_offsets_match_xnu_8796_and_physical_vs_virtual_contract(self):
        self.assertEqual(boot.BOOT_ARGS.size, 736)
        raw = boot.BOOT_ARGS.pack(2, 2, 0xfffffff007004000, 0x41000000, 0x2000000, 0x41eea000,
                                  *([0] * 6), 0, 0xfffffff007eec000, 2428, b'-v', 0, 0x2000000)
        self.assertEqual(struct.unpack_from('<Q', raw, 16)[0], 0x41000000)
        self.assertEqual(struct.unpack_from('<Q', raw, 96)[0], 0xfffffff007eec000)
        self.assertEqual(raw[108:110], b'-v')
        self.assertEqual(struct.unpack_from('<Q', raw, 720)[0], 0)


class PreparationTests(unittest.TestCase):
    def test_adt_package_separates_recovery_facts_from_runtime_requirements(self):
        cfg = tomllib.loads((ROOT / 'loader/mapple/loader.toml').read_text())
        temp_root = ROOT / 'out/test-tmp'; temp_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=temp_root) as tmp:
            report = boot.prepare(ROOT, cfg, Path(tmp))
            package = json.loads((Path(tmp) / 'cannong.adt-data.json').read_text())
            self.assertFalse(package['qualified'])
            self.assertFalse(package['jump_authorized'])
            self.assertEqual(package['confirmed']['recovery_only']['initrd']['start'], 0x47c80000)
            self.assertEqual(package['confirmed']['recovery_only']['initrd']['end_exclusive'], 0x495dcfe2)
            self.assertEqual(len(package['confirmed']['recovery_only']['fixed_reservations']), 21)
            self.assertEqual(len(package['confirmed']['recovery_only']['dynamic_reservation_requests']), 11)
            self.assertEqual(package['confirmed']['gic_binding_from_local_mt6853_dts']['third_register_label'], 'INTPOL')
            self.assertIn('LK CurrentEL', package['runtime_required'][0])
            self.assertEqual(package['confirmed']['linux_recovery_snapshot']['status'], 'OBSERVED_ONLY')
            self.assertEqual(package['fastboot_readonly_observation']['status'], 'OBSERVED_ONLY')
            self.assertFalse(report['handoff_enabled'])

    def test_all_three_reports_remain_unqualified_and_payload_adt_is_not_enabled(self):
        cfg = tomllib.loads((ROOT / 'loader/mapple/loader.toml').read_text())
        temp_root = ROOT / 'out/test-tmp'; temp_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=temp_root) as tmp:
            result = boot.prepare(ROOT, cfg, Path(tmp))
            self.assertFalse(result['handoff_enabled'])
            self.assertFalse(result['hardware_qualified'])
            self.assertFalse(result['readiness']['jump_authorized'])
            self.assertEqual(result['adb_snapshot']['status'], 'OBSERVED_ONLY')
            self.assertEqual(result['adb_snapshot']['system_ram_ranges'], 18)
            self.assertEqual(len(result['adb_snapshot']['system_ram_intervals']), 18)
            self.assertEqual(result['adb_snapshot']['fdt']['sha256'],
                             '5d3ea5c763c0cd65196766d74dcfe43374ada0879be719316b7e02775d40ec1a')
            self.assertEqual(result['stock_firmware']['status'], 'OBSERVED_ONLY')
            self.assertFalse(result['stock_firmware']['jump_authorized'])
            self.assertTrue(result['stock_firmware']['stock_fdt_matches_prebuilt'])
            self.assertEqual(result['readiness']['status'], 'BLOCKED')
            self.assertEqual(result['diagnostic_marker']['status'], 'BLOCKED')
            self.assertFalse(result['diagnostic_marker']['marker_write_enabled'])
            self.assertIn('ttyS0,921600n1', result['diagnostic_marker']['console_arguments'])
            ready = {item['id'] for item in result['readiness']['conditions'] if item['status'] == 'READY'}
            self.assertIn('adt_structure', ready)
            self.assertNotIn('xnu_handoff', ready)
            for key in ('apple_adt', 'memory', 'lk'): self.assertFalse(result[key]['qualified'])
            self.assertTrue((Path(tmp) / 'cannong.candidate.adt').exists())
            cfg['handoff_enabled'] = True
            with self.assertRaises(ValueError): boot.prepare(ROOT, cfg, Path(tmp))

    @unittest.skipUnless((ROOT.parent / 'local-evidence/cannong-recovery-active.dtb').exists(), 'local FDT evidence only')
    def test_recorded_hardware_is_exactly_the_local_active_fdt(self):
        data = (ROOT.parent / 'local-evidence/cannong-recovery-active.dtb').read_bytes()
        self.assertEqual(boot.digest(data), EVIDENCE['active_fdt_sha256'])
        self.assertEqual(boot.extract_fdt(data), EVIDENCE['hardware'])
        self.assertEqual(len(EVIDENCE['hardware']['fixed_reservations']), 21)
        self.assertEqual(len(EVIDENCE['hardware']['dynamic_reservations']), 11)
        with self.assertRaises(ValueError): boot.fdt_nodes(data[:40])

    def test_source_guard_rejects_binaries_and_outputs(self):
        spec = importlib.util.spec_from_file_location('guard', ROOT / 'scripts/check-source-inputs.py')
        guard = importlib.util.module_from_spec(spec); spec.loader.exec_module(guard)
        guard.check_blob('docs/notes.md', b'valid text')
        for path, data in [('kernel.macho', b'text'), ('out/output.txt', b'text'),
                           ('blob.txt', b'\0binary'), ('huge.txt', bytes(1048577))]:
            with self.assertRaises(ValueError): guard.check_blob(path, data)


if __name__ == '__main__': unittest.main()

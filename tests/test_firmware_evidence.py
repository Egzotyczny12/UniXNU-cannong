import copy
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import firmware_evidence as firmware


def align(value, step=2048):
    return (value + step - 1) & -step


def minimal_fdt():
    strings = b'model\0compatible\0#address-cells\0#size-cells\0'
    names = {key: strings.index(key.encode() + b'\0') for key in ('model', 'compatible', '#address-cells', '#size-cells')}
    def prop(name, value):
        return struct.pack('>III', 3, len(value), names[name]) + value + bytes(-len(value) % 4)
    structure = bytearray(struct.pack('>I', 1) + b'\0\0\0\0')
    structure += prop('model', b'MT6853\0')
    structure += prop('compatible', b'mediatek,MT6853\0')
    structure += prop('#address-cells', struct.pack('>I', 2))
    structure += prop('#size-cells', struct.pack('>I', 2))
    structure += struct.pack('>II', 2, 9)
    reserve_offset = 40
    struct_offset = 56
    strings_offset = struct_offset + len(structure)
    total = strings_offset + len(strings)
    header = struct.pack('>10I', 0xd00dfeed, total, struct_offset, strings_offset,
                         reserve_offset, 17, 16, 0, len(strings), len(structure))
    return header + bytes(16) + bytes(structure) + strings


def dt_table(tree):
    total = 64 + len(tree)
    header = struct.pack('>8I', firmware.DT_TABLE_MAGIC, total, 32, 32, 1, 32, 2048, 0)
    entry = struct.pack('>8I', len(tree), 64, 0, 0, 0, 0, 0, 0)
    return header + entry + tree


def android_boot(tree, overlay=None):
    page, ksize, rsize = 2048, 64, 64
    kernel_off = page
    ramdisk_off = align(kernel_off + ksize)
    second_off = align(ramdisk_off + rsize)
    pos = align(second_off)
    image = bytearray(pos)
    if overlay:
        image.extend(overlay)
        while len(image) % page:
            image.append(0)
    dtb_off = len(image)
    packed_tree = dt_table(tree)
    image.extend(packed_tree)
    header = bytearray(1660)
    header[:8] = b'ANDROID!'
    struct.pack_into('<10I', header, 8, ksize, 0x40080000, rsize, 0x47c80000,
                     0, 0, 0, page, 2, 0x1800017a)
    if overlay:
        struct.pack_into('<I', header, 1632, len(overlay))
        struct.pack_into('<Q', header, 1636, pos)
    struct.pack_into('<I', header, 1644, 1660)
    struct.pack_into('<II', header, 1648, len(packed_tree), 0x4bc80000)
    image[:len(header)] = header
    return bytes(image)


def minimal_lk_stub():
    image = bytearray(0x200 + 0x164cac)
    struct.pack_into('<II', image, 0, 0x58881688, 0x164cac)
    words = {0x200: 0xea000007, 0x22c: 0xee110f10, 0x230: 0xe3c00a0b,
             0x234: 0xe3c00005, 0x238: 0xe3800002, 0x23c: 0xee010f10,
             0x258: 0xe4903004, 0x25c: 0xe4813004, 0x264: 0x1afffffb,
             0x26c: 0xe12fff10, 0x310: 0xfa00991e}
    for offset, value in words.items():
        struct.pack_into('<I', image, offset, value)
    struct.pack_into('<4I', image, 0x270, 0x4c400020, 0x4c400000,
                     0x4c564cac, 0x4c400080)
    return bytes(image)


class ImageParserTests(unittest.TestCase):
    def test_python_fdt_parser_rejects_overlapping_structure_and_strings_blocks(self):
        tree = minimal_fdt()
        firmware.fdt_nodes(tree)

        overlapping = bytearray(tree)
        structure_size = struct.unpack_from('>I', tree, 36)[0]
        strings_size = struct.unpack_from('>I', tree, 32)[0]
        struct.pack_into('>I', overlapping, 36, structure_size + strings_size)
        with self.assertRaises(ValueError):
            firmware.fdt_nodes(bytes(overlapping))

    def test_lk_early_stub_is_audited_without_claiming_final_handoff(self):
        report = firmware.parse_lk_entry_stub(minimal_lk_stub())
        self.assertEqual(report['sctlr_bits_cleared_mask'], '0xb005')
        self.assertEqual(report['sctlr_bits_set_mask'], '0x2')
        self.assertEqual(report['copy_target_pa'], '0x4c400000')
        self.assertEqual(report['copy_size'], '0x164cac')
        self.assertEqual(report['post_copy_branch_pa'], '0x4c400080')
        self.assertEqual(report['c_entry_raw_offset'], '0x26790')
        self.assertFalse(report['final_linux_entry_confirmed'])
        self.assertIsNone(report['final_x0_x3'])
        self.assertIsNone(report['initial_exception_level'])

    def test_lk_early_stub_rejects_instruction_or_literal_drift(self):
        bad = bytearray(minimal_lk_stub())
        struct.pack_into('<I', bad, 0x230, 0xe3c00000)
        with self.assertRaisesRegex(ValueError, 'instruction sequence'):
            firmware.parse_lk_entry_stub(bytes(bad))
        bad = bytearray(minimal_lk_stub())
        struct.pack_into('<I', bad, 0x274, 0x40080000)
        with self.assertRaisesRegex(ValueError, 'literal values'):
            firmware.parse_lk_entry_stub(bytes(bad))

    def test_android_boot_v2_reads_nested_dt_table_and_tree(self):
        report = firmware.parse_android_boot_v2(android_boot(minimal_fdt()))
        self.assertEqual(report['dtb_table']['entries'][0]['model'], 'MT6853')
        self.assertEqual(report['dtb_fdt_size'], len(minimal_fdt()))
        self.assertEqual(report['kernel_addr'], 0x40080000)
        self.assertEqual(report['ramdisk_addr'], 0x47c80000)

    def test_recovery_header_bounds_and_parses_recovery_overlay_before_base_dtb(self):
        overlay = dt_table(minimal_fdt())
        report = firmware.parse_android_boot_v2(android_boot(minimal_fdt(), overlay))
        self.assertEqual(report['recovery_dtbo']['entry_count'], 1)
        self.assertEqual(report['recovery_dtbo']['entries'][0]['model'], 'MT6853')

    def test_base_tree_reports_no_overlay_fixup_nodes(self):
        summary = firmware._fdt_summary(minimal_fdt())
        self.assertEqual(summary['overlay_fragment_nodes'], 0)
        self.assertEqual(summary['overlay_fixups_properties'], 0)

    def test_android_boot_rejects_bad_dtb_bounds_and_version(self):
        image = bytearray(android_boot(minimal_fdt()))
        struct.pack_into('<I', image, 1648, 0xffffffff)
        with self.assertRaisesRegex(ValueError, 'bounds'):
            firmware.parse_android_boot_v2(bytes(image))
        image = bytearray(android_boot(minimal_fdt()))
        struct.pack_into('<I', image, 40, 1)
        with self.assertRaisesRegex(ValueError, 'version'):
            firmware.parse_android_boot_v2(bytes(image))

    def test_dt_table_rejects_out_of_bounds_entry(self):
        broken = bytearray(dt_table(minimal_fdt()))
        struct.pack_into('>I', broken, 36, 0xfffffff0)
        with self.assertRaisesRegex(ValueError, 'entry bounds'):
            firmware.parse_dt_table(bytes(broken))

    def test_dt_table_rejects_entry_directory_overlapping_header(self):
        broken = bytearray(dt_table(minimal_fdt()))
        struct.pack_into('>I', broken, 20, 16)
        with self.assertRaisesRegex(ValueError, 'table bounds'):
            firmware.parse_dt_table(bytes(broken))

    def test_dt_table_rejects_entry_directory_overlapping_header(self):
        broken = bytearray(dt_table(minimal_fdt()))
        struct.pack_into('>I', broken, 20, 16)
        with self.assertRaisesRegex(ValueError, 'table bounds'):
            firmware.parse_dt_table(bytes(broken))


class TrackedFirmwareEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.record = json.loads((ROOT / 'loader/mapple/boot/stock-firmware-evidence.json').read_text())

    def test_record_is_observation_only_and_matches_existing_dtbs(self):
        result = firmware.validate_record(self.record)
        self.assertEqual(result['status'], 'OBSERVED_ONLY')
        self.assertFalse(result['jump_authorized'])
        self.assertTrue(result['stock_fdt_matches_prebuilt'])
        self.assertEqual(len(result['remaining_blockers']), 8)
        self.assertEqual(result['lk_early_stub']['copy_target_pa'], '0x4c400000')
        self.assertFalse(result['lk_early_stub']['final_linux_entry_confirmed'])
        self.assertTrue(all(x['manifest_md5_verified'] for x in self.record['files'].values()))
        self.assertEqual(self.record['dtbo']['fragment_target_values'], [0xffffffff])
        self.assertFalse(self.record['dtbo']['merge_or_target_resolution_verified'])

    def test_record_rejects_hash_drift_or_claimed_handoff(self):
        bad = copy.deepcopy(self.record)
        bad['stock_fdt']['sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'digests disagree'):
            firmware.validate_record(bad)
        bad = copy.deepcopy(self.record)
        bad['jump_authorized'] = True
        with self.assertRaisesRegex(ValueError, 'OBSERVED_ONLY'):
            firmware.validate_record(bad)
        bad = copy.deepcopy(self.record)
        bad['lk']['static_entry_stub']['source_image_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'overclaims final handoff'):
            firmware.validate_record(bad)

    def test_record_rejects_conflated_recovery_memory_and_static_lk_claim(self):
        bad = copy.deepcopy(self.record)
        bad['comparisons']['adb_recovery_fdt']['memory'] = bad['stock_fdt']['memory']
        with self.assertRaisesRegex(ValueError, 'conflated'):
            firmware.validate_record(bad)
        bad = copy.deepcopy(self.record)
        bad['lk']['entry_state_confirmed'] = True
        with self.assertRaisesRegex(ValueError, 'qualification'):
            firmware.validate_record(bad)
        bad = copy.deepcopy(self.record)
        bad['lk']['static_entry_stub']['final_exception_level'] = 'EL2'
        with self.assertRaisesRegex(ValueError, 'overclaims final handoff'):
            firmware.validate_record(bad)

    def test_record_rejects_boot_header_mblock_address_disagreement(self):
        bad = copy.deepcopy(self.record)
        bad['comparisons']['adb_recovery_fdt']['mblock_allocations']['kernel_addr_mb']['base'] += 4096
        with self.assertRaisesRegex(ValueError, 'mblock'):
            firmware.validate_record(bad)


if __name__ == '__main__':
    unittest.main()

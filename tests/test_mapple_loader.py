import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('mapple', ROOT / 'scripts/mapple-loader.py')
mapple = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mapple)
VA = 0xfffffff007004000


def native():
    data = bytearray(4096)
    struct.pack_into('<8I', data, 0, 0xfeedfacf, 0x100000c, 0, 2, 2, 360, 0, 0)
    struct.pack_into('<II16s4Q4I', data, 32, 0x19, 72, b'__TEXT', VA, 4096, 0, 4096, 7, 5, 0, 0)
    struct.pack_into('<4I', data, 104, 5, 288, 6, 68)
    struct.pack_into('<Q', data, 104 + 272, VA + 512)
    return data


def native_with_local_relocations(count=2):
    data = native()
    struct.pack_into('<I', data, 16, 3)  # ncmds
    struct.pack_into('<I', data, 20, 440)  # sizeofcmds
    struct.pack_into('<II', data, 392, 0xb, 80)  # LC_DYSYMTAB
    values = [0] * 18
    values[16] = 1024
    values[17] = count
    struct.pack_into('<18I', data, 400, *values)
    for i in range(count):
        struct.pack_into('<II', data, 1024 + i * 8, 0x100 + i * 8, 3 << 25)
    return data


def native_with_thread_starts(size=0):
    data = bytearray(4096)
    struct.pack_into('<8I', data, 0, 0xfeedfacf, 0x100000c, 0, 2, 2, 440, 0, 0)
    struct.pack_into('<II16s4Q4I', data, 32, 0x19, 152, b'__TEXT', VA,
                     4096, 0, 4096, 7, 5, 1, 0)
    struct.pack_into('<16s16sQQ8I', data, 104, b'__thread_starts', b'__TEXT',
                     VA + 0x100, size, 256, 0, 0, 0, 0, 0, 0, 0)
    struct.pack_into('<II', data, 184, 5, 288)  # LC_UNIXTHREAD
    struct.pack_into('<Q', data, 184 + 272, VA + 512)
    return data


class PayloadTests(unittest.TestCase):
    def test_shim_reviews_memory_after_ctx1_without_opening_handoff_gate(self):
        source = (ROOT / 'loader/mapple/cannong.c').read_text()
        self.assertIn('cannong_memory_review_startup(', source)
        self.assertIn('cannong_fdt_platform_parse(', source)
        self.assertIn('cannong_fdt_platform_validate_context(', source)
        self.assertIn('memory_review.memory_layout_valid', source)
        self.assertIn('memory_review.jump_authorized', source)
        self.assertIn('cannong_handoff_ready == 1', source)
        self.assertNotIn('cannong_handoff_ready = 1', source)

    def test_cannong_adapter_passes_entry_state_and_guards_fdt(self):
        (ROOT / 'out').mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / 'out') as tmp:
            work = Path(tmp)
            (work / 'start.S').write_text(
                '2:\tmov\tx0, x19\n\tbl\tshim_main\n')
            (work / 'loader.c').write_text(
                '#include "cannong_payload.h"\n'
                '_Static_assert(__builtin_offsetof(struct boot_args, CommandLine) == 108, "boot_args layout");\n'
                'const char *loader_boot(uintptr_t dtb)\n{\n\tuint64_t rd_start, rd_end;\n'
                '\tpa_of_va_base = phys_base - p->virt_base;\n\n'
                '\t/* The payload must not overlap where the kernel goes. */\n'
                '\tif (rd_end > phys_base && rd_start < phys_base + mem_size && phys_base == p->phys_base)\n'
                '\t\treturn "ramdisk overlaps kernel memory";\n'
                '\tuintptr_t adt_pa = p->kernel_end + pa_of_va_base;\n'
                '\tcopy64(adt_pa, rd_start + p->adt_off, p->adt_size);\n'
                '\tuintptr_t ba_pa = (adt_pa + p->adt_size + PAGE_16K - 1) & ~(PAGE_16K - 1);\n'
                '\tuintptr_t top = ba_pa + PAGE_16K;\n'
                '\tzero64(ba_pa, PAGE_16K);\n'
                '\tvolatile struct boot_args *ba = (volatile struct boot_args *)ba_pa;\n'
                '\tba->Revision = 2;\n\tba->Version = 2;\n'
                '\tba->virtBase = p->virt_base;\n\tba->physBase = phys_base;\n'
                '\tba->memSize = mem_size;\n\tba->topOfKernelData = top;\n'
                '#ifndef CANNONG_SHIM\n\tba->Video.v_baseAddr = FB_BASE;\n'
                '\tba->Video.v_display = 1;\n\tba->Video.v_rowBytes = FB_STRIDE;\n'
                '\tba->Video.v_width = FB_W;\n\tba->Video.v_height = FB_H;\n'
                '\tba->Video.v_depth = 32;\n#endif\n'
                '\tba->deviceTreeP = adt_pa - pa_of_va_base;\t/* xnu reads it with the MMU on: a VA */\n'
                '\tba->deviceTreeLength = (uint32_t)p->adt_size;\n'
                '#ifdef MT6781_SHIM\n\tconst char *line = cmdline;\n'
                '#else\n\tconst char *line = p->cmdline;\n#endif\n'
                '\tfor (int i = 0; i < BOOT_LINE_LENGTH; i++)\n'
                '\t\tba->CommandLine[i] = line[i];\n'
                '\tba->memSizeActual = mem_size;\n')

            mapple.adapt_cannong_sources(work)
            start = (work / 'start.S').read_text()
            loader = (work / 'loader.c').read_text()
            self.assertIn('mrs\tx1, CurrentEL', start)
            self.assertIn('mrs\tx2, sctlr_el1', start)
            self.assertIn('mrs\tx3, mpidr_el1', start)
            self.assertIn('deviceTreeP) == 96', loader)
            self.assertIn('deviceTreeLength) == 104', loader)
            self.assertIn('bootFlags) == 720', loader)
            self.assertIn('sizeof(struct boot_args) == 736', loader)
            self.assertIn('if (!cannong_fdt_validate(dtb, &cannong_fdt_bytes))', loader)
            self.assertIn('cannong_memory_validate_layout(', loader)
            self.assertIn('source_payload = { rd_start, rd_end - rd_start }', loader)
            self.assertIn('boot_args_page = { ba_pa, PAGE_16K }', loader)
            self.assertIn('cannong_boot_args_build(', loader)
            self.assertIn('device_tree_length = (uint32_t)p->adt_size', loader)
            self.assertNotIn('ba->Revision = 2', loader)
            self.assertNotIn('ba->memSizeActual = mem_size', loader)

    def test_cannong_adapter_fails_closed_on_unpinned_source(self):
        (ROOT / 'out').mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / 'out') as tmp:
            work = Path(tmp)
            (work / 'start.S').write_text('unrecognized start sequence\n')
            with self.assertRaisesRegex(ValueError, 'entry sequence differs'):
                mapple.adapt_cannong_sources(work)

    def test_exact_upstream_layout_and_segment_round_trip(self):
        data = native()
        payload, info = mapple.stage(data, '-v keepsyms=1')
        self.assertEqual(mapple.HEADER.size, 0x2a8)
        self.assertEqual(mapple.SEGMENT.size, 32)
        header = mapple.HEADER.unpack_from(payload)
        self.assertEqual(header[:3], (b'MAPPLEPL', 1, 1))
        self.assertEqual(header[3:5], (VA, VA + 512))
        self.assertEqual(header[6], 0)  # No fabricated Apple ADT.
        self.assertEqual(header[8:10], (0, 0))  # No guessed physical allocation.
        va, size, offset, length = mapple.SEGMENT.unpack_from(payload, 0x2a8)
        self.assertEqual((va, size, length), (VA, 4096, 4096))
        self.assertEqual(payload[offset:offset + length], data)
        self.assertEqual(info['entry_va'], hex(VA + 512))

    def test_zero_slide_makes_canonical_local_relocations_runtime_noops(self):
        inventory = mapple.macho_relocation_inventory(native_with_local_relocations())
        self.assertEqual(inventory['local_relocation_records'], 2)
        self.assertEqual(inventory['external_relocation_records'], 0)
        self.assertEqual(inventory['local_relocation_type_counts'], {'0': 2})
        self.assertEqual(inventory['local_relocation_width_bytes'], {'8': 2})
        self.assertEqual(inventory['local_relocation_pcrel_records'], 0)
        self.assertFalse(inventory['loader_applies_dysymtab_relocations'])
        self.assertEqual(inventory['macho_filetype'], 2)
        self.assertEqual(inventory['text_vmaddr'], VA)
        review = mapple.relocation_review(inventory, virtual_slide=0)
        self.assertEqual(review['status'], 'NO_RUNTIME_RELOCATION_REQUIRED')
        self.assertFalse(review['xnu_startup_consumes_dysymtab_relocations'])
        unknown = mapple.relocation_review(inventory, virtual_slide=None)
        self.assertEqual(unknown['status'], 'REVIEW_REQUIRED')
        self.assertTrue(any('runtime virtual slide' in item for item in unknown['requirements']))

    def test_nonzero_slide_is_blocked_without_thread_starts_or_chained_fixups(self):
        inventory = mapple.macho_relocation_inventory(native_with_local_relocations())
        self.assertEqual(inventory['thread_starts_section_count'], 0)
        self.assertEqual(mapple.relocation_review(inventory, virtual_slide=0x1000)['status'],
                         'REVIEW_REQUIRED')
        self.assertTrue(any('__thread_starts' in item for item in
                            mapple.relocation_review(inventory, virtual_slide=0x1000)['requirements']))

    def test_incomplete_relocation_inventory_cannot_qualify(self):
        incomplete = {'local_relocation_records': 2, 'external_relocation_records': 0,
                      'chained_fixups_commands': 0}
        self.assertEqual(mapple.relocation_review(incomplete, virtual_slide=0)['status'],
                         'REVIEW_REQUIRED')
        canonical = mapple.macho_relocation_inventory(native_with_local_relocations())
        self.assertEqual(mapple.relocation_review(canonical, virtual_slide=False)['status'],
                         'REVIEW_REQUIRED')

    def test_empty_thread_starts_section_is_distinguished_from_missing(self):
        inventory = mapple.macho_relocation_inventory(native_with_thread_starts(0))
        self.assertEqual(inventory['thread_starts_section_count'], 1)
        self.assertEqual(inventory['thread_starts_bytes'], 0)
        nonempty = mapple.macho_relocation_inventory(native_with_thread_starts(16))
        self.assertEqual(nonempty['thread_starts_bytes'], 16)

    def test_local_relocation_table_bounds_are_checked(self):
        data = native_with_local_relocations()
        struct.pack_into('<I', data, 468, 0xfffffff0)
        with self.assertRaisesRegex(ValueError, 'bounds'):
            mapple.macho_relocation_inventory(data)

    def test_external_and_chained_relocations_remain_open(self):
        inventory = {'local_relocation_records': 1, 'external_relocation_records': 0,
                     'macho_filetype': 2,
                     'chained_fixups_commands': 1, 'local_relocation_type_counts': {'0': 1},
                     'local_relocation_width_bytes': {'8': 1},
                     'local_relocation_pcrel_records': 0,
                     'local_relocation_extern_records': 0,
                     'local_relocation_scattered_records': 0}
        review = mapple.relocation_review(inventory, virtual_slide=0)
        self.assertEqual(review['status'], 'REVIEW_REQUIRED')
        self.assertTrue(any('CHAINED_FIXUPS' in item for item in review['requirements']))
        clean = mapple.relocation_review(mapple.macho_relocation_inventory(native()), virtual_slide=0)
        self.assertEqual(clean['status'], 'NO_RUNTIME_RELOCATION_REQUIRED')

    def test_rejects_arm64e_and_fileset(self):
        for field, value in ((8, 2), (12, 12)):
            data = native()
            struct.pack_into('<I', data, field, value)
            with self.assertRaises(ValueError):
                mapple.kernel_segments(data)

    def test_rejects_truncation_and_segment_overrun(self):
        data = native()
        for truncated in (data[:20], data[:100], data[:-1]):
            with self.assertRaises(ValueError):
                mapple.kernel_segments(truncated)
        struct.pack_into('<Q', data, 32 + 48, 8192)  # filesize > vmsize
        with self.assertRaises(ValueError):
            mapple.kernel_segments(data)

    def test_rejects_entry_outside_executable_data(self):
        data = native()
        struct.pack_into('<Q', data, 104 + 272, VA + 8192)
        with self.assertRaises(ValueError):
            mapple.kernel_segments(data)

    def test_short_linkedit_virtual_size_is_valid(self):
        data = native()
        # A Mach-O segment's vmsize need not be rounded to a hardware page.
        struct.pack_into('<Q', data, 32 + 32, 4095)
        struct.pack_into('<Q', data, 32 + 48, 4095)
        payload, _ = mapple.stage(data, '-v')
        self.assertEqual(mapple.HEADER.unpack_from(payload)[7], VA + 4096)

    def test_rejects_unterminated_command_line(self):
        with self.assertRaises(ValueError):
            mapple.stage(native(), 'x' * 608)
        with self.assertRaises(ValueError):
            mapple.stage(native(), '-v\0x')


if __name__ == '__main__':
    unittest.main()

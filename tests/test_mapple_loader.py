import importlib.util
from pathlib import Path
import struct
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


class PayloadTests(unittest.TestCase):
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

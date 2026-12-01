import importlib.util
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('mapple', ROOT / 'scripts/mapple-loader.py')
mapple = importlib.util.module_from_spec(spec); spec.loader.exec_module(mapple)
spec = importlib.util.spec_from_file_location('container', ROOT / 'scripts/mapple_container.py')
container = importlib.util.module_from_spec(spec); spec.loader.exec_module(container)


def native():
    data = bytearray(4096)
    va = 0xfffffff007004000
    struct.pack_into('<8I', data, 0, 0xfeedfacf, 0x100000c, 0, 2, 2, 360, 0, 0)
    struct.pack_into('<II16s4Q4I', data, 32, 0x19, 72, b'__TEXT', va, 4096, 0, 4096, 7, 5, 0, 0)
    struct.pack_into('<4I', data, 104, 5, 288, 6, 68)
    struct.pack_into('<Q', data, 376, va + 512)
    return bytes(data)


class MappleContainerTests(unittest.TestCase):
    def setUp(self):
        self.kernel = native()
        self.payload, info = mapple.stage(self.kernel, '-v')
        self.report = {'kernel': {'segments': info['segments'], 'entry_va': info['entry_va']}}

    def test_round_trip_matches_kernel_metadata(self):
        result = container.validate(self.payload, self.kernel, self.report)
        self.assertTrue(result['valid'])
        self.assertTrue(result['physical_fields_unassigned'])
        self.assertEqual(result['segment_count'], 1)

    def test_rejects_bad_magic_truncation_and_header_count(self):
        for payload in (self.payload[:40], b'BADMAGIC' + self.payload[8:],
                        self.payload[:12] + struct.pack('<I', 2) + self.payload[16:]):
            with self.assertRaises(ValueError):
                container.validate(payload, self.kernel, self.report)

    def test_rejects_nonzero_trailing_container_data(self):
        payload = bytearray(self.payload + b'\x7f')
        struct.pack_into('<Q', payload, 32, len(payload))
        with self.assertRaisesRegex(ValueError, 'trailing padding'):
            container.validate(payload, self.kernel, self.report)

    def test_rejects_bounds_overlap_metadata_and_enabled_physical_fields(self):
        mutations = []
        bad = bytearray(self.payload); struct.pack_into('<Q', bad, 0x2a8 + 16, len(bad) + 1); mutations.append(bad)
        bad = bytearray(self.payload); struct.pack_into('<Q', bad, 0x2a8, 0xfffffff007008000); mutations.append(bad)
        bad = bytearray(self.payload); struct.pack_into('<Q', bad, 40, 0x40000000); mutations.append(bad)
        for payload in mutations:
            with self.assertRaises(ValueError):
                container.validate(payload, self.kernel, self.report)


if __name__ == '__main__':
    unittest.main()

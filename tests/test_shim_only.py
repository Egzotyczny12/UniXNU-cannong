import json
from pathlib import Path
import struct
import tempfile
import unittest

from scripts import shim_only

ROOT = Path(__file__).resolve().parents[1]
SYMBOLS = {'_head', 'shim_main', 'cannong_handoff_ready', 'loader_boot'}


def arm64_image(size=128):
    image = bytearray(size)
    struct.pack_into('<II', image, 0, 0x14000010, 0)
    struct.pack_into('<QQQ', image, 8, 0, size, 0xA)
    image[56:60] = b'ARM\x64'
    return bytes(image)


class ShimOnlyPackageTests(unittest.TestCase):
    def setUp(self):
        (ROOT / 'out').mkdir(exist_ok=True)
        self.tmp = tempfile.TemporaryDirectory(dir=ROOT / 'out')
        self.directory = Path(self.tmp.name)
        self.image = self.directory / 'input.Image'
        self.image.write_bytes(arm64_image())
        self.package = self.directory / 'package'

    def tearDown(self):
        self.tmp.cleanup()

    def test_creates_self_consistent_nonbootable_shim_only_package(self):
        report = shim_only.create_shim_only_package(
            self.image, 'a' * 64, SYMBOLS, self.package)
        self.assertTrue(report['valid'])
        self.assertFalse(report['xnu_payload_included'])
        self.assertFalse(report['jump_authorized'])
        self.assertFalse(report['handoff_enabled'])
        self.assertEqual(report['load_contract_status'], 'UNQUALIFIED')
        manifest = json.loads((self.package / 'manifest.json').read_text())
        self.assertFalse(manifest['xnu_payload_included'])
        self.assertIsNone(manifest['load_address'])
        self.assertEqual((manifest['entry_offset'], manifest['entry_symbol']), (0, '_head'))
        self.assertEqual(manifest['runtime_state'], 'NOT_RUN')
        self.assertTrue((self.package / 'cannong-shim-test.Image').is_file())
        self.assertFalse((self.package / 'cannong-shim.elf').exists())

    def test_rejects_bad_arm64_header_and_image_extent(self):
        bad_flags = bytearray(arm64_image())
        struct.pack_into('<Q', bad_flags, 24, 0)
        bad_branch = bytearray(arm64_image())
        struct.pack_into('<I', bad_branch, 0, 0x14010000)
        for image in (bytes(128), arm64_image()[:-1], bytes(bad_flags),
                      bytes(bad_branch),
                      arm64_image().replace(struct.pack('<Q', 128), struct.pack('<Q', 127), 1)):
            with self.subTest(length=len(image)), self.assertRaises(ValueError):
                shim_only.inspect_image(image)

    def test_rejects_handoff_gate_or_missing_shim_symbols(self):
        with self.assertRaisesRegex(ValueError, 'gate disabled'):
            shim_only.create_shim_only_package(
                self.image, 'a' * 64, SYMBOLS, self.package, handoff_enabled=True)
        with self.assertRaisesRegex(ValueError, 'missing a required'):
            shim_only.create_shim_only_package(
                self.image, 'a' * 64, {'_head'}, self.package)

    def test_package_verifier_detects_hash_and_authority_tampering(self):
        shim_only.create_shim_only_package(self.image, 'a' * 64, SYMBOLS, self.package)
        manifest_path = self.package / 'manifest.json'
        manifest = json.loads(manifest_path.read_text())
        manifest['jump_authorized'] = True
        manifest_path.write_text(json.dumps(manifest))
        with self.assertRaisesRegex(ValueError, 'attempts to include XNU'):
            shim_only.verify_shim_only_package(self.package)
        manifest['jump_authorized'] = False
        manifest_path.write_text(json.dumps(manifest))
        (self.package / 'cannong-shim-test.Image').write_bytes(arm64_image()[:-1] + b'X')
        with self.assertRaisesRegex(ValueError, 'differs from its manifest'):
            shim_only.verify_shim_only_package(self.package)


if __name__ == '__main__':
    unittest.main()

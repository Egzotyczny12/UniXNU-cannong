import json
from pathlib import Path
import struct
import tempfile
import unittest

from scripts import boot_preparation
from scripts import shim_only

ROOT = Path(__file__).resolve().parents[1]
SYMBOLS = {'_head', 'shim_main', 'cannong_handoff_ready', 'loader_boot'}
BLOCKERS = [
    'lk.entry_snapshot', 'lk.observed.current_el', 'lk.observed.entry_pa',
    'lk.cache_transition', 'lk.dtb_initrd_handoff', 'lk.physical_placement',
    'lk.recovery', 'lk.watchdog_diagnostics', 'memory.region.shim',
    'memory.ownership_across_lk', 'adt.gic_binding', 'adt.timebase',
]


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
        self.channels = json.loads((ROOT / 'loader/mapple/boot/adb-observation.json').read_text())[
            'fdt']['diagnostic_channels']
        self.marker = boot_preparation.marker_readiness(self.channels, fastboot_fetch_supported=False)
        self.preparation = dict(handoff_enabled=False,
                                readiness=dict(status='BLOCKED', jump_authorized=False),
                                blockers=BLOCKERS, diagnostic_marker=self.marker)

    def tearDown(self):
        self.tmp.cleanup()

    def create_package(self):
        return shim_only.create_shim_only_package(
            self.image, 'a' * 64, SYMBOLS, self.package,
            diagnostic_channels=self.channels, preparation=self.preparation)

    def test_creates_nonbootable_package_with_observed_channels_and_blockers(self):
        report = self.create_package()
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
        channels = manifest['diagnostic_channels']
        self.assertEqual(channels['status'], 'OBSERVED_ONLY')
        self.assertFalse(channels['output_channel_ready'])
        self.assertEqual(channels['uart']['candidates'][0]['reg'],
                         [dict(base=0x11002000, size=0x1000)])
        self.assertEqual(channels['uart']['candidates'][1]['reg'],
                         [dict(base=0x11003000, size=0x1000)])
        self.assertEqual(channels['uart']['ttyS0_node_mapping'], 'UNCONFIRMED')
        self.assertFalse(channels['pstore']['scratch_use_allowed'])
        self.assertTrue(channels['pstore']['candidates'][0]['no_map'])
        self.assertEqual(channels['pstore']['candidates'][0]['reg'],
                         [dict(base=0x4d010000, size=0xe0000)])
        self.assertFalse(channels['framebuffer']['initialization_confirmed'])
        self.assertFalse(channels['framebuffer']['format_confirmed'])
        self.assertEqual(channels['framebuffer']['candidates'][0]['reg'],
                         [dict(base=0x7be80000, size=0x1d80000)])
        conditions = manifest['unverified_preconditions']
        self.assertEqual([x['id'] for x in conditions], list(shim_only.PRECONDITION_IDS))
        self.assertTrue(all(x['status'] == 'BLOCKED' and x['verified'] is False for x in conditions))
        self.assertTrue((self.package / 'cannong-shim-test.Image').is_file())
        self.assertFalse((self.package / 'cannong-shim.elf').exists())

    def test_candidate_channels_cannot_be_promoted_to_ready(self):
        record = shim_only.diagnostic_channel_manifest(self.channels, self.marker)
        for area, key in (('uart', 'register_output_enabled'),
                          ('pstore', 'scratch_use_allowed'),
                          ('framebuffer', 'initialization_confirmed')):
            bad = json.loads(json.dumps(record))
            bad[area][key] = True
            with self.subTest(area=area), self.assertRaises(ValueError):
                shim_only._validate_diagnostic_channel_manifest(bad)
        bad_digest = json.loads(json.dumps(record))
        bad_digest['source_fdt_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'not bound to the recorded recovery FDT'):
            shim_only._validate_diagnostic_channel_manifest(bad_digest)
        bad_blockers = json.loads(json.dumps(record))
        bad_blockers['blockers'] = ['unrelated blocker']
        with self.assertRaisesRegex(ValueError, 'diagnostic blockers are missing'):
            shim_only._validate_diagnostic_channel_manifest(bad_blockers)
        bad_fetch = json.loads(json.dumps(record))
        bad_fetch['recovery']['fastboot_partition_fetch_supported'] = True
        with self.assertRaisesRegex(ValueError, 'recovery route is overqualified'):
            shim_only._validate_diagnostic_channel_manifest(bad_fetch)

    def test_required_preconditions_remain_blocked(self):
        conditions = shim_only.build_preconditions(self.preparation)
        self.assertEqual([item['id'] for item in conditions], list(shim_only.PRECONDITION_IDS))
        self.assertTrue(all(item['status'] == 'BLOCKED' and not item['verified'] for item in conditions))
        bad = json.loads(json.dumps(conditions))
        bad[2]['verified'] = True
        with self.assertRaisesRegex(ValueError, 'was removed, verified'):
            shim_only._validate_preconditions(bad)
        bad = json.loads(json.dumps(conditions))
        bad[2]['blocker_ids'] = []
        bad[2]['evidence_gaps'] = ['unrelated text']
        with self.assertRaisesRegex(ValueError, 'blocker IDs do not match'):
            shim_only._validate_preconditions(bad)

    def test_rejects_bad_arm64_header_and_image_extent(self):
        bad_flags = bytearray(arm64_image())
        struct.pack_into('<Q', bad_flags, 24, 0)
        bad_branch = bytearray(arm64_image())
        struct.pack_into('<I', bad_branch, 0, 0x14010000)
        for image in (bytes(128), arm64_image()[:-1], bytes(bad_flags), bytes(bad_branch),
                      arm64_image().replace(struct.pack('<Q', 128), struct.pack('<Q', 127), 1)):
            with self.subTest(length=len(image)), self.assertRaises(ValueError):
                shim_only.inspect_image(image)

    def test_rejects_handoff_gate_or_missing_shim_symbols(self):
        with self.assertRaisesRegex(ValueError, 'gate disabled'):
            shim_only.create_shim_only_package(
                self.image, 'a' * 64, SYMBOLS, self.package,
                diagnostic_channels=self.channels, preparation=self.preparation,
                handoff_enabled=True)
        with self.assertRaisesRegex(ValueError, 'missing a required'):
            shim_only.create_shim_only_package(
                self.image, 'a' * 64, {'_head'}, self.package,
                diagnostic_channels=self.channels, preparation=self.preparation)

    def test_package_verifier_detects_hash_authority_and_condition_tampering(self):
        self.create_package()
        manifest_path = self.package / 'manifest.json'
        manifest = json.loads(manifest_path.read_text())
        manifest['jump_authorized'] = True
        manifest_path.write_text(json.dumps(manifest))
        with self.assertRaisesRegex(ValueError, 'attempts to include XNU'):
            shim_only.verify_shim_only_package(self.package)
        manifest['jump_authorized'] = False
        manifest['unverified_preconditions'][0]['verified'] = True
        manifest_path.write_text(json.dumps(manifest))
        with self.assertRaisesRegex(ValueError, 'was removed, verified'):
            shim_only.verify_shim_only_package(self.package)
        manifest['unverified_preconditions'][0]['verified'] = False
        manifest_path.write_text(json.dumps(manifest))
        (self.package / 'cannong-shim-test.Image').write_bytes(arm64_image()[:-1] + b'X')
        with self.assertRaisesRegex(ValueError, 'differs from its manifest'):
            shim_only.verify_shim_only_package(self.package)


if __name__ == '__main__':
    unittest.main()

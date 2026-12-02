import os
from pathlib import Path
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]


class CannongPayloadValidationTests(unittest.TestCase):
    def test_runtime_c_validator_accepts_staging_layout_and_rejects_bad_ranges(self):
        compiler = os.environ.get('CC', 'clang')
        if not shutil.which(compiler):
            self.skipTest(f'{compiler} unavailable')
        output = ROOT / 'out/tests/cannong-payload-validation'
        output.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run([compiler, '-std=c11', '-Wall', '-Wextra', '-Werror',
                        str(ROOT / 'tests/cannong_payload_validation_test.c'),
                        '-o', str(output)], check=True)
        subprocess.run([str(output)], check=True)

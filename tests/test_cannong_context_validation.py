import os
from pathlib import Path
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]


class CannongContextValidationTests(unittest.TestCase):
    def test_shim_context_and_fdt_validator(self):
        compiler = os.environ.get('CC', 'clang')
        if not shutil.which(compiler):
            self.skipTest(f'{compiler} unavailable')
        output = ROOT / 'out/tests/cannong-context-validation'
        output.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run([compiler, '-std=c11', '-Wall', '-Wextra', '-Werror',
                        str(ROOT / 'tests/cannong_context_validation_test.c'),
                        str(ROOT / 'loader/mapple/cannong_context.c'),
                        str(ROOT / 'loader/mapple/cannong_fdt.c'),
                        '-o', str(output)], check=True)
        subprocess.run([str(output)], check=True)

import os
from pathlib import Path
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]


class CannongMemoryLayoutTests(unittest.TestCase):
    def test_fdt_inventory_and_loader_layout_preflight(self):
        compiler = os.environ.get('CC', 'clang')
        if not shutil.which(compiler):
            self.skipTest(f'{compiler} unavailable')
        output = ROOT / 'out/tests/cannong-memory-layout'
        output.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run([compiler, '-std=c11', '-Wall', '-Wextra', '-Werror',
                        str(ROOT / 'tests/cannong_memory_layout_test.c'),
                        str(ROOT / 'loader/mapple/cannong_context.c'),
                        str(ROOT / 'loader/mapple/cannong_fdt.c'),
                        str(ROOT / 'loader/mapple/cannong_memory.c'),
                        str(ROOT / 'loader/mapple/cannong_fdt_platform.c'),
                        '-o', str(output)], check=True)
        subprocess.run([str(output)], check=True)


if __name__ == '__main__':
    unittest.main()

import os
from pathlib import Path
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]


class CannongBootArgsTests(unittest.TestCase):
    def test_build_validate_736_byte_boot_args_buffer(self):
        compiler = os.environ.get('CC', 'clang')
        if not shutil.which(compiler):
            self.skipTest(f'{compiler} unavailable')
        output = ROOT / 'out/tests/cannong-boot-args'
        output.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run([compiler, '-std=c11', '-Wall', '-Wextra', '-Werror',
                        str(ROOT / 'tests/cannong_boot_args_test.c'),
                        str(ROOT / 'loader/mapple/cannong_context.c'),
                        str(ROOT / 'loader/mapple/cannong_fdt.c'),
                        str(ROOT / 'loader/mapple/cannong_boot_args.c'),
                        '-o', str(output)], check=True)
        subprocess.run([str(output)], check=True)


if __name__ == '__main__':
    unittest.main()

"""Package and verify an offline diagnostic-only ARM64 shim Image."""
import hashlib
import json
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]
IMAGE_NAME = 'cannong-shim-test.Image'
MANIFEST_NAME = 'manifest.json'
MAX_IMAGE_BYTES = 16 * 1024 * 1024
ARM64_IMAGE_MAGIC = b'ARM\x64'
REQUIRED_SYMBOLS = {'_head', 'shim_main', 'cannong_handoff_ready', 'loader_boot'}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def inspect_image(image):
    if not isinstance(image, bytes) or len(image) < 64 or len(image) > MAX_IMAGE_BYTES:
        raise ValueError('shim Image length is outside supported bounds')
    if image[56:60] != ARM64_IMAGE_MAGIC:
        raise ValueError('shim Image ARM64 Linux header magic is invalid')
    text_offset, image_size, flags = struct.unpack_from('<QQQ', image, 8)
    if text_offset != 0 or image_size != len(image) or flags != 0xA:
        raise ValueError('shim Image header does not match the linked image extent')
    code0, code1 = struct.unpack_from('<II', image)
    if code1 != 0 or code0 & 0xfc000000 != 0x14000000:
        raise ValueError('shim Image header does not begin with a valid AArch64 branch')
    branch_imm = code0 & 0x03ffffff
    if branch_imm & (1 << 25):
        branch_imm -= 1 << 26
    branch_target = branch_imm * 4
    if branch_target < 64 or branch_target >= len(image) or branch_target & 3:
        raise ValueError('shim Image header branch target is outside the image')
    if any(image[32:56]) or any(image[60:64]):
        raise ValueError('shim Image reserved header fields are nonzero')
    return dict(format='AArch64 Linux Image header', bytes=len(image), text_offset=text_offset,
                image_size=image_size, flags=flags, magic='ARM64',
                header_branch_target_offset=branch_target)


def verify_shim_only_package(package_dir):
    package_dir = Path(package_dir).resolve()
    if not package_dir.is_relative_to((ROOT / 'out').resolve()):
        raise ValueError('shim-only package must stay inside repository out/')
    manifest_path = package_dir / MANIFEST_NAME
    image_path = package_dir / IMAGE_NAME
    manifest = json.loads(manifest_path.read_text())
    image = image_path.read_bytes()
    header = inspect_image(image)
    if manifest.get('schema_version') != 1 or manifest.get('artifact_type') != 'cannong-shim-only-test-image':
        raise ValueError('shim-only package manifest schema/type is invalid')
    if manifest.get('board') != 'cannong' or manifest.get('soc') != 'MT6853' or \
            manifest.get('image_format') != header['format'] or \
            manifest.get('shim_symbols') != sorted(REQUIRED_SYMBOLS) or \
            manifest.get('entry_offset') != 0 or manifest.get('entry_symbol') != '_head' or \
            manifest.get('runtime_state') != 'NOT_RUN':
        raise ValueError('shim-only package identity, symbols, or runtime status is invalid')
    elf_digest = manifest.get('shim_elf_sha256')
    if not isinstance(elf_digest, str) or len(elf_digest) != 64 or any(
            char not in '0123456789abcdef' for char in elf_digest):
        raise ValueError('shim-only package ELF digest is invalid')
    if manifest.get('image') != IMAGE_NAME or manifest.get('image_bytes') != len(image) or \
            manifest.get('image_sha256') != sha256(image) or manifest.get('image_header') != header:
        raise ValueError('shim-only package image differs from its manifest')
    if manifest.get('xnu_payload_included') is not False or \
            manifest.get('jump_authorized') is not False or \
            manifest.get('handoff_enabled') is not False:
        raise ValueError('shim-only package attempts to include XNU or enable handoff')
    if manifest.get('load_contract_status') != 'UNQUALIFIED' or manifest.get('load_address') is not None:
        raise ValueError('shim-only package must not claim a qualified LK/recovery load address')
    return dict(valid=True, status='OFFLINE_IMAGE_VALIDATED', image=IMAGE_NAME,
                image_bytes=len(image), image_sha256=sha256(image), xnu_payload_included=False,
                jump_authorized=False, handoff_enabled=False,
                load_contract_status='UNQUALIFIED')


def create_shim_only_package(image_path, elf_sha256, symbols, output_dir, *, handoff_enabled=False):
    if handoff_enabled is not False:
        raise ValueError('shim-only package requires the handoff gate disabled')
    if not isinstance(symbols, set) or not REQUIRED_SYMBOLS <= symbols:
        raise ValueError('shim ELF is missing a required entry, shim, or handoff-gate symbol')
    if not isinstance(elf_sha256, str) or len(elf_sha256) != 64 or any(
            char not in '0123456789abcdef' for char in elf_sha256):
        raise ValueError('shim ELF SHA-256 is invalid')
    output_dir = Path(output_dir).resolve()
    image_path = Path(image_path).resolve()
    out_root = (ROOT / 'out').resolve()
    if not output_dir.is_relative_to(out_root) or not image_path.is_relative_to(out_root):
        raise ValueError('shim-only package must stay inside repository out/')
    image = image_path.read_bytes()
    header = inspect_image(image)
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / IMAGE_NAME).write_bytes(image)
    manifest = dict(schema_version=1, artifact_type='cannong-shim-only-test-image',
                    board='cannong', soc='MT6853', image=IMAGE_NAME,
                    image_format=header['format'], image_bytes=len(image),
                    image_sha256=sha256(image), image_header=header,
                    entry_offset=0, entry_symbol='_head',
                    shim_elf_sha256=elf_sha256, shim_symbols=sorted(REQUIRED_SYMBOLS),
                    xnu_payload_included=False, jump_authorized=False,
                    handoff_enabled=False, load_address=None,
                    load_contract_status='UNQUALIFIED',
                    runtime_state='NOT_RUN',
                    behavior='shim validates CTX1/FDT when entered, records diagnostics in BSS, and stops with WFE',
                    note='Not a boot.img or LK/recovery command; no device load address or entry contract is asserted.')
    (output_dir / MANIFEST_NAME).write_text(json.dumps(manifest, indent=2) + '\n')
    return verify_shim_only_package(output_dir)

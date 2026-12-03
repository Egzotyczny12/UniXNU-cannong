#!/usr/bin/env python3
"""Build the pinned headless shim and bind a native XNU to its staging format.

No boot image, physical allocation, ADT fabrication or device access is performed.
All generated files stay under out/. A staging payload is NOT a boot ramdisk.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from boot_preparation import prepare
from shim_only import create_shim_only_package
CONFIG = ROOT / 'loader/mapple/loader.toml'
SOURCES = ('start.S', 'loader.c', 'fdt.c', 'identity.c', 'console.h', 'fdt.h',
           'loader.h', 'identity.h', 'shim.ld', 'cannong_payload.h',
           'cannong_context.h', 'cannong_fdt.h', 'cannong_boot_args.h',
           'cannong_memory.h', 'cannong_fdt_platform.h', 'cannong_context.c',
           'cannong_fdt.c', 'cannong_boot_args.c', 'cannong_memory.c',
           'cannong_fdt_platform.c')
LOCAL_SOURCES = {'cannong_payload.h', 'cannong_context.h', 'cannong_fdt.h',
                 'cannong_boot_args.h', 'cannong_context.c', 'cannong_fdt.c',
                 'cannong_boot_args.c', 'cannong_memory.h', 'cannong_memory.c',
                 'cannong_fdt_platform.h', 'cannong_fdt_platform.c'}
HEADER = struct.Struct('<8sII7Q608s')
SEGMENT = struct.Struct('<4Q')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(command, **kwargs):
    subprocess.run([str(x) for x in command], check=True, **kwargs)


def align(n, page=8):
    return (n + page - 1) & ~(page - 1)


def kernel_segments(data):
    if len(data) < 32:
        raise ValueError('truncated Mach-O')
    magic, cpu, subtype, kind, ncmds, size, _, _ = struct.unpack_from('<8I', data)
    if (magic, cpu, kind) != (0xfeedfacf, 0x100000c, 2) or subtype & 0xffffff == 2:
        raise ValueError('expected plain ARM64 MH_EXECUTE, not arm64e/fileset')
    end = 32 + size
    if end > len(data) or ncmds > 4096:
        raise ValueError('invalid load-command bounds')
    at, segments, entry, chained_fixups = 32, [], None, False
    for _ in range(ncmds):
        if at + 8 > end:
            raise ValueError('truncated load command')
        cmd, length = struct.unpack_from('<II', data, at)
        if length < 8 or length & 7 or at + length > end:
            raise ValueError('invalid load-command size')
        if cmd == 0x19:
            if length < 72:
                raise ValueError('short LC_SEGMENT_64')
            name, va, vs, off, fs, _, prot = struct.unpack_from('<16s4Q2I', data, at + 8)
            name = name.rstrip(b'\0').decode('ascii')
            if fs > vs or off + fs > len(data) or va + vs >= 1 << 64:
                raise ValueError('invalid Mach-O segment range')
            if vs and name != '__PAGEZERO':
                if va < 0xffff000000000000 or va & 4095:
                    raise ValueError('unexpected kernel virtual range/page alignment')
                segments.append(dict(name=name, vmaddr=va, vmsize=vs,
                                     fileoff=off, filesize=fs, protection=prot))
        elif cmd == 5:
            if length < 288 or struct.unpack_from('<2I', data, at + 8) != (6, 68):
                raise ValueError('expected ARM_THREAD_STATE64 entry')
            if entry is not None:
                raise ValueError('duplicate thread entry')
            entry = struct.unpack_from('<Q', data, at + 272)[0]
        elif cmd == 0x80000034:
            chained_fixups = True
        at += length
    if at != end or not segments or len(segments) > 64:
        raise ValueError('invalid segment/load-command count')
    segments.sort(key=lambda s: s['vmaddr'])
    if any(a['vmaddr'] + a['vmsize'] > b['vmaddr'] for a, b in zip(segments, segments[1:])):
        raise ValueError('overlapping kernel segments')
    if entry is None or not any(s['protection'] & 4 and
                               s['vmaddr'] <= entry < s['vmaddr'] + s['filesize'] for s in segments):
        raise ValueError('entry is not inside file-backed executable memory')
    return segments, entry, chained_fixups


def macho_relocation_inventory(data):
    """Inventory runtime-relevant Mach-O fixup metadata without applying it."""
    if len(data) < 32:
        raise ValueError('truncated Mach-O')
    magic, cpu, subtype, kind, ncmds, sizeofcmds, _, _ = struct.unpack_from('<8I', data)
    end = 32 + sizeofcmds
    if magic != 0xfeedfacf or cpu != 0x100000c or end > len(data) or ncmds > 4096:
        raise ValueError('invalid ARM64 Mach-O load-command bounds')
    at, dysymtab, chained = 32, None, 0
    text_vmaddr = None
    thread_starts_sections = []
    for _ in range(ncmds):
        if at + 8 > end:
            raise ValueError('truncated Mach-O load command')
        cmd, size = struct.unpack_from('<II', data, at)
        if size < 8 or size & 7 or at + size > end:
            raise ValueError('invalid Mach-O load-command size')
        if cmd == 0x19:  # LC_SEGMENT_64
            if size < 72:
                raise ValueError('short LC_SEGMENT_64')
            segment = data[at + 8:at + 24].split(b'\0', 1)[0].decode('ascii', 'replace')
            vmaddr, = struct.unpack_from('<Q', data, at + 24)
            nsects, = struct.unpack_from('<I', data, at + 64)
            if nsects > 4096 or 72 + nsects * 80 > size:
                raise ValueError('LC_SEGMENT_64 section bounds invalid')
            if segment == '__TEXT':
                if text_vmaddr is not None:
                    raise ValueError('duplicate __TEXT segment')
                text_vmaddr = vmaddr
            for index in range(nsects):
                sec = at + 72 + index * 80
                sectname = data[sec:sec + 16].split(b'\0', 1)[0]
                sec_segment = data[sec + 16:sec + 32].split(b'\0', 1)[0]
                secsize, = struct.unpack_from('<Q', data, sec + 40)
                if sectname == b'__thread_starts' and sec_segment == b'__TEXT':
                    thread_starts_sections.append(secsize)
        elif cmd == 0xb:  # LC_DYSYMTAB
            if size < 80 or dysymtab is not None:
                raise ValueError('short or duplicate LC_DYSYMTAB')
            values = struct.unpack_from('<18I', data, at + 8)
            ext_off, ext_count, local_off, local_count = values[14:18]
            for label, offset, count in (('external', ext_off, ext_count), ('local', local_off, local_count)):
                if count and (offset < end or offset + count * 8 > len(data)):
                    raise ValueError('LC_DYSYMTAB ' + label + ' relocation bounds invalid')
            types, widths, pcrel, extern, scattered = {}, {}, 0, 0, 0
            for i in range(local_count):
                r_address, r_info = struct.unpack_from('<II', data, local_off + i * 8)
                if r_address & 0x80000000:  # scattered relocation marker is in r_address
                    scattered += 1
                    continue
                r_type = r_info >> 28
                r_pcrel = (r_info >> 24) & 1
                r_length = (r_info >> 25) & 3
                r_extern = (r_info >> 27) & 1
                types[str(r_type)] = types.get(str(r_type), 0) + 1
                width = str(1 << r_length)
                widths[width] = widths.get(width, 0) + 1
                pcrel += r_pcrel
                extern += r_extern
            dysymtab = dict(external_relocation_offset=ext_off,
                            external_relocation_records=ext_count,
                            local_relocation_offset=local_off,
                            local_relocation_records=local_count,
                            local_relocation_type_counts=types,
                            local_relocation_width_bytes=widths,
                            local_relocation_pcrel_records=pcrel,
                            local_relocation_extern_records=extern,
                            local_relocation_scattered_records=scattered)
        elif cmd == 0x80000034:
            chained += 1
        at += size
    if at != end:
        raise ValueError('Mach-O load-command size does not match header')
    return dict(macho_filetype=kind,
                text_vmaddr=text_vmaddr,
                thread_starts_section_count=len(thread_starts_sections),
                thread_starts_bytes=sum(thread_starts_sections),
                dysymtab_present=dysymtab is not None,
                external_relocation_records=dysymtab['external_relocation_records'] if dysymtab else 0,
                local_relocation_records=dysymtab['local_relocation_records'] if dysymtab else 0,
                local_relocation_type_counts=dysymtab['local_relocation_type_counts'] if dysymtab else {},
                local_relocation_width_bytes=dysymtab['local_relocation_width_bytes'] if dysymtab else {},
                local_relocation_pcrel_records=dysymtab['local_relocation_pcrel_records'] if dysymtab else 0,
                local_relocation_extern_records=dysymtab['local_relocation_extern_records'] if dysymtab else 0,
                local_relocation_scattered_records=dysymtab['local_relocation_scattered_records'] if dysymtab else 0,
                chained_fixups_commands=chained,
                loader_applies_dysymtab_relocations=False)


def relocation_review(inventory, virtual_slide):
    requirements = []
    required = ('macho_filetype', 'local_relocation_records', 'external_relocation_records',
                'chained_fixups_commands', 'local_relocation_type_counts',
                'local_relocation_width_bytes', 'local_relocation_pcrel_records',
                'local_relocation_extern_records', 'local_relocation_scattered_records')
    missing = [key for key in required if key not in inventory]
    if missing:
        requirements.append('relocation inventory is incomplete: ' + ', '.join(missing))
    local_count = inventory.get('local_relocation_records')
    external_count = inventory.get('external_relocation_records')
    chained_count = inventory.get('chained_fixups_commands')
    counts_valid = all(type(x) is int and x >= 0 for x in
                       (local_count, external_count, chained_count,
                        inventory.get('local_relocation_pcrel_records'),
                        inventory.get('local_relocation_extern_records'),
                        inventory.get('local_relocation_scattered_records')))
    if not counts_valid:
        requirements.append('relocation inventory has invalid record counts')
    local_count = local_count if type(local_count) is int and local_count >= 0 else -1
    external_count = external_count if type(external_count) is int and external_count >= 0 else -1
    chained_count = chained_count if type(chained_count) is int and chained_count >= 0 else -1
    local_canonical = (
        inventory.get('local_relocation_type_counts') == ({'0': local_count} if local_count else {}) and
        inventory.get('local_relocation_width_bytes') == ({'8': local_count} if local_count else {}) and
        inventory.get('local_relocation_pcrel_records', 0) == 0 and
        inventory.get('local_relocation_extern_records', 0) == 0 and
        inventory.get('local_relocation_scattered_records', 0) == 0
    )
    if virtual_slide is None:
        requirements.append('runtime virtual slide is not determined by the staged Mach-O link-time addresses')
    elif type(virtual_slide) is not int:
        requirements.append('runtime virtual slide must be an integer byte offset')
    elif virtual_slide != 0:
        requirements.append('this MAPPLE staging path requires virtual slide 0; nonzero slide is unsupported')
        if inventory.get('thread_starts_bytes', 0) == 0 and not chained_count:
            requirements.append('kernel has no __thread_starts data or chained fixups for a nonzero slide')
    if inventory.get('macho_filetype', 2) != 2:
        requirements.append('XNU relocation review only qualifies MH_EXECUTE inputs')
    if external_count:
        requirements.append('external LC_DYSYMTAB relocations are not applied by this loader')
    if chained_count:
        requirements.append('resolve LC_DYLD_CHAINED_FIXUPS before XNU entry')
    if local_count and not local_canonical:
        requirements.append('local LC_DYSYMTAB records are not all canonical 64-bit ARM64_RELOC_UNSIGNED entries')
    if local_count and not external_count and local_canonical and \
            virtual_slide is not None and virtual_slide != 0:
        requirements.append('XNU startup does not consume LC_DYSYMTAB as its kernel slide-fixup list')
    qualified = not requirements and type(virtual_slide) is int and virtual_slide == 0 and local_canonical
    return dict(status='NO_RUNTIME_RELOCATION_REQUIRED' if qualified else 'REVIEW_REQUIRED',
                requirements=requirements,
                virtual_slide=virtual_slide,
                loader_applies_dysymtab_relocations=False,
                xnu_startup_consumes_dysymtab_relocations=False,
                note=('MAPPLE preserves Mach-O VMAs and uses physical placement separately. XNU 8796.141.3 '
                      'computes static-kernel slide from the runtime Mach header address. At explicitly '
                      'confirmed slide 0, canonical local records require no changes. A file VMA alone does '
                      'not prove runtime slide; nonzero slide is not qualified.'))


def stage(data, cmdline):
    segments, entry, fixups = kernel_segments(data)
    line = cmdline.encode('ascii')
    if len(line) >= 608 or b'\0' in line:
        raise ValueError('invalid command line')
    output = bytearray(HEADER.size + SEGMENT.size * len(segments))
    for i, s in enumerate(segments):
        at = align(len(output))
        output.extend(b'\0' * (at - len(output)))
        SEGMENT.pack_into(output, HEADER.size + i * SEGMENT.size,
                          s['vmaddr'], s['vmsize'], at, s['filesize'])
        output.extend(data[s['fileoff']:s['fileoff'] + s['filesize']])
    adt_off = align(len(output))
    output.extend(b'\0' * (adt_off - len(output)))
    HEADER.pack_into(output, 0, b'MAPPLEPL', 1, len(segments), segments[0]['vmaddr'],
                     entry, adt_off, 0, align(max(s['vmaddr'] + s['vmsize'] for s in segments), 4096),
                     0, 0, line)
    # Verify the serialized contract, not just the input parser.
    for i, s in enumerate(segments):
        va, vs, off, fs = SEGMENT.unpack_from(output, HEADER.size + i * SEGMENT.size)
        if (va, vs, fs) != (s['vmaddr'], s['vmsize'], s['filesize']) or \
                output[off:off + fs] != data[s['fileoff']:s['fileoff'] + fs]:
            raise ValueError('payload segment round trip failed')
    return bytes(output), dict(segments=segments, entry_va=hex(entry),
                              chained_fixups_present=fixups,
                              chained_fixups_resolved=False)


def elf_audit(path, *, allow_header_absolute=False):
    data = path.read_bytes()
    if data[:6] != b'\x7fELF\x02\x01' or struct.unpack_from('<H', data, 18)[0] != 183:
        raise ValueError(f'{path.name}: not little-endian AArch64 ELF64')
    off = struct.unpack_from('<Q', data, 40)[0]
    stride, count = struct.unpack_from('<HH', data, 58)
    sections = [struct.unpack_from('<II4Q2I2Q', data, off + i * stride) for i in range(count)]
    symbols = set()
    for section in sections:
        _, kind, _, _, offset, size, link, _, _, entsize = section
        if kind == 4:
            for at in range(offset, offset + size, entsize):
                info = struct.unpack_from('<Q', data, at + 8)[0]
                if info & 0xffffffff == 257 and not allow_header_absolute:
                    raise ValueError(f'{path.name}: absolute C relocation requires a load address')
        if kind == 2:
            strings_section = sections[link]
            strings = data[strings_section[4]:strings_section[4] + strings_section[5]]
            for at in range(offset, offset + size, entsize):
                name, _, _, index, _, _ = struct.unpack_from('<IBBHQQ', data, at)
                label = strings[name:strings.find(b'\0', name)].decode()
                if label and index:
                    symbols.add(label)
                elif label and struct.unpack_from('<H', data, 16)[0] == 2:
                    raise ValueError(f'{path.name}: unresolved symbol {label}')
    return symbols


def adapt_cannong_sources(work):
    """Pass LK entry state into the C shim and assert the XNU boot_args ABI."""
    start = work / 'start.S'
    source = start.read_text()
    old = '2:\tmov\tx0, x19\n\tbl\tshim_main\n'
    new = ('2:\tmrs\tx1, CurrentEL\n'
           '\tmrs\tx2, sctlr_el1\n'
           '\tmrs\tx3, mpidr_el1\n'
           '\tmov\tx0, x19\n'
           '\tbl\tshim_main\n')
    if source.count(old) != 1:
        raise ValueError('pinned shim entry sequence differs; context ABI not applied')
    start.write_text(source.replace(old, new))

    loader = work / 'loader.c'
    source = loader.read_text()
    include = '#include "cannong_payload.h"\n'
    if source.count(include) != 1:
        raise ValueError('pinned loader payload include differs')
    source = source.replace(include, include +
                            '#include "cannong_fdt.h"\n'
                            '#include "cannong_context.h"\n'
                            '#include "cannong_boot_args.h"\n'
                            '#include "cannong_memory.h"\n'
                            'extern volatile struct cannong_entry_context cannong_entry;\n')
    old = '_Static_assert(__builtin_offsetof(struct boot_args, CommandLine) == 108, "boot_args layout");\n'
    new = (old +
           '_Static_assert(__builtin_offsetof(struct boot_args, deviceTreeP) == 96, "deviceTreeP ABI offset");\n'
           '_Static_assert(__builtin_offsetof(struct boot_args, deviceTreeLength) == 104, "deviceTreeLength ABI offset");\n'
           '_Static_assert(__builtin_offsetof(struct boot_args, bootFlags) == 720, "bootFlags ABI offset");\n'
           '_Static_assert(sizeof(struct boot_args) == 736, "boot_args ABI size");\n'
           '_Static_assert(sizeof(struct boot_args) == sizeof(struct cannong_boot_args), "boot_args helper layout");\n'
           '_Static_assert(__builtin_offsetof(struct boot_args, deviceTreeP) == __builtin_offsetof(struct cannong_boot_args, device_tree_p), "boot_args helper deviceTreeP");\n'
           '_Static_assert(__builtin_offsetof(struct boot_args, deviceTreeLength) == __builtin_offsetof(struct cannong_boot_args, device_tree_length), "boot_args helper deviceTreeLength");\n'
           '_Static_assert(__builtin_offsetof(struct boot_args, CommandLine) == __builtin_offsetof(struct cannong_boot_args, command_line), "boot_args helper CommandLine");\n'
           '_Static_assert(__builtin_offsetof(struct boot_args, bootFlags) == __builtin_offsetof(struct cannong_boot_args, boot_flags), "boot_args helper bootFlags");\n')
    if source.count(old) != 1:
        raise ValueError('pinned boot_args declaration differs; ABI assertion not applied')
    source = source.replace(old, new)

    old = '''\tpa_of_va_base = phys_base - p->virt_base;

\t/* The payload must not overlap where the kernel goes. */
\tif (rd_end > phys_base && rd_start < phys_base + mem_size && phys_base == p->phys_base)
\t\treturn "ramdisk overlaps kernel memory";
'''
    new = '''\tpa_of_va_base = phys_base - p->virt_base;
\tif (p->kernel_end < p->virt_base || phys_base > UINT64_MAX - mem_size)
\t\treturn "invalid XNU physical window geometry";
\tuint64_t kernel_span = p->kernel_end - p->virt_base;
\tif (!kernel_span || kernel_span > mem_size || phys_base > UINT64_MAX - kernel_span)
\t\treturn "kernel span exceeds XNU physical window";
\tuintptr_t adt_pa = phys_base + kernel_span;
\tif (adt_pa > UINTPTR_MAX - p->adt_size || p->adt_size > UINT32_MAX)
\t\treturn "ADT placement overflows loader address space";
\tuintptr_t adt_end = adt_pa + p->adt_size;
\tif (adt_end > UINTPTR_MAX - (PAGE_16K - 1))
\t\treturn "ADT alignment overflows loader address space";
\tuintptr_t ba_pa = (adt_end + PAGE_16K - 1) & ~(PAGE_16K - 1);
\tif (ba_pa > UINTPTR_MAX - PAGE_16K)
\t\treturn "boot_args placement overflows loader address space";
\tuintptr_t top = ba_pa + PAGE_16K;
\tconst struct cannong_memory_layout cannong_layout = {
\t\t.xnu_window = { phys_base, mem_size },
\t\t.source_payload = { rd_start, rd_end - rd_start },
\t\t.source_fdt = { dtb, cannong_fdt_bytes },
\t\t.kernel = { phys_base, kernel_span },
\t\t.adt = { adt_pa, p->adt_size },
\t\t.boot_args_page = { ba_pa, PAGE_16K },
\t\t.page_size = PAGE_16K,
\t};
\tcannong_memory_error = cannong_memory_validate_layout(
\t\t&cannong_entry, &cannong_memory, &cannong_layout, 1);
\tif (cannong_memory_error)
\t\treturn cannong_memory_error;
'''
    if source.count(old) != 1:
        raise ValueError('pinned loader memory guard differs')
    source = source.replace(old, new)

    old = '\tuintptr_t adt_pa = p->kernel_end + pa_of_va_base;\n'
    if source.count(old) != 1:
        raise ValueError('pinned ADT placement differs')
    source = source.replace(old, '\t/* ADT/boot_args placement was checked before any kernel copy. */\n')

    old = '\tuintptr_t ba_pa = (adt_pa + p->adt_size + PAGE_16K - 1) & ~(PAGE_16K - 1);\n\tuintptr_t top = ba_pa + PAGE_16K;\n'
    if source.count(old) != 1:
        raise ValueError('pinned boot_args placement differs')
    source = source.replace(old, '')
    old = 'const char *loader_boot(uintptr_t dtb)\n{\n\tuint64_t rd_start, rd_end;\n'
    new = ('const char *loader_boot(uintptr_t dtb)\n{\n'
           '\tuint32_t cannong_fdt_bytes = 0;\n'
           '\tif (!cannong_fdt_validate(dtb, &cannong_fdt_bytes))\n'
           '\t\treturn "invalid shim FDT";\n'
           '\tif (cannong_validate_entry_context(&cannong_entry) ||\n'
           '\t    cannong_entry.entry_x0_candidate != dtb ||\n'
           '\t    cannong_entry.fdt_total_size != cannong_fdt_bytes)\n'
           '\t\treturn "CTX1/FDT input mismatch";\n'
           '\tstruct cannong_fdt_memory_inventory cannong_memory;\n'
           '\tconst char *cannong_memory_error = cannong_fdt_memory_inventory(dtb, &cannong_memory);\n'
           '\tif (cannong_memory_error)\n'
           '\t\treturn cannong_memory_error;\n'
           '\tuint64_t rd_start, rd_end;\n')
    if source.count(old) != 1:
        raise ValueError('pinned loader entry differs; FDT guard not applied')
    source = source.replace(old, new)

    old = '''\tzero64(ba_pa, PAGE_16K);
\tvolatile struct boot_args *ba = (volatile struct boot_args *)ba_pa;
\tba->Revision = 2;
\tba->Version = 2;
\tba->virtBase = p->virt_base;
\tba->physBase = phys_base;
\tba->memSize = mem_size;
\tba->topOfKernelData = top;
#ifndef CANNONG_SHIM
\tba->Video.v_baseAddr = FB_BASE;
\tba->Video.v_display = 1;
\tba->Video.v_rowBytes = FB_STRIDE;
\tba->Video.v_width = FB_W;
\tba->Video.v_height = FB_H;
\tba->Video.v_depth = 32;
#endif
\tba->deviceTreeP = adt_pa - pa_of_va_base;\t/* xnu reads it with the MMU on: a VA */
\tba->deviceTreeLength = (uint32_t)p->adt_size;
#ifdef MT6781_SHIM
\tconst char *line = cmdline;
#else
\tconst char *line = p->cmdline;
#endif
\tfor (int i = 0; i < BOOT_LINE_LENGTH; i++)
\t\tba->CommandLine[i] = line[i];
'''
    new = '''\tzero64(ba_pa, PAGE_16K);
#ifdef MT6781_SHIM
\tconst char *line = cmdline;
#else
\tconst char *line = p->cmdline;
#endif
\tif (p->adt_size > UINT32_MAX)
\t\treturn "ADT length does not fit boot_args";
\tconst struct cannong_boot_args_values boot_values = {
\t\t.virt_base = p->virt_base,
\t\t.phys_base = phys_base,
\t\t.mem_size = mem_size,
\t\t.top_of_kernel_data = top,
\t\t.device_tree_va = adt_pa - pa_of_va_base,
\t\t.device_tree_length = (uint32_t)p->adt_size,
\t\t.command_line = line,
\t};
\tconst char *boot_args_error = cannong_boot_args_build(
\t\t&cannong_entry, (volatile void *)ba_pa,
\t\tsizeof(struct cannong_boot_args), &boot_values);
\tif (boot_args_error)
\t\treturn boot_args_error;
'''
    if source.count(old) != 1:
        raise ValueError('pinned boot_args construction differs; helper not connected')
    source = source.replace(old, new)
    old = '\tba->memSizeActual = mem_size;\n'
    if source.count(old) != 1:
        raise ValueError('pinned boot_args memSizeActual write differs')
    source = source.replace(old, '')
    loader.write_text(source)


def build(out, config):
    upstream = ROOT / 'external/mapple_loader'
    revision = subprocess.check_output(['git', '-C', upstream, 'rev-parse', 'HEAD'], text=True).strip()
    if revision != config['upstream_revision']:
        raise ValueError('mapple_loader revision does not match loader.toml')
    if subprocess.check_output(['git', '-C', upstream, 'status', '--porcelain'], text=True).strip():
        raise ValueError('upstream mapple_loader must stay immutable')
    work = out / 'work'
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    for name in SOURCES:
        source = ROOT / 'loader/mapple' / name if name in LOCAL_SOURCES else upstream / 'shim' / name
        shutil.copyfile(source, work / name)
    shutil.copyfile(ROOT / 'loader/mapple/cannong.c', work / 'cannong.c')
    run(['git', 'init', '-q', work])
    patch = ROOT / 'loader/mapple/patches/cannong-kernel-only.patch'
    run(['git', '-C', work, 'apply', '--check', patch])
    run(['git', '-C', work, 'apply', patch])
    run(['git', '-C', work, 'apply', '--reverse', '--check', patch])
    adapt_cannong_sources(work)
    cc = os.environ.get('CC', 'clang')
    lld = os.environ.get('LLD', 'ld.lld')
    flags = ['--target=aarch64-none-elf', '-O2', '-ffreestanding', '-nostdlib',
             '-fno-builtin', '-fno-pic', '-mgeneral-regs-only', '-mstrict-align',
             '-fno-stack-protector', '-Wall', '-Wextra', '-Werror', '-DCANNONG_SHIM=1']
    objects = []
    for name in ('start.S', 'cannong.c', 'cannong_context.c', 'cannong_fdt.c',
                 'cannong_boot_args.c', 'cannong_memory.c', 'cannong_fdt_platform.c',
                 'loader.c', 'fdt.c', 'identity.c'):
        obj = work / (Path(name).stem + '.o')
        run([cc, *flags, '-c', work / name, '-o', obj])
        elf_audit(obj, allow_header_absolute=name == 'start.S')
        objects.append(obj)
    elf = out / 'cannong-shim.elf'
    run([lld, '-T', work / 'shim.ld', '--build-id=none', '-N', *objects, '-o', elf])
    symbols = elf_audit(elf)
    if not {'loader_boot', 'shim_main', 'cannong_handoff_ready', '_head'} <= symbols:
        raise ValueError('real loader or handoff gate missing from ELF')
    image = out / 'cannong-shim.diagnostic-only'
    run([lld, '-T', work / 'shim.ld', '--build-id=none', '-N', *objects, '--oformat=binary', '-o', image])
    data = image.read_bytes()
    size = struct.unpack_from('<Q', data, 16)[0]
    if data[56:60] != b'ARM\x64' or not len(data) <= size <= 16 * 1024 * 1024:
        raise ValueError('invalid arm64 Image header/size')
    with image.open('r+b') as stream:
        stream.truncate(size)
    return dict(upstream_revision=revision, elf_sha256=sha(elf.read_bytes()),
                image_sha256=sha(image.read_bytes()), image_bytes=size,
                linked_upstream_loader=True, unresolved_elf_symbols=False,
                absolute_c_relocations=False, handoff_enabled=False,
                symbols=sorted(symbols),
                compiled_sources=['start.S', 'cannong.c', 'cannong_context.c', 'cannong_fdt.c',
                                  'cannong_boot_args.c', 'cannong_memory.c', 'cannong_fdt_platform.c',
                                  'loader.c', 'fdt.c', 'identity.c'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    inputs = parser.add_mutually_exclusive_group()
    inputs.add_argument('--kernel', type=Path, help='fresh native kernel.macho from this CI job')
    inputs.add_argument('--unixnu-root', type=Path, help='UniXNU build checkout; use the configured native kernel path')
    parser.add_argument('--out', type=Path, default=ROOT / 'out/mapple')
    parser.add_argument('--shim-only', action='store_true',
                        help='emit only a verified diagnostic shim Image and manifest; no XNU payload')
    args = parser.parse_args()
    out = args.out.resolve()
    if not out.is_relative_to(ROOT / 'out'):
        raise ValueError('output must stay inside this repository out/')
    config = tomllib.loads(CONFIG.read_text())
    if config['handoff_enabled'] or any(config[k] for k in ('physical_base', 'memory_size', 'adt_size')):
        raise ValueError('runtime handoff is outside this integration stage')
    if args.shim_only and (args.kernel or args.unixnu_root):
        raise ValueError('--shim-only cannot be combined with a native XNU input')
    out.mkdir(parents=True, exist_ok=True)
    report = dict(board=config['name'], soc=config['soc'], os_profile=config['os_profile'],
                  xnu_version=config['xnu_version'], page_size=config['page_size'],
                  device_revision=subprocess.check_output(['git', '-C', ROOT, 'rev-parse', 'HEAD'], text=True).strip(),
                  github_run_id=os.environ.get('GITHUB_RUN_ID'),
                  boot_verified=False, boot_image_created=False,
                  open_requirements=['LK entry/load contract and recovery procedure',
                                     'qualified non-overlapping RAM window including dynamic reservations',
                                     'XNU Apple ADT and MT6853 platform/timer handoff',
                                     'watchdog/diagnostics'])
    report['shim'] = build(out, config)
    kernel_input = args.kernel or (args.unixnu_root / config['kernel_relative_path'] if args.unixnu_root else None)
    if kernel_input:
        kernel = kernel_input.resolve()
        if not kernel.is_relative_to(ROOT.parent):
            raise ValueError('kernel input must stay inside the workspace')
        data = kernel.read_bytes()
        record = json.loads(kernel.with_suffix('.json').read_text())
        if record.get('mode') != 'native-only' or record.get('format') != 'MH_EXECUTE' or \
                record.get('candidate_sha256') != sha(data) or record.get('native_sha256') != sha(data) or \
                record.get('prelink_skipped') is not True or record.get('kernelcache_kexts_added') is not False:
            raise ValueError('kernel does not match the native-only build record')
        if f"Kernel Version {config['darwin']}:".encode() not in data:
            raise ValueError('kernel Darwin banner does not match this profile')
        payload, info = stage(data, config['cmdline'])
        relocation = macho_relocation_inventory(data)
        text_vmaddr = relocation['text_vmaddr']
        text_segments = [s for s in info['segments'] if s['name'] == '__TEXT']
        if text_vmaddr is None or len(text_segments) != 1 or text_vmaddr != text_segments[0]['vmaddr']:
            raise ValueError('Mach-O __TEXT address and staged kernel virtual base disagree')
        # Mach-O's link-time __TEXT VMA is not the runtime VA of the loaded
        # header. Only a qualified entry mapping can establish XNU's slide.
        link_time_delta = text_vmaddr - config['xnu_link_address']
        review = relocation_review(relocation, virtual_slide=None)
        review['macho_link_time_delta'] = link_time_delta
        if link_time_delta != 0:
            review['requirements'].append('Mach-O __TEXT link-time VMA differs from configured XNU link address')
        report['open_requirements'].extend(review['requirements'])
        (out / 'kernel.mapple-staging').write_bytes(payload)
        report['kernel'] = dict(info, native_sha256=sha(data),
                                xnu_link_address=hex(config['xnu_link_address']),
                                macho_link_time_delta=link_time_delta,
                                runtime_virtual_slide=None,
                                relocation_inventory=relocation,
                                relocation_review=review,
                                native_record_sha256=sha(kernel.with_suffix('.json').read_bytes()),
                                payload_sha256=sha(payload),
                                payload_bytes=len(payload), payload_magic='MAPPLEPL',
                                payload_version=1, runnable=False,
                                physical_base=None, memory_size=None, apple_adt=None)
    report['boot_preparation'] = prepare(ROOT, config, out / 'boot-preparation',
                                         kernel_info=report.get('kernel'), shim_info=report['shim'],
                                         shim_image=(out / 'cannong-shim.diagnostic-only').read_bytes())
    package_summary = create_shim_only_package(
        out / 'cannong-shim.diagnostic-only', report['shim']['elf_sha256'],
        set(report['shim']['symbols']), out / 'shim-only',
        diagnostic_channels=report['boot_preparation']['adb_snapshot']['diagnostic_channels'],
        preparation=report['boot_preparation'],
        handoff_enabled=report['shim']['handoff_enabled'])
    report['shim_only_package'] = package_summary
    if args.shim_only:
        print(json.dumps(package_summary, indent=2))
        return
    (out / 'integration-report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()

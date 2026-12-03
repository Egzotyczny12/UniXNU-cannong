# Cannong kernel-only Mapple integration

Source: `open-mapple/mapple_loader`, submodule `external/mapple_loader`, pinned
at `c716e66bb5f742caed897a6b8751cd95e1b1fb00`. Upstream MIT licence and notices
remain in the submodule. The SplitBoot menu is not built.

## Build and input contract

```sh
git submodule update --init external/mapple_loader
python3 -m unittest discover -s tests -p 'test_mapple_loader.py' -v
python3 scripts/mapple-loader.py
# Produce only the offline shim image and its verification manifest.
python3 scripts/mapple-loader.py --shim-only --out out/shim-only-build
# Bind the fresh output of ./unixnu build kernel --skip-prelink:
python3 scripts/mapple-loader.py --unixnu-root ../UniXNU
```

Needs Python 3.11+, Clang with `aarch64-none-elf` and `ld.lld` (or `LLD=/path/to/ld.lld`).
The build checks the pinned, clean upstream source, copies only the needed
shim files into ignored `out/mapple/work`, verifies/applies the device patch,
and compiles `start.S`, `loader.c`, `fdt.c`, `identity.c`, `cannong.c`,
`cannong_context.c`, `cannong_fdt.c`, `cannong_boot_args.c` and
`cannong_memory.c`.
The input submodule stays unmodified. ARM64 ELF link/undefined-symbol checks,
C absolute-relocation checks and the Linux arm64 Image header are audited.

`loader.toml` identifies MT6853, XNU 8796.141.3 / Darwin 22.6.0 / 20H392 and
4-KiB pages. Memory base/size are labelled recovery evidence; physical load
base, memory window and ADT remain unset. Hardware values continue to come
from the cannong recovery FDT / local MT6853 sources, never MT6781 defaults.

The native input must match its `kernel.json` SHA-256 and `native-only` mode.
The packer validates plain ARM64 MH_EXECUTE, command/segment/file bounds,
LC_UNIXTHREAD entry inside file-backed executable memory, and the Darwin
banner. It serializes the common shim's exact MAPPLEPL v1 layout (0x2a8-byte
header, 32-byte segment records) and checks every segment byte after packing.
The native file is unchanged; chained-fixup presence is reported, not silently
resolved or declared bootable.

The host integration report parses `LC_DYSYMTAB` relocation tables and the
Mach-O link-time `__TEXT` address. For the pinned XNU startup code, canonical
local 64-bit records need no update when the **runtime** slide is zero; XNU's
static-kernel slide path uses non-empty `__thread_starts`, not that dysymtab
table. The file's link-time VMA does not establish its runtime VA, so this
report leaves slide unknown and keeps relocation review open. MAPPLE does not
apply these records. A clean shim/kernel binding does not prove LK handoff or
XNU entry.

## Deliberate stop at integration

`out/mapple/kernel.mapple-staging` connects the real native kernel's virtual
layout/data to the upstream payload format. It is **not a boot ramdisk**:
physical base, memory size and ADT size are zero. The patched loader rejects
these values before copying kernel memory. No incomplete Apple ADT is inserted into the staging payload.

`cannong-shim.elf` and `cannong-shim.diagnostic-only` are build-verification
outputs. No boot.img, Android chain, firmware package or flashing command is
produced. At entry, the shim records `x0`, `CurrentEL`, `SCTLR_EL1` and
`MPIDR_EL1`; it labels `x0` only as a candidate FDT pointer. It validates the
bounded serialized FDT structure before calling the upstream loader. This
does not prove that the pointer is mapped/readable, that LK actually passes an
FDT in `x0`, or that the captured EL/cache state matches the requirement.
Those are runtime LK qualifications, not observations from the shim build.

`--shim-only` copies the validated AArch64 Linux Image header and linked shim
image to `out/<name>/shim-only/cannong-shim-test.Image`, then checks its magic,
header branch, reserved fields, image size, digest and required ELF symbols,
and writes a JSON manifest. The manifest states that the package contains no
XNU, has no load address and is not qualified for LK/recovery loading. At
runtime the current shim only
records `CTX1`/FDT diagnostics in BSS and stops with `WFE`; package validation
does not run it or authorize a phone test.
Manifest schema 2 also preserves the recovery-FDT diagnostic candidates as
`OBSERVED_ONLY`: UART nodes at `0x11002000` and `0x11003000` (each `0x1000`,
`mediatek,mt6577-uart`), the `no-map` pstore reservation at `0x4d010000`
(`0xe0000`), and the framebuffer reservation at `0x7be80000` (`0x1d80000`).
It does not qualify `ttyS0` mapping, UART output, pstore as scratch, or
framebuffer initialization/format. The manifest includes five explicit
`BLOCKED` prerequisites: LK entry/exit, load address, RAM ownership/window,
Apple ADT/GIC/timer, and diagnostics/recovery. Both jump and handoff gates
remain false.
The versioned `CTX1` record stores these raw values and FDT validation status.
It also describes the pinned XNU `boot_args` ABI separately (size 736; offsets
96/104/108/720) and labels future XNU `x0` as physical `boot_args`. Its state
starts at `ABI_ONLY_NOT_PREPARED`. The loader helper builds exactly 736 bytes
from supplied layout values, stores `deviceTreeP` as the ABI's virtual pointer,
and validates all represented fields before marking the record
`BUFFER_BUILT_VALIDATED`. This state describes buffer contents only: no
fabricated `boot_args` instance/address or jump authorization is recorded.
Compile-time assertions bind helper offsets to the loader's actual C structure.
The host tests exercise the same FDT/context and `boot_args` code used by the
shim/loader.
The `boot_args` ABI assertion for `bootFlags` at byte offset 720 concerns a
future XNU entry structure; it does not redefine shim-entry `x0`.
`cannong_handoff_ready` remains zero with no enabling code path. Diagnostics
go only into the shim's own BSS buffer; no framebuffer, UART, watchdog,
pstore, storage, user data or MMIO implementation is claimed.
After validating `CTX1`, the shim now parses the candidate FDT into a startup
memory review and records the FDT byte count, RAM-bank/reservation counts,
dynamic requests and `mblock_info` presence. The summary explicitly records
`memory_layout_valid=0` and `jump_authorized=0`; it describes observed input
structure only and does not allocate or write to those ranges.

Before any segment copy, the adapted loader derives the kernel span from the
validated MAPPLEPL virtual bounds, checks arithmetic for the kernel, ADT and
`boot_args` page, and validates the input payload/FDT and output ranges against
the FDT memory banks and fixed reservations. `cannong_memory.c` reads root
`memory` nodes and identity-mapped `/reserved-memory` entries. A dynamic
reservation with a `size` but no runtime base is recorded as unresolved; an
unknown reservation child also fails closed. `mblock_info` is recorded as
present only: its contents and allocator ownership are not inferred. The
loader requests LK ownership qualification, which the current inventory never
claims, so this runtime preflight returns an error before writing kernel,
ADT or `boot_args` memory. The host tests exercise the FDT inventory and range
rules with synthetic fixtures; they do not qualify physical placement or LK.

Before interpreting an initrd as `MAPPLEPL`, the cannong loader now checks
its declared bounds/alignment, header/version, segment-table size, command-line
termination, ADT extent, sorted/non-overlapping virtual segments and that the
entry lies in file-backed segment data. This is format validation only: the
staged payload still has no qualified ADT or physical placement, so it returns
before copying or jumping. The host C test exercises the same validator used
by the shim; no device input or address is fabricated.

A first RAM-only shim check still needs a verified non-writing launch and
recovery route, confirmed LK entry state and shim memory ownership, and an
observable marker (qualified UART or documented RAM readback). The early
`lk.img` startup stub does not establish the final Linux/XNU argument registers
or EL/cache state. No hardware run is authorized by the offline build.

Before enabling an actual jump, separately qualify LK load/entry and recovery,
a contiguous RAM window excluding all fixed/dynamic reservations, loader/FDT/
initrd overlap rules, the XNU Apple ADT/platform/timebase contract, watchdog,
cache transition and any native chained fixups. These are future stages.
The recovery FDT and `docs/memory-map.md` supply evidence, not an allocator.

`kernel-build.yml` runs host checks early, builds XNU, then performs the
real-kernel binding. Its 7-day artifact contains the unchanged native kernel,
its record, the small shim and the integration report. The generated staging
payload is checked on the runner but omitted from that artifact to avoid
storing the kernel twice. Binaries are never committed. No phone is accessed.

## Preparation before any release of the gate

`loader.toml [preparation]` selects the Apple ADT, memory and LK manifests.
The builder emits a separate candidate Apple ADT and preparation report in
`out/mapple/boot-preparation`; it does not place that tree or any physical
allocation into the MAPPLEPL staging payload. The dedicated
`boot-preparation.yml` workflow validates the preserved reference artifact
and current shim without recompiling XNU. See
[`docs/boot-preparation.md`](../../docs/boot-preparation.md) for proof sources,
layout invariants, commands and all pending hardware qualifications.

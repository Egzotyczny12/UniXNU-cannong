# Cannong: offline preparation before an XNU jump

This stage validates preparation structures. It does **not** qualify the phone
or authorize a jump, boot-image packaging, firmware changes or device tests.
All runtime placement fields in `loader.toml` remain zero and the existing
`cannong_handoff_ready` gate remains unset. The candidate ADT is never added
to the MAPPLEPL staging payload. No user space or user data is produced.

## Evidence and sources

- `docs/memory-map.md`, `dts/board.dts`, `socs/mt6853/dts/mt6853.dtsi` and the
  local active recovery FDT (253104 bytes, SHA-256
  `6adcd54ba713edf2a0fe123274fd2164547f39541f38dfb6c031381ad9b8b17e`).
- `loader/mapple/boot/evidence.json`: small, reproducible inventory extracted
  from that FDT: one 4-GiB bank, 21 fixed reservations, 11 unresolved dynamic
  requests, eight CPU affinities, three GIC tuples, PSCI and timer evidence.
  The earlier `/proc/iomem` inventory in `docs/memory-map.md` is a distinct
  snapshot; it must not be merged with this FDT or used as an allocator.
- `loader/mapple/boot/adb-observation.json`: a second, read-only ADB snapshot
  from Linux recovery. Its FDT has a different hash, a different CMA size,
  `reserve-memory-ssmr` instead of the baseline `soter-shared-mem`, and a
  different recovery initrd end. Its
  `/proc/iomem` lists 18 non-overlapping System RAM intervals totalling
  4,148,035,584 bytes. All eight Linux CPUs are online (six Cortex-A55 and
  two Cortex-A76 by CPU part ID); Linux reports GICv3 IRQ 27 for `arch_timer`,
  IRQ 265 for `mtk-clkevt`, and `arch_sys_counter` as its clocksource.
  The FDT is 255822 bytes (SHA-256
  `5d3ea5c763c0cd65196766d74dcfe43374ada0879be719316b7e02775d40ec1a`); its
  CMA request is `0x35000000` and its recovery initrd end is `0x49f82407`,
  unlike the earlier recorded FDT (`0x2d000000`, `0x495dcfe2`). The extra
  `reserve-memory-ssmr` request is 4 KiB. Android release properties also
  disagree (`ro.build.version.release=15`, while the build fingerprint names
  Android 12); the bootloader property is `unknown`. Treat those as raw
  snapshot details, not a confirmed bootloader/version identity.
  The current `/memory/mblock_info` also records `lk_addr_mb=0x4c400000` with
  size `0x600000`, `lk_heap_mblock=0xb9800000` with size `0x6400000`,
  `dtb_kernel_addr_mb=0x4bc80000` with size `0x80000`,
  `kernel_addr_mb=0x40080000` with size `0x7c00000`, and
  `ramdisk_addr_mb=0x47c80000` with size `0x4000000`. These describe that
  recovery boot's memory table, not a future DarwinBoot/LK handoff.
  These are observations of the currently running Linux recovery environment,
  not values at a future LK entry. The 13-MHz timer field is only from FDT; the
  counter frequency was not measured. `--observed-fdt` checks the ignored local
  FDT against this record without qualifying the handoff.
- `loader/mapple/boot/fastboot-observation.json`: Fastboot identifies the
  product as `cannong`, LK version and partition metadata (`lk`/`lk2` 8 MiB,
  `boot` 64 MiB, `dtbo` 32 MiB, `recovery` 128 MiB). `slot-count=0`,
  `current-slot` and `dtb` size variables are unavailable, and no `_a`/`_b`
  names were found. Although the host tool lists `fetch`, the device rejects it
  (`Unable to get max-fetch-size`), so no partition image was read. The direct
  LK version query and `getvar all` also returned different-length strings;
  both are preserved separately and not silently reconciled.
- Build `46735861196` / `456c59c`: the preserved native SHA-256 record, Mach-O,
  shim ELF, arm64 Image header and integration report. The CLI validates all
  hashes and reserializes the kernel segments, without executing the result.
- [XNU 8796.141.3 boot_args](https://github.com/apple-oss-distributions/xnu/blob/1b191cb58250d0705d8a51287127505aa4bc0789/pexpert/pexpert/arm64/boot.h)
  and [early PE initialization](https://github.com/apple-oss-distributions/xnu/blob/1b191cb58250d0705d8a51287127505aa4bc0789/pexpert/arm/pe_identify_machine.c).
- [ArmCpu](https://github.com/UniXNU/ArmCpu/blob/5f3702697ed80fd2e98594de1af7e32b4b77b08b/ArmCpu.cpp)
  and [ArmDTPlatform](https://github.com/UniXNU/ArmDTPlatform/blob/e8bd8d5de395c6cbc00d762c1bef57dbd15a448d/ArmDTPlatform.cpp)
  at the selected core revisions; the Apple DT codec in UniXNU's
  `scripts/unixnu/devicetree.py`; the pinned Mapple `shim/loader.c` and `start.S`.

## Apple ADT

`boot/adt.toml` records required reviews. The codec emits real little-endian
Apple nodes/properties (not FDT/DTB bytes with a different filename), validates
counts, nesting, names, padding, lengths and unique children, and checks the
selected ArmCpu property widths and physical GIC translations against MT6853.

The 2428-byte **candidate** has `/chosen/memory-map`, eight `/cpus/cpuN` nodes,
`/arm-io/intc`, `/psci`, `/defaults` and `/options`. CPU reg values and PSCI are
observed values. Its bus translation is explicitly a candidate derived only
from the two GIC ranges consumed by ArmCpu; it is not a qualified SoC-wide
bus map. The local MT6853 DTS labels the three matching tuples distributor,
redistributor and INTPOL. The active FDT specifies one redistributor region
and omits the stride. Per-core frame discovery and early XNU use remain open.

The preparation report records the ADT translation explicitly: only the first
two FDT GIC tuples are translated through the candidate `/arm-io/ranges`
window, and that window must exactly span those tuples. The third tuple remains
identified as INTPOL from the local MT6853 DTS and is not copied into
`ArmCpu`'s two-entry property. Separately captured recovery FDT GIC/timer
properties are exposed as `OBSERVED_ONLY`; the four timer interrupt tuples and
13-MHz FDT field are not emitted as an XNU timebase. These checks validate
structure and provenance only, not live MMIO, timer-counter frequency, or LK
handoff state.

Missing values are omitted, not filled with iPhone X identity or guessed
clocks: the actual running CPU, `timebase-frequency`, runtime entropy and
volatile CHRP NVRAM proxy remain unqualified. The selected ArmDTPlatform
requires a usable proxy even without persistent user data. Early XNU PE/
interrupt/timer paths and platform matching also require review: the existing
BCM2837 build recipe is not proof of an MT6853 early platform implementation.

## Memory contract

`boot/memory.toml` has eight explicitly unassigned roles. All intervals are
exclusive-end `[base, base+size)`. The validator checks 64-bit bounds, 4-KiB
allocation alignment, positive System RAM evidence, fixed/header reservations,
unexplained gaps, final dynamic allocations and pairwise collisions.
The 4-KiB granule does not qualify any stricter XNU physical-bootstrap alignment.

| Role | Constraint |
| --- | --- |
| `lk_resident` | Live LK code/data to protect; lifetime/ownership unresolved |
| `shim` | Includes its BSS and stacks; reference image size `0x14000` |
| `payload` | Source MAPPLEPL allocation; disjoint from destinations |
| `fdt` | Live LK DTB allocation, not an assumed recovery DTB address |
| `xnu_memory` | One contiguous owned window; no memory-hole consumer is implemented |
| `kernel` | Starts at `xnu_memory.base`; span from segment vmsizes, not file length |
| `adt` | Starts immediately after aligned kernel span; includes copy padding |
| `boot_args` | Next 4-KiB boundary after ADT, one page |

The first five roles are mutually disjoint. The last three are disjoint
children of `xnu_memory`. Final dynamic reservations must fit their FDT
size/alignment/alloc-ranges constraints and must not intersect any live region.
No free physical range is selected automatically.

For the preserved kernel the **relative**, unallocated layout is:

| Item | Offset from an as-yet unknown XNU physical base |
| --- | ---: |
| Kernel start | `0` |
| Kernel end / candidate ADT start | `0xee8000` |
| boot_args page | `0xee9000` |
| topOfKernelData | `0xeea000` |

These offsets change if the kernel or eventual qualified ADT changes.
`boot_args` Revision/Version 2 has 736 bytes: virtBase offset 8, physBase 16,
deviceTreeP 96 (a **virtual** pointer), CommandLine 108, bootFlags 720.
Entry x0 must be a **physical** boot_args pointer. No boot_args binary is
created at an invented physical address.

## LK contract

`boot/lk-contract.toml` separates **required** state from **observed** state.
The required current shim contract is AArch64 little-endian EL1 with MMU,
D-cache and I-cache disabled; start.S then masks interrupts, selects SP_EL1
and initializes its own stack/vectors/BSS. x0 must point to a valid live,
8-byte-aligned FDT. Header text_offset is zero and image_size covers BSS/
stacks; neither implies LK's actual load address.

Qualification needs an entry register/state snapshot (CurrentEL/SCTLR_EL1),
shim entry PA, x0 FDT PA/total size, and live `/chosen/linux,initrd-start/end`
properties of 4 or 8 bytes. The exact initrd byte end need not equal its
page-rounded allocation end, but must contain the whole payload. Pointer
values are checked against the memory plan. The recovery FDT proves none
of these runtime register or placement values. Watchdog handling, diagnostics,
cache transitions and a verified recovery-safe boot method remain open.

## Additional offline evidence

- The captured FDT header declares boot CPU ID 0. Resolving each cpu-map
  phandle to its CPU reg gives cluster0 cores 0–5 (affinities 0x000–0x500 in
  steps of 0x100) and cluster1 cores 0–1 (0x600, 0x700). Actual shim-entry
  MPIDR and counter measurements are outstanding.
- The two recovery chosen initrd properties are four bytes each and describe
  [0x47c80000, 0x495dcfe2). Both local Lineage v2 image headers request the
  same ramdisk base, but their ramdisk lengths (boot 0x19f5e9, recovery
  0xe10a8e) differ from this capture. Their kernel address is 0x40080000.
  These header fields and the [recovery allocations](memory-map.md) stay
  outside the planned LK-to-shim register and placement observations.
- Recovery has an eight-byte kaslr-seed property and declares MTK RNG nodes.
  Only the length is recorded. Fresh entropy for XNU and a volatile CHRP
  NVRAM proxy still need independent evidence.
- Recovery declares a TOPRGU node and a no-map pstore range. The local
  k6853v1_64_defconfig selects MTK watchdog and RAM pstore/console/pmsg.
  Timeout, watchdog state at entry, actual crash-log retention and a tested
  recovery procedure remain unknown. The reference build archive contains
  a kernel, shim and build records only.

## Verification

```sh
python3 -m unittest discover -s tests -p 'test_*.py' -v
python3 scripts/prepare-boot.py --artifact-dir out/actions/46735861196 \
  --active-fdt ../local-evidence/cannong-recovery-active.dtb
# Expected exit 2: current hardware is intentionally not qualified.
python3 scripts/prepare-boot.py --artifact-dir out/actions/46735861196 --require-qualified
python3 scripts/check-source-inputs.py
```

Generated candidates/reports stay in ignored `out/boot-preparation` or
`out/mapple/boot-preparation`. The Mapple builder includes the report and
continues producing the same **non-runnable** payload with ADT/placement unset.
`boot-preparation.yml` validates the preserved kernel and current shim on macOS
without rebuilding XNU or touching a phone. `hardware_qualified=false` is a
required result; a green validation workflow means valid preparation only.
The source guard checks staged Git blobs and rejects generated/binary inputs
and files above 1 MiB, while allowing the explicit pinned source gitlink.

The preparation command also writes `cannong.adt-data.json`. It groups
recovery-FDT and local-DTS observations separately from required LK/runtime
measurements, and embeds ADT, memory and LK validator results. The package is
always marked unqualified and `jump_authorized=false`. Recovery initrd and
mblock addresses are evidence about recovery only, not assignments for the
future handoff.

## Native kernel relocation audit

The kernel from Actions artifact `46735861196` has SHA-256
`a5811783df7da40187876d425314ca6d7c4d190754628a036f5ebf1d7e4645f4`, is
14,763,592 bytes, and has entry VA `0xfffffff0073c3488`. Its Mach-O has ten
segments, no `LC_DYLD_CHAINED_FIXUPS`, and an `LC_DYSYMTAB` local relocation
table with 58,200 records. All records have numeric type 0, 8-byte width,
`pcrel=0`, and `extern=0`. `scripts/mapple-loader.py` inventories these records;
the current loader does not apply them. In the pinned XNU 8796.141.3
`osfmk/arm/arm_init.c`, `arm_slide_rebase_and_sign_image()` computes a static
kernelcache slide from the **runtime address** of the Mach header minus
`VM_KERNEL_LINK_ADDRESS`. For that path XNU calls `rebase_threaded_starts()`
only when `__TEXT,__thread_starts` is non-empty; it does not use
`LC_DYSYMTAB` as that slide-fixup list. Thus these canonical local records need
no changes **if runtime slide is independently confirmed to be zero**. A
Mach-O `__TEXT` VMA equal to the link address proves only the link-time delta,
not the address at which the header will execute. MAPPLE preserves VMAs while
placing bytes through a separate physical mapping, so the current report leaves
`runtime_virtual_slide` unknown and the relocation review `REVIEW_REQUIRED`.
The artifact has an empty `__thread_starts` section and no chained fixups; a
nonzero slide remains unsupported and blocked. This resolves the conditional
meaning of the 58,200 records, not the live placement contract.

## LK entry stub and shim-only boundary

The parser audits the instruction/literal sequence at raw `lk.img` offset
`0x200` for the recorded stock image hash. It confirms an AArch32 ARM early
stub, CP15 SCTLR read/modify/write (clear mask `0xb005`, set mask `0x2`), a
copy window of `0x164cac` bytes to `0x4c400000`, then a branch to
`0x4c400080` and BLX to the copied C entry. This is only the early startup
stub: it does not establish the final LK-to-Linux/XNU transition, exception
level, `x0`–`x3`, final MMU/cache state, watchdog/L2 sequence, or PSCI call.
The nearby text `disable wdt, l2, cache, mmu` is not evidence that those
operations execute at the final handoff.

Further Thumb disassembly found `SMC #0` instructions at raw offsets
`0x25e74`, `0x25e8a`, `0x25eac`, `0x25ec4`, `0x25eda`, `0x25ef0`, `0x25f08`
and `0x3bf0e`. The first seven are preceded by construction of `r0=0x82000120`;
the last is in a generic SMC helper whose inspected caller passes
`r0=0x82000115`. These are real secure-monitor instructions in LK code, but
their service purpose and reachability from the final Linux jump are not
established. They do not prove a PSCI call or an EL transition. The strings
`lk_jump64`, `boot_linux` and `disable wdt, l2, cache, mmu` have no verified
control-flow link to a final branch in this stripped raw image. Exact final
entry address, `x0`–`x3`, EL and final SCTLR/cache/watchdog operations remain
unknown.

The shim can be built as an ELF, checks for EL1 with MMU/I-cache/D-cache off,
then keeps `cannong_handoff_ready=0` and parks. Its current diagnostic buffer
is only in shim BSS; it has no UART or externally readable marker. A shim-only
RAM test therefore still needs a verified non-writing RAM launch/recovery
method, confirmed LK entry state and placement/ownership, plus a safe way to
observe a marker (for example a qualified UART path or documented RAM readback).
No phone test or jump was performed; `jump_authorized` remains false.

The recovery FDT does provide a **candidate** UART console: `bootargs` has
`console=ttyS0,921600n1`; two `mediatek,mt6577-uart` nodes describe
`0x11002000..0x11002fff` and `0x11003000..0x11003fff`, with `baud`/`bus`
clock names. It has no serial alias or `stdout-path`, so `ttyS0` is not mapped
to a node here. The shim has no MTK UART writer, and pin routing/adapter capture
is unconfirmed. The practical marker design is an ASCII `CN-SHIM:v1:<stage>`
line on that UART after its mapping, clocks and TX path are qualified; no MMIO
writer is enabled yet. The FDT's `mediatek,pstore` block at `0x4d010000` of
size `0xe0000` is `no-map`, already reserved for pstore, and is explicitly
excluded as scratch. Fastboot `fetch` is unsupported, so no RAM readback route
is confirmed. The same FDT describes a reserved `mediatek,framebuffer` range at
`0x7be80000` of size `0x1d80000`; this does not prove that LK initialized it,
and the pixel format, stride and display state are unknown. The preparation
report records this as an observation-only candidate, not an enabled output.

The offline workflow for commit `93c2691` passed, including shim build and
kernel binding. Its report still has `hardware_qualified=false`,
`jump_authorized=false`, `boot_image_created=false`; success validates the
staging path, not execution on MT6853.

The report includes the ADB observation with status `OBSERVED_ONLY`. It does
not populate `memory.toml`, satisfy LK snapshot review, mark an Apple ADT node
ready, or reduce LK placement blockers. `adb devices` identified one attached
`cannon`/Redmi Note 9T target; the shell was root in recovery, while the
bootloader property read as `unknown`. ADB did not expose LK entry registers,
MPIDR at shim entry, ownership/lifetime of memory across LK, or a measured
architectural counter frequency.
It also reports Fastboot partition metadata separately from ADT facts. No
images or device identifier/unlock token are stored in the repository.

## Stock firmware static analysis

`loader/mapple/boot/stock-firmware-evidence.json` records read-only analysis of
the available package `V14.0.4.0.SJEMIXM` (Android 12, package date tag
2023-10-20). `scripts/firmware_evidence.py` parses Android boot v2 headers,
embedded Android DT tables/FDTs, LK-embedded FDT candidates and SHA-256 without
opening unrelated partitions. The preparation report validates this record as
`OBSERVED_ONLY`; static firmware metadata does not change readiness or the
hard `jump_authorized=false` gate. See
[`stock-firmware-analysis.md`](stock-firmware-analysis.md) for what matched and
what remains unknown. No firmware image bytes are tracked.

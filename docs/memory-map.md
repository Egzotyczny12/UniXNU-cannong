# Cannong recovery memory evidence

Captured from the connected `cannong` recovery through read-only ADB access.
The binary FDT is kept locally at `../local-evidence/cannong-recovery-active.dtb`
and is intentionally not tracked here.

## Recorded active FDT (baseline snapshot)

- Root: `model = "MT6853T"`, `compatible = "mediatek,MT6853"`.
- `/memory`: base `0x40000000`, size `0x100000000` (4 GiB), end-exclusive
  `0x140000000`.
- CPU topology: six Cortex-A55 and two Cortex-A76 cores. PSCI reports
  `arm,psci-1.0` with `method = "smc"`.
- GIC: active FDT exposes an `arm,gic-v3` interrupt controller.
- Timer node reports `clock-frequency = 0x00c65d40`; this has not yet been
  confirmed as the XNU `timebase-frequency` value.

## Fixed reservations in active FDT

The ranges below are inclusive, as printed by the FDT properties:

| FDT node | Physical range | Size |
| --- | --- | ---: |
| `mblock-21-DPM-reserved` | `0xffe60000–0xfffeffff` | `0x190000` |
| `mblock-20-framebuffer` | `0x7be80000–0x7dbfffff` | `0x1d80000` |
| `mblock-19-minirdump` | `0x4d0f0000–0x4d0fffff` | `0x10000` |
| `mblock-18-pstore` | `0x4d010000–0x4d0effff` | `0xe0000` |
| `mblock-17-aee_debug_kinfo` | `0x4d000000–0x4d00ffff` | `0x10000` |
| `mblock-16-PICACHU` | `0x5ff00000–0x5ff7ffff` | `0x80000` |
| `mblock-15-MCUPM-reserved` | `0x7ed00000–0x7edfffff` | `0x100000` |
| `mblock-14-tee-reserved` | `0x70000000–0x73bfffff` | `0x3c00000` |
| `mblock-13-tee_ree_reserved` | `0x7dc00000–0x7e7fffff` | `0xc00000` |
| `mblock-12-tee_log_reserved` | `0xbfc00000–0xbfc1ffff` | `0x20000` |
| `mblock-11-SSPM-reserved` | `0x7feb0000–0x7ffaffff` | `0x100000` |
| `mblock-10-tee-secmem` | `0x7e800000–0x7ebfffff` | `0x400000` |
| `mblock-9-atf-log-reserved` | `0xbfe00000–0xbfe3ffff` | `0x40000` |
| `mblock-8-atf-ramdump-reserved` | `0xbff70000–0xbffeffff` | `0x80000` |
| `mblock-7-atf-reserved` | `0x4ce00000–0x4cffffff` | `0x200000` |
| `mblock-6-log_store` | `0x7ffbf000–0x7fffefff` | `0x40000` |
| `mblock-5-gz-log` | `0x7ec00000–0x7ec40fff` | `0x41000` |
| `mblock-4-gz` | `0x7ee00000–0x7fdfffff` | `0x1000000` |
| `mblock-3-emi_mbist_buf` | `0x7ffff000–0x7fffffff` | `0x1000` |
| `mblock-2-dramc-rk1` | `0x13ffff000–0x13fffffff` | `0x1000` |
| `mblock-1-dramc-rk0` | `0xbffff000–0xbfffffff` | `0x1000` |

The active FDT also declares dynamic reservations by size, including the active
`zone-movable-cma-memory` range of `0x2d000000` bytes. Those nodes do not
contain final physical addresses in this dump.

## Comparison and limits

The earlier `/proc/iomem` capture listed 19 `System RAM` ranges totalling
4,135,456,768 bytes (about 3.85 GiB) inside the FDT's 4-GiB span. A later
read-only ADB capture is preserved separately in
[`adb-observation.json`](../loader/mapple/boot/adb-observation.json): it lists
18 ranges totalling 4,148,035,584 bytes. Do not combine the two snapshots;
both describe a running Linux recovery environment, not memory ownership at LK
entry. In the earlier capture, the gaps at `0x5ff00000`,
`0x70000000`, `0x7dc00000–0x7ebfffff`, `0x7feb0000`, `0x7ffff000`,
`0xbfc00000`, `0xbfe00000`, `0xbff70000`, `0xffe60000`, and the final page
at `0x13ffff000` match named fixed FDT reservations. The FDT's pstore/AEE,
framebuffer, log-store, and some secure ranges can still overlap `/proc/iomem`
entries labelled `System RAM`; the label alone does not mean the region is
available for reuse.

Other gaps in that earlier capture (`0x7ae80000–0x7be7ffff`, `0x8e000000–0x8e2fffff`,
`0x8f000000–0x8fbfffff`, `0x9f4e0000–0x9fffffff`,
`0xbe000000–0xbe5fffff`, `0xbf000000–0xbf3fffff`, and
`0xbfff3000–0xbfffefff`) are not fully explained by the active FDT's fixed
`reg` entries. Do not treat them as free RAM or assign them to XNU. The UEFI
memory map and handoff reservations must be measured before defining the
DarwinBoot-owned window.

The local prebuilt `dtb.img` and kernel `mt6853.dts` agree on a 1-GiB baseline
range (`0x40000000 + 0x3e605000`). The active recovery FDT has a 4-GiB range
and exact reservation nodes. This establishes that the prebuilt DTB is not the
active, post-fixup memory description; the local files do not identify which
boot stage performs the adjustment.


## Offline preparation

`loader/mapple/boot/evidence.json` preserves the active FDT's 21 fixed and
11 unresolved dynamic requests plus the conservative iomem gaps above.
`loader/mapple/boot/memory.toml` deliberately assigns no physical load window.
The exact System RAM intervals and live LK/FDT/initrd placement still require
recorded evidence. The checker rejects reservations and overlaps before any
qualification; see [boot preparation](boot-preparation.md).

### Recovery boot allocations

The pinned FDT also retains a vendor table in `/memory/mblock_info`. Its
31 named records include all 21 fixed reservations above. Names, bases and
sizes agree individually with the standard big-endian `reg` properties.
The evidence reader checks this for this exact capture. The additional ten
records describe Android boot allocations. Their names and sizes are in
`evidence.json` under `hardware.recovery_mblocks`. Selected values:

| Recovery record | Base | Bytes |
| --- | ---: | ---: |
| lk_addr_mb | 0x4c400000 | 0x600000 |
| lk_heap_mblock | 0xb9800000 | 0x6400000 |
| dtb_kernel_addr_mb | 0x4bc80000 | 0x80000 |
| kernel_addr_mb | 0x40080000 | 0x7c00000 |
| ramdisk_addr_mb | 0x47c80000 | 0x4000000 |
| logo_db_addr_pa | 0x7ae80000 | 0x1000000 |

The logo allocation matches the first previously unexplained iomem gap exactly.
Keep the gap excluded. Six other gaps still lack a complete attribution.
The recovery allocation records establish neither their lifetime across a
custom handoff nor ownership of a future XNU window. The standard dynamic
reservation nodes still lack final bases.

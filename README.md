# UniXNU port scaffold: Redmi Note 9T (`cannong`, MT6853)

This repository is an **incomplete, kernel-first scaffold**. It does not claim
that XNU boots on this device. It contains no IPSW, kernelcache, Android image,
DTB binary, proprietary firmware, or UEFI implementation.

## Confirmed local evidence

- Recovery FDT was read from `/sys/firmware/fdt` and saved outside this
  repository as `../local-evidence/cannong-recovery-active.dtb` (253,104 bytes).
- Its root identifies `MT6853T` / `mediatek,MT6853`; its active memory node is
  `[0x40000000, 0x140000000)` (4 GiB).
- `/proc/iomem` reports non-contiguous `System RAM` ranges totaling
  4,135,456,768 bytes. Several gaps match named fixed reservations in the
  active FDT; some gaps remain unexplained by its fixed `reg` entries.
- The checked-in Android prebuilt DTB and generic Linux `mt6853.dts` instead
  contain a 1-GiB baseline memory node. They are not the active recovery map.
- The active FDT reports eight CPUs (six Cortex-A55, two Cortex-A76), PSCI
  `smc`, GICv3 ranges, ARMv8 timer interrupts and a timer frequency of
  `0x00c65d40`. The DTS now records these and fixed/dynamic reserved-memory
  entries. Confirm the timer's XNU timebase semantics before relying on it.

## Build boundary

The vendored `20H392` profile pins the local IPSW identity and XNU
`8796.141.3`. It is deliberately limited to building the native kernel:
prelink ABI, Apple ADT identity and kext closure remain unqualified. The
`socs/mt6853` DTSI records observed hardware inputs; it does not implement an
MT6853 XNU platform driver.

The profile uses libpthread `486.100.11` with its real startup registration.
Its patch module replaces the newer core libpthread address patch. ArmCpu's
optional platform-sleep hookup is disabled by a reviewed source patch after
fetch: XNU 8796 does not provide `arm64_platform_sleep_hook`, and MT6853
sleep/wake is unimplemented. Registration returns `KERN_NOT_SUPPORTED`;
CPU, GIC and timer bring-up remain selected. The patch was checked against
ArmCpu `5f3702697ed80fd2e98594de1af7e32b4b77b08b` and fails closed on source drift.

Run `46727916627` completed the native compile and final link, then exposed a
missing native-output staging configuration. The workflow now explicitly
uses `./unixnu build kernel --skip-prelink`; `[kernel.prelink].kernel` supplies
only the native executable path required even in that mode. No prelink tool,
original kernelcache or kext merge is configured. The generated kernel record
must retain `mode = native-only` and `boot_verified = false`.

The macOS workflow builds **only the XNU kernel** after these inputs exist. It
does not build firmware or a boot image. UEFI, the firmware/device-tree
handoff, and a verified recovery-safe boot method remain open work.

## Mapple loader integration boundary

The upstream `open-mapple/mapple_loader` is pinned as the
`external/mapple_loader` submodule at `c716e66bb5f742caed897a6b8751cd95e1b1fb00`.
The headless MT6853 integration builds the common `shim/loader.c` with a
4-KiB allocation granule and disabled video, not the MT6781 SoC/dual-boot
loader. No MT6781 hardware addresses, UFS, touch, menu or userdata code is
compiled. See [the integration contract](loader/mapple/README.md).

Actions verifies the shim and binds a staging `MAPPLEPL` payload to the fresh
native `kernel.macho`, checks entry/segments and the native SHA-256 record,
and preserves the kernel, shim and report as a short-lived Actions artifact.
Generated binaries and local evidence remain untracked. No Android boot image
or firmware is packaged. The payload has no physical placement or Apple ADT:
these are unqualified, not inferred from the 4-GiB recovery map. The shim's
handoff gate stays zero and the loader rejects the incomplete staging header.
This verifies source/format integration only, not a bootable MT6853 loader.

## Offline boot preparation

The three manifests under `loader/mapple/boot` and `scripts/prepare-boot.py`
validate Apple ADT structure, unassigned physical memory roles and LK entry
requirements. The 21 fixed and 11 dynamic recovery reservations are preserved
as small text evidence; no free load address is inferred. The generated Apple
ADT is a **candidate**, never a qualified hardware description or payload
input. All preparation reports and the runtime handoff gate stay disabled.
See [sources, constraints and the exact missing values](docs/boot-preparation.md).

## Next bring-up checkpoints

1. Build the native kernel on the `macos-26` Actions runner and review its logs.
2. Confirm memory handoff and timer semantics, then derive the XNU ADT inputs.
3. Separately develop and validate MT6853 loader/UEFI integration before
   packaging or attempting any device boot.


The offline evidence audit resolves the recovery CPU map, initrd properties,
GIC tuple labels and 31 named recovery boot allocations. See
[recovery memory](docs/memory-map.md) and [boot preparation](docs/boot-preparation.md)
for provenance and the outstanding LK-entry measurements.

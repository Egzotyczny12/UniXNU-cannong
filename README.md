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
  `smc`, and a GICv3. The minimal draft DTS currently exposes only the boot CPU.

## Build boundary

`20H392` is the intended OS profile (`iOS 16.7.16`, XNU `8796.141.3`). The
UniXNU checkout in the workspace does not contain that profile. Add and review
the profile, ABI inputs, and XNU 8796 patch series here before running the
kernel workflow. The local `socs/mt6853` entry is only a bootstrap profile; it
is not a UniXNU SoC kit and does not provide a complete DTSI or drivers.

The macOS workflow builds **only the XNU kernel** after these inputs exist. It
does not build firmware or a boot image. UEFI, the firmware/device-tree
handoff, and a verified recovery-safe boot method remain open work.

## Next bring-up checkpoints

1. Complete the vendored `ios-16.7.16-20H392` profile from the local IPSW and
   pin the matching XNU source and patch series.
2. Replace the one-CPU DTS draft with reviewed CPU, timer, GIC, UART, and
   reserved-memory nodes derived from the saved active FDT and Linux sources.
3. Build the kernel on the `macos-26` Actions runner and inspect text logs.
4. Separately develop and validate MT6853 UEFI/DarwinBoot integration before
   packaging or attempting any device boot.


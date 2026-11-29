# Device repository notes

- Keep this port kernel-first and mark unverified hardware inputs explicitly.
- Do not commit IPSW, kernelcache, Android images, DTB/DTBO binaries, firmware,
  build output, or local evidence dumps.
- Treat `dts/board.dts` as a draft until memory reservations, CPU topology,
  timer, GIC, UART, and XNU ADT requirements have been reviewed together.
- Keep firmware/UEFI and boot-image packaging disabled until a real MT6853
  implementation and recovery-safe boot procedure are established.
- Record evidence and unresolved items in `README.md` before changing board
  configuration.


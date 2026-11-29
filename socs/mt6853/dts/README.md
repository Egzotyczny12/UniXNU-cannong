# MT6853 DTS inputs

`mt6853.dtsi` records the active recovery FDT's eight CPU MPIDRs, PSCI SMC,
GICv3 ranges and ARMv8 timer interrupts/frequency. The timer frequency still
needs confirmation as the XNU timebase. Board RAM and the active FDT's fixed
and dynamic reserved-memory nodes live in `device:dts/board.dts`.

This is hardware input for UniXNU's device-tree conversion; it is not a claim
that a Linux DTB can be passed to XNU as Apple ADT. The exact FDT dump stays in
local evidence and is not committed.


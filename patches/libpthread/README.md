# libpthread 486.100.11 patch module

This directory replaces the complete core `patch:libpthread` module for this
device. UniXNU `scripts/unixnu/feeds.py:resolve` selects device modules before
base modules; `tree.py:assemble` links exactly that selected directory into
`tree/patches/libpthread`. The builder applies its sorted `*.patch` files.
Do not also apply the core patch or copy a second version into this directory.

`explicit-kernel-address.patch` adapts UniXNU/UniXNU's patch of the same name
to Apple libpthread tag `libpthread-486.100.11`, commit
`cf9e1c7e611440e511af230905be2cfefc5c6121` (pinned by the OS profile).
It retains explicit integer addresses for kernel callbacks and integer zero
for user addresses. This version has one `psynch_wait_wakeup` call in
`ksyn_signal`; the newer core patch expects two calls. No callback stub or
change to synchronization behavior is introduced.

Verified: all eleven replacements, forward `git apply --check`, actual apply,
and reverse apply check against the three files at the pinned Apple commit.
Compilation and callback ABI closure are checked by the macOS kernel workflow.

# UniXNU-pandora (pan-apple branch)

Xiaomi 17 Pro (pandora, SM8850) in UniXNU's device repository layout, hosted as the pan-apple branch
`unixnu/device-pandora`. OS profile `ios-27.0.1-24A446` (iPhone18,1) from the branch `unixnu/ios27`; SoC from
`unixnu/soc-sm8850`. Boot path: pan-apple's fastboot shim. Stage 1 covers the kernel build and prelink only.

Build (WSL, after `sudo scripts/linux/setup-toolchain.py` in the UniXNU checkout):

    ./unixnu defconfig pandora_ios27_defconfig -D ../unixnu-device-pandora
    ./unixnu fetch && ./unixnu build kernel

The prelinked kernelcache contains Apple kexts: it is built locally and never uploaded.

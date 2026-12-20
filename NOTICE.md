# Licences and third-party notices

The Xiaomi 17 Pro (pandora, SM8850) device repository of pan-apple's iOS 27.2.1 port, in UniXNU's layout
(branch `unixnu/device-pandora`; the OS profile and build scripts are UniXNU's, branch `unixnu/ios27`).

## Our work

- `patches/xnu-12377/*.patch` modify and extend Apple's xnu (xnu-12377, Apple Public Source License 2.0) and are
  distributed under the same licence. `pandora-gpu.patch` also adds ArmSmmu4K, which keeps its MIT licence
  (`osfmk/arm64/adreno/LICENSE.ArmSmmu4K` inside the patch).
- `package/**/*.cpp` written for this port carry `SPDX-License-Identifier: BSD-2-Clause-Patent`, as UniXNU's device
  packages do (UniXNU's IOKit-side conventions and build: `scripts/build-pandora-storage.py`).
- The generators and records under `package/` (`gen-*.py`, `*-24B156.json`, `package/display/derive/`), `board.toml`,
  `configs/`, `dts/` and the documentation: MIT. The JSON records hold offsets and layouts derived from Apple's 24B156
  kernelcache, never its bytes; the kernelcache and every prelinked image stay local.

## Files that keep their own licence

| Path | Origin | Licence |
|---|---|---|
| `package/gpu/NativeAdrenoABI.h` | UniXNU [Adreno740](https://github.com/UniXNU/Adreno740), unchanged (`package/gpu/SOURCE`) | MIT (SPDX header kept) |
| `package/storage/RamBlock/` | UniXNU RamBlock (`package/storage/RamBlock/SOURCE`) | BSD-2-Clause-Patent (`package/storage/RamBlock/LICENSE`) |
| `package/input/hid-compat/IOHIDEventTypes.h`, `IOHIDEventFieldDefs.h` | Apple's open-source IOHIDFamily headers (`package/input/hid-compat/SOURCE`) | APSL-2.0 |
| ArmSmmu4K (in `pandora-gpu.patch`) | as pan-apple's iOS 16 tree (`wsl/adreno/`) | MIT |

## What runs beside this repository (fetched, not kept here)

The GPU user space is built by the UniXNU branch's workflow `pandora-gpu27.yml` from pinned public sources; its
artifact carries their licence texts and `source/SOURCES.txt` (exact commits and patches):

| Project | Licence | How it is used |
|---|---|---|
| [UniXNU](https://github.com/UniXNU/UniXNU) (build, prelink, kernel patches in `patches/xnu-12377`) | BSD-2-Clause-Patent | The build system, OS profile and the kernel patches this repository's series is applied after (among them `zzw-native-adreno-sandbox-grant` and `zzy-native-gpu-addon-mount`, used as they are) |
| UniXNU [AdrenoMetal](https://github.com/UniXNU/AdrenoMetal), Adreno740, AdrenoPM4, GopFramebuffer | MIT | The Metal plug-in (NativeAdrenoMetal) and its headers; one Pandora patch (`patches/pandora/adrenometal-quartzcore-24a446-only.patch` on the UniXNU branch, MIT) |
| [metal2vulkan](https://github.com/UniXNU/metal2vulkan) (pinned in UniXNU's `gpu-metal-vulkan-inputs.json`) | GPL-2.0-or-later OR LGPL-3.0-or-later | Metal on Vulkan, statically linked into the plug-in |
| [Mesa](https://gitlab.freedesktop.org/mesa/mesa) Turnip with UniXNU's recorded Darwin patches | MIT | The Vulkan driver over this repository's GPU user client |
| Apple [xnu](https://github.com/apple-oss-distributions/xnu) xnu-12377 | APSL-2.0 | The kernel these patches change |

## Other ports of Darwin to phones

Used as references, read only; nothing of their code or text is copied here. Where an idea is taken it is credited
beside the code and in the commit:

- [ios-hyper](https://github.com/melvincarroz/ios-hyper) (Xiaomi 17 Pro Max, SM8850; its own credits in its
  `NOTICE.md`): the plan to keep the system on Android's DSU `system_gsi` file (`package/storage/PandoraStorage.cpp`,
  "DSU storage like ios-hyper"). Its GPU stack (from dada's port, its metal2vulkan patch) is not used.
- ios-vayu (iOS 27.2 on SM8150): the list of iOS 27 walls after launchd, read from its notes.
- Facts about this phone's hardware come from its own Android (the live device tree, read only), e.g. that the GPU
  SMMU `kgsl-smmu@3da0000` is `dma-coherent`; the device tree itself is not part of this repository.

## Excluded from this repository

Apple's files (IPSW, kernelcache, dyld shared cache, SDK), Qualcomm and Xiaomi firmware (GPU, GMU, zap, ADSP),
device trees and anything else read from a phone. The build expects or fetches them separately.

[English](README.md) | [简体中文](README.zh-CN.md) | [Flashing Guide (EN)](FLASHING.md) | [刷入教程 (简体中文)](FLASHING.zh-CN.md)

# iPod touch 1G (`N45AP`) — Real iOS 4.1 (`8B117`) Port (Untethered + Jailbreak)

Target: **`iPod1,1` / `N45AP` / `S5L8900` / `BDID=0x02`**

This project builds and flashes real **iOS 4.1 (`8B117`)** onto a **1st-generation iPod touch (`iPod1,1` / `N45AP`)** with **native Untethered Cold Boot** and **optional Jailbreak (Cydia, APT, dpkg, MobileSubstrate, OpenSSH)** using a 100% native macOS interactive CLI kit (`./flash_n45.sh`).

> **Current Status (Verified on Real Hardware)**:
> - **Untethered Cold Boot + Jailbreak verified on real iPod touch 1G (`iPod1,1` / `N45AP`)**:
>   - Real iOS 4.1 (`8B117`) boots independently from power-off without a computer (`BootROM -> patched LLB -> GPT-patched iBoot -> hybrid DeviceTree -> NAND HFSX kernelcache -> iOS 4.1 SpringBoard`).
>   - **Jailbreak (`--jailbreak`)** integrates ARMv6-compatible Cydia, APT, dpkg, MobileSubstrate, read-write `fstab`, and OpenSSH, plus a 1024 MiB system partition in the 4.1 Restore Ramdisk.
>   - **Tethered mode (`-x`, NOR untouched)** remains fully preserved as a safe option and recovery path, and **OpeniBoot N45AP** is included as an optional chainload fallback.
> - **Key technical breakthrough for S5L8900 Untethered 4.1**: Stock 3.1.3 `iBoot-636.66.33` only parses MBR (`0x1BE`), whereas iOS 4.1 formats NAND as GPT (`IOGUIDPartitionScheme`). We inject an 885-byte pure Thumb-1 GPT/MBR partition parser hook at `0x18025b00` (inside unused space before `.bss`, keeping total NOR `all_flash` at `641,396 B` — `4,464 B` smaller than stock 3.1.3 with ~309 KiB free before NVRAM at `0xFC000`) and pair it with `AppleImage3NORAccess` kernel patches during Restore Ramdisk NOR flashing.

## Quick Start (macOS)

```zsh
# Launch the interactive CLI kit (automatically pauses macOS Finder device agents
# on startup and resumes them on exit)
./flash_n45.sh
```

Main menu:
1. **`[1] Build Custom iOS 4.1 Firmware`**:
   - Auto-downloads `iPhone1,2_4.1_8B117_Restore.ipsw` and `iPod2,1_4.1_8B117_Restore.ipsw` from Apple CDN (SHA-1 verified).
   - Prompts you to place (or drag-and-drop) `iPod1,1_3.1.3_7E18_Restore.ipsw` into `ipsw/`.
   - Prompts **`Include Jailbreak (Cydia, APT, dpkg, MobileSubstrate, OpenSSH)? [Y/n]`** (default **`Y`**).
   - Builds the custom firmware, Untethered NOR bootchain, and runs all 17 offline verification checks.
2. **`[2] Flash iOS 4.1 to iPod touch 1G`**:
   - Prompts **`Install Untethered Cold Boot (writes patched LLB/iBoot/DeviceTree to NOR)? [Y/n]`** (default **`Y`**).
   - Displays a brief NOR notice and starts on **Enter** (or falls back to Tethered `-x` mode if you choose `n`).
   - Guides you through DFU → Pwnage 2.0 → 4.1 Restore Ramdisk → `idevicerestore` flash.
3. **`[3] Advanced Options`**:
   - Standalone Tethered Boot, Pwnage 2.0 DFU Only, Boot Ramdisk Only, Flash RootFS Only (`-x`), Untethered RAM Lab (`iBoot fsboot` / OpeniBoot RAM / NOR Audit), Diagnostics / Syslog, Restore Stock 3.1.3, and OpeniBoot N45AP builder.

## Required Official Apple IPSWs (`ipsw/`)

No Apple copyrighted firmware is included in this repository (`ipsw/` checksums in [`ipsw/README.md`](ipsw/README.md)):

| IPSW Filename | Role in Custom Firmware Build | How to Obtain |
|---|---|---|
| `ipsw/iPod1,1_3.1.3_7E18_Restore.ipsw` | Native N45AP bootchain (`LLB`/`iBSS`/`iBEC`/`iBoot`), stock `WTF.s5l8900xall` (Pwnage 2.0), base `DeviceTree`, multitouch firmware, native audio routing plists, and stock 3.1.3 recovery | **Must be user-supplied** (paid 3.1.3 update; place in `ipsw/` or drag-and-drop in `./flash_n45.sh` → `[1]`) |
| `ipsw/iPhone1,2_4.1_8B117_Restore.ipsw` | S5L8900 ARMv6 iOS 4.1 (`8B117`) kernelcache, 4.1 Restore Ramdisk (`restored_external` + `asr`), and 4.1 `BuildManifest` template | **Auto-downloaded from Apple CDN & SHA-1 verified** by `./flash_n45.sh` → `[1]` or `./build_all.sh` |
| `ipsw/iPod2,1_4.1_8B117_Restore.ipsw` | Complete ARMv6 iPod iOS 4.1 (`8B117`) userland RootFS (`launchd`, `SpringBoard`, `dyld_shared_cache_armv6`, media configs) | **Auto-downloaded from Apple CDN & SHA-1 verified** by `./flash_n45.sh` → `[1]` or `./build_all.sh` |

CLI build equivalent (non-interactive):
```zsh
./build_all.sh --jailbreak --untethered
```

See the **[Flashing & Untethered Guide (EN)](FLASHING.md)** / **[刷入与完美越狱教程 (简体中文)](FLASHING.zh-CN.md)** for step-by-step instructions, USB troubleshooting, and restoring stock iOS 3.1.3. See [PORTING.zh-CN.md](PORTING.zh-CN.md) for detailed technical notes.

## Credits & Acknowledgments

- **Special thanks to [K39Aine](https://github.com/K39Aine) and the [iPhone2G-iOS4.1](https://github.com/K39Aine/iPhone2G-iOS4.1) project** (`b1559b3`): this port builds directly on K39Aine's S5L8900 iOS 4.1 bootchain patches, hybrid DeviceTree builder, kernel `AppleKeyStore` / RAM `AppleEffaceableNOR` patches, `asr` / USB ramdisk patcher, and custom IPSW toolchain. Upstream commit history, [LICENSE](LICENSE), and original documentation ([`docs/upstream/`](docs/upstream/)) are preserved.
- **[LukeZGD / Legacy-iOS-Kit](https://github.com/LukeZGD/Legacy-iOS-Kit)**: macOS universal `tools/macos/` binaries, `iPhone1,2` iOS 4.1 (`8B117`) jailbreak kernel/RootFS reference & ARMv6 Cydia/APT/Substrate/OpenSSH bundles, S5L8900 `WTF.s5l8900xall` Pwnage 2.0 flow, and Finder agent suspension technique.
- **[iDroid-Project / openiBoot](https://github.com/iDroid-Project/openiBoot)**: S5L8900 `iPodTouch1G` (`N45AP`) CFI NOR layout reference and optional chainload fallback.
- **planetbeing & `xpwn` contributors**: `xpwntool`, `dmg`, `hfsplus`.
- **libimobiledevice project**: `irecovery`, `idevicerestore`, `idevicesyslog`, `ideviceinfo`, `usbmuxd`, and shared libraries.
- **iPhone Dev-Team**: S5L8900 Pwnage 2.0 & untethered bootchain research.
- **The iPhone Wiki & AppleDB**: public firmware decryption keys for `iPod1,1` 3.1.3 (`7E18`), `iPhone1,2` 4.1 (`8B117`), and `iPod2,1` 4.1 (`8B117`).

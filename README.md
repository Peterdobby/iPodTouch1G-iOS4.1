[English](README.md) | [简体中文](README.zh-CN.md) | [Flashing Guide (EN)](FLASHING.md) | [刷入教程 (简体中文)](FLASHING.zh-CN.md)

# iPod touch 1G (`N45AP`) — Real iOS 4.1 (`8B117`) Port

Target: **`iPod1,1` / `N45AP` / `S5L8900` / `BDID=0x02`**

This project builds and flashes real **iOS 4.1 (`8B117`)** onto a **1st-generation iPod touch (`iPod1,1` / `N45AP`)** without modifying NOR, using a 100% native macOS workflow (Pwnage 2.0 from WTF Mode `0x1222` -> Restore Ramdisk -> NAND RootFS flash -> Tethered Boot).

> **Current Status (Verified on Real Hardware)**:
> - **Real iOS 4.1 (`8B117`) successfully booted on real iPod touch 1G (`iPod1,1` / `N45AP`) hardware** — macOS native Pwnage 2.0 (`WTF 0x1222 -> Pwned DFU`), 4.1 Restore Ramdisk (`PID=0x1291`), NAND repartitioning & RootFS flash (`-e -c -x -R`), `FactoryActivated` activation, and boot into the **iOS 4.1 (`8B117`) SpringBoard Home Screen** are all hardware-verified.
> - **Tethered Boot Only**: Stock 3.1.3 NOR bootloaders remain untouched (safe and fully reversible back to official 3.1.3). Every cold reboot or power-off requires tethered-booting from macOS via `./flash_n45.sh` (option `[2]`).
> - Individual hardware peripherals (audio routing, Wi-Fi reconnect, sleep/wake, etc.) are still under ongoing testing and refinement.

## Required Official Apple IPSWs (`ipsw/`)

No Apple copyrighted firmware is included in this repository. Place the required unmodified Apple IPSW(s) in `ipsw/` (symlinks supported; checksums in [`ipsw/README.md`](ipsw/README.md)):

| IPSW Filename | Role in Custom Firmware Build | How to Obtain |
|---|---|---|
| `ipsw/iPod1,1_3.1.3_7E18_Restore.ipsw` | Native N45AP bootchain (`LLB`/`iBSS`/`iBEC`/`iBoot`), stock `WTF.s5l8900xall` (for Pwnage 2.0), base `DeviceTree`, multitouch firmware, native audio routing plists, and stock 3.1.3 recovery | **Must be user-supplied** (paid 3.1.3 update; not available via Apple's public free CDN) |
| `ipsw/iPhone1,2_4.1_8B117_Restore.ipsw` | S5L8900 ARMv6 iOS 4.1 (`8B117`) kernelcache, 4.1 Restore Ramdisk (`restored_external` + `asr`), and 4.1 `BuildManifest` template | Optional manual placement — **auto-downloaded from Apple CDN & SHA-1 verified** by `./build_all.sh` if absent |
| `ipsw/iPod2,1_4.1_8B117_Restore.ipsw` | Complete ARMv6 iPod iOS 4.1 (`8B117`) userland RootFS (`launchd`, `SpringBoard`, `dyld_shared_cache_armv6`, media configs) | Optional manual placement — **auto-downloaded from Apple CDN & SHA-1 verified** by `./build_all.sh` if absent |

## Quick Start (macOS)

```zsh
# 1. Build the custom firmware from official IPSWs & run offline verification
./build_all.sh

# 2. Launch the interactive kit (shields Finder for the entire session;
#    handles WTF -> Pwnage 2.0 -> Ramdisk -> RootFS Flash -> Tethered Boot)
./flash_n45.sh
```

See the **[Flashing & Tethered Boot Guide (EN)](FLASHING.md)** / **[刷入教程 (简体中文)](FLASHING.zh-CN.md)** for full step-by-step instructions, macOS USB troubleshooting, and restoring stock iOS 3.1.3. See [PORTING.zh-CN.md](PORTING.zh-CN.md) for detailed technical notes.

## Credits & Acknowledgments

- **Special thanks to [K39Aine](https://github.com/K39Aine) and the [iPhone2G-iOS4.1](https://github.com/K39Aine/iPhone2G-iOS4.1) project** (`b1559b3`): this port builds directly on K39Aine's S5L8900 iOS 4.1 bootchain patches, hybrid DeviceTree builder, kernel `AppleKeyStore` / RAM `AppleEffaceableNOR` patches, `asr` / USB ramdisk patcher, and custom IPSW toolchain. Upstream commit history, [LICENSE](LICENSE), and original documentation ([`docs/upstream/`](docs/upstream/)) are preserved.
- **[LukeZGD / Legacy-iOS-Kit](https://github.com/LukeZGD/Legacy-iOS-Kit)**: macOS universal `tools/macos/` binaries, S5L8900 `WTF.s5l8900xall` Pwnage 2.0 flow, and macOS Finder agent suspension technique.
- **planetbeing & `xpwn` contributors**: `xpwntool`, `dmg`, `hfsplus`.
- **libimobiledevice project**: `irecovery`, `idevicerestore`, `idevicesyslog`, `ideviceinfo`, `usbmuxd`, and shared libraries.
- **iPhone Dev-Team**: S5L8900 Pwnage 2.0 research.
- **The iPhone Wiki & AppleDB**: public firmware decryption keys for `iPod1,1` 3.1.3 (`7E18`), `iPhone1,2` 4.1 (`8B117`), and `iPod2,1` 4.1 (`8B117`).

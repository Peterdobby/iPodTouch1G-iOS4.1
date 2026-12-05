[English](README.md) | [简体中文](README.zh-CN.md) | [Flashing Guide (EN)](FLASHING.md) | [刷入教程 (简体中文)](FLASHING.zh-CN.md)

# iPhone 2G (`M68AP`) — iOS 4.1 (`8B117`) Port

A reproducible binary-patching toolchain and research repository for running **iPhone 3G (`iPhone1,2` / `N82AP`) iOS 4.1 (`8B117`)** on the original **iPhone 2G (`iPhone1,1` / `M68AP`, S5L8900)** via **tethered boot**, without touching NOR flash or the baseband EEPROM.

> **Important Safety Guarantee**:
> - **Zero `.bbfw` baseband firmware files** are ever included or flashed (`idevicerestore -e -c -x -R` + hard preflight check).
> - **Zero NOR flash writes/erases**: NOR remains stock iOS 3.1.3 (`7E18`), and the 4.1 kernel's `AppleEffaceableNOR` is redirected to pure RAM.
> - **Reversible**: Because NOR and the baseband are untouched, force-rebooting into DFU/Recovery and restoring stock `iPhone1,1_3.1.3_7E18_Restore.ipsw` cleanly returns the phone to stock iOS 3.1.3.
> - **Tethered**: Because stock 3.1.3 `LLB`/`iBoot` in NOR reject unsigned/4.1 kernels, every cold reboot requires a computer running `scripts/tethered_boot.sh` from Pwned DFU mode.

---

## Current Status (`h5sandbox` Stage)

Tested and verified on real iPhone 2G (`iPhone1,1` / `M68AP`) hardware with `h5sandbox`:

| Component / Feature | Status | Details & Notes |
|---|---|---|
| Physical Buttons | **Working** | Power/Hold, Home/Menu, Volume Up/Down, and Mute/Ringer switch all work normally |
| Multitouch Display | **Working** | S5L8900 `spi2` multitouch controller and 3.1.3 firmware preserved |
| 30-Pin Dock / USB | **Working** | USB mux enumeration (`0x05ac:0x1290`), charging, `idevicesyslog`, and `ideviceinfo` work |
| Cellular Baseband | **Working** | `MuxIOH5Adapter` + `Sandbox.kext` H5 fix verified: reads IMEI, `SIMStatus: Ready`, receives **2G cellular signal** |
| Wi-Fi | **Working (Quirk)** | `AppleMRVL868x` connects normally; **known issue**: reconnecting to a previously saved network on a second attempt fails until you tap *Forget this Network* and reconnect |
| Bluetooth | **Working** | Powers on cleanly (`BTServer` / `BlueTool` / `AppleBasebandUserClient` succeed with `h5sandbox` build) |
| Battery Telemetry | **Working** | PMU battery percentage and charging status report accurately |
| Rear Camera | **Working** | Captures photos properly |
| 3.5mm Headphone Jack | **Working** | Audio output over wired headphones works (`hp_detect` active) |
| Passcode Lock | **Working** | Including **4-digit simple passcode** (fixed via mutable RAM `BAG1` effaceable store + in-memory system keybag auto-bootstrap) |
| Host USB Sync | **Quirk** | Sync may unexpectedly prompt for a passcode; tap **Cancel** on the prompt to continue |
| Sleep / DeepSleep | **Broken** | Device hangs (cannot wake) if allowed to enter DeepSleep |
| Bottom Loudspeaker | **Broken** | No speaker sound; `mediaserverd` throws `VirtualAudio` `RoutingManager.cpp{392}: "Unable to set category."` / `error 560227702` (`!dev`) |
| Microphone | **Broken** | Does not capture audio (tied to `WM8758` vs `WM8991` `VirtualAudio` routing) |
| Vibrator | **Broken** | M68AP uses baseband/GPIO-based vibration rather than N82AP's PWM timer node |
| Sensors | **Broken** | Ambient light sensor (`als,tsl2561`) and proximity sensor are not yet functional |

---

## Repository Layout

```text
iPhone2G-iOS4.1/
├── README.md                    # English documentation (default)
├── README.zh-CN.md              # Simplified Chinese documentation
├── FLASHING.md                  # English flashing & tethered boot guide
├── FLASHING.zh-CN.md            # Simplified Chinese flashing & tethered boot guide
├── LICENSE                      # MIT License (+ notes on bundled GPL/LGPL tools)
├── requirements.txt             # Python dependencies (pycryptodome)
├── build_all.sh                 # One-command reproducible build pipeline
├── ipsw/
│   └── README.md                # Required stock IPSW filenames & SHA-256 hashes
├── scripts/
│   ├── unpack_ipsw.py           # Decrypts kernelcaches, DeviceTrees, iBoot from stock IPSWs
│   ├── parse_dt.py              # Binary DeviceTree decoder & structural diff tool
│   ├── analyze_kernels.py       # (Git repo only) Mach-O & __PRELINK_INFO kext analyzer
│   ├── vfdecrypt.py             # Pure-Python encrcdsa v2 DMG decryptor
│   ├── hfs_audit.py             # Pure-Python UDIF blkx + HFS+/HFSX reader
│   ├── decrypt_and_audit_fs.py  # Decrypts 3.1.3 RootFS, 4.1 RootFS, 4.1 Restore Ramdisk
│   ├── build_hybrid_dt.py       # Generates M68AP + 4.1 hybrid DeviceTree IMG3
│   ├── patch_bootchain.py       # Patches LLB/iBSS/iBEC/iBoot and 4.1 kernelcache
│   ├── patch_ramdisk_usb.py     # Patches 4.1 Restore Ramdisk USB mode & asr signature check
│   ├── build_custom_ipsw.py     # Patches 4.1 RootFS & assembles out/custom_ipsw_4.1_m68ap/
│   ├── tethered_boot.sh         # Tethered DFU/Recovery loader (--check, --diag, --ramdisk, --kc)
│   └── flash_4.1_rootfs.sh      # Safe NAND RootFS flasher (-e -c -x -R, zero .bbfw check)
└── tools/
    └── macos/                   # Prebuilt universal (x86_64 + arm64) CLI utilities & dylibs
        ├── dmg, hfsplus, xpwntool, irecovery, idevicerestore, idevicesyslog, ideviceinfo, usbmuxd
        └── lib/
```

No Apple copyrighted files, IPSWs, firmware images, or personal device identifiers are included in this repository. All outputs are deterministically generated from the two official Apple IPSWs you supply in `ipsw/`.

---

## Local Build Environment & Dependencies

### Verified Build Host Environment
- **OS**: macOS `15.8.3` (Build `24H241`, `x86_64`; bundled tools in `tools/macos/` are **universal `x86_64` + `arm64`** Mach-O binaries)
- **Python**: `Python 3.11.5`
- **Python Packages**: `pycryptodome 3.20.0` (`pip3 install -r requirements.txt`)
- **Compiler / Disassembler Tools**: Xcode Command Line Tools (`Apple LLVM version 17.0.0` `objdump`, installed via `xcode-select --install`)
- **Bundled macOS CLI Tools (`tools/macos/`)**:
  - From `xpwn`: `xpwntool`, `dmg`, `hfsplus` (linked only against system `libz` / `libbz2` / `libSystem`)
  - From `libimobiledevice`: `irecovery`, `idevicerestore`, `idevicesyslog`, `ideviceinfo`, `usbmuxd` + all 7 `@executable_path/lib/*.dylib` shared libraries (`libimobiledevice`, `libirecovery`, `libusbmuxd`, `libimobiledevice-glue`, `libplist`, `libtatsu`, `libideviceactivation`)
- **Additional Tooling for Device Entry (External)**:
  - **iREB** (`iPhone 2G` mode) on Windows to place the S5L8900 iPhone 2G from **WTF Mode** into **Pwned DFU**. *(If running Windows inside a macOS VM, make sure macOS Finder does not hijack WTF Mode into normal DFU — not recommended in a VM unless you know how to prevent Finder from connecting; similarly close iTunes on Windows so it does not auto-connect.)*

### Reproducing the Build

> **Release Package Note**: The GitHub Release archive (`iPhone2G-iOS4.1-h5sandbox-release.zip`) packages the build/flashing scripts, universal macOS CLI tools, and documentation with **zero Apple or modified firmware**. Unzip it (or clone this repository), drop the two official IPSWs into `ipsw/`, and run `./build_all.sh` locally.

1. Install Python dependency and Xcode CLI tools:
   ```zsh
   xcode-select --install
   pip3 install -r requirements.txt
   ```
2. Place both unmodified official Apple IPSWs into `ipsw/` (see [`ipsw/README.md`](ipsw/README.md)):
   - `ipsw/iPhone1,1_3.1.3_7E18_Restore.ipsw` (`SHA-256: ae27cb853cb57ba679f576400bee71ffe689ccd55763383ec8b9c6f422874e4e`)
   - `ipsw/iPhone1,2_4.1_8B117_Restore.ipsw` (`SHA-256: c3b82ba016c633bfe3b52b6758e3c208135c32bbd33c54790c84d37d21dee3e9`)
3. Run the full build:
   ```zsh
   ./build_all.sh
   ```
   Optional: pass `--diag-variants` to also generate bisection/screen-logging diagnostic kernelcaches under `out/diag/` (such as `noh5`, `h5trace`, `h5_screenlog`).

4. Proceed to **[`FLASHING.md`](FLASHING.md)** (or **[`FLASHING.zh-CN.md`](FLASHING.zh-CN.md)**) for device flashing and tethered boot instructions.

---

## Technical Deep Dive

### 1. Bootchain (`scripts/patch_bootchain.py`)
Extracted from stock `3.1.3` (`iBoot-636.66.33` — `LLB`, `iBSS`, `iBEC`, `iBoot`):
- **In-place IMG3 & `8900` wrapping**:
  - `iBSS` (`0x22000000`), `iBEC` (`0x18000000`), and `LLB` (`0x22000000`) are patched *in place* inside their original IMG3 `DATA` payloads (`patch_img3_in_place`), preserving original `SHSH`/`CERT`/`sigCheckArea` tags so S5L8900 WTF/iBSS signature checks accept the chained stages in Pwned DFU.
  - Also wraps patched `iBSS` and `iBEC` into plaintext `fmt=4` `8900` containers (`wrap_8900`) reusing `WTF.m68ap.RELEASE.dfu`'s `0x800` header (`iBSS.m68ap.pwned.8900.dfu`, `WTF.m68ap.4.1.dfu`).
- **Binary patches applied to `LLB`, `iBSS`, `iBEC`, and `iBoot`**:
  - **IMG3 signature check bypass**: replaces `bl image3_validate_signature; subs r4, r0, #0` (`fff7abfd041e`) with `movs r4, #0; str r4, [sp, #0x20]; b +0x138` (`002408949ce0`).
  - **`gBootArgs.virtBase` fix (`0xc0000000 -> 0x80000000`)**: updates `movs r3, #0xc0` (`c0231b064360`) to `movs r3, #0x80` because the iOS 4.1 kernel expects `0x80000000` instead of iOS 3.x's `0xc0000000`.
  - **Kernelcache path**: `/System/Library/Caches/com.apple.kernelcaches/kernelcache.s5l8900x` -> `.../kernelcache`.
  - **RAMDisk physical address fix (`patch_ramdisk_phys`)**: patches `59466368326882460868a168c91a5144` -> `6368a168c91a09188a46584600683268` so `/chosen/memory-map/RAMDisk` stores the physical base (`0x09...`) instead of virtual base for iOS 4.1 `ml_static_ptovirt`.
  - **Release `iBEC` normal boot-args & `debug-enabled`**: redirects literal @ `0x7bf0` (`0x18013684`) to `0x18016be8` (`-v debug=0x14e amfi=0xff cs_enforcement_disable=1`) and unlocks `debug-enabled=1` @ `0x7f3a` (`03f0fdfc -> 01200120`).

### 2. Hybrid DeviceTree (`scripts/build_hybrid_dt.py`)
Built on `3.1.3 M68AP` DeviceTree with surgical `4.1 N82AP` upgrades and newly allocated `AAPL,phandle`s:
1. Replace `/arm-io/usb-otg` with 4.1 `/arm-io/usb-complex` (fixing `function-dock_parent` -> `/dock` and `function-usb_500_100` -> `/charger`).
2. Add `/arm-io/otgphyctrl/phy-tuning-val = 0`.
3. Add `/arm-io/uart0/iap/function-dock_parent` pointing to M68 `/dock`.
4. Port `/dock` properties `function-acc_sleep_pwr`, `function-usb_dock_control`, `primary-port-id`.
5. Add `/arm-io/clcd/dot-pitch` (`163`).
6. Port `/arm-io/i2c0/pmu` (`backlight-id`, `chargetrap-enabled`) and `/charger/pmu-measured` (fixes 0% battery).
7. Populate `/chosen` placeholders (`die-id`, `display-rotation=0`, `display-scale=1`, `software-bundle-version`, `debug-enabled=1`).
8. Copy `/defaults` node from 4.1 DT.
9. Append 31 new NAND properties to `/arm-io/flash-controller0/disk`.
10. Copy `effaceable` child node into `/arm-io/nor-flash` (so `AppleEffaceableNOR` matches without altering M68 `/arm-io/nor-flash/raw-device` layout or touching `spi2` multitouch).

### 3. iOS 4.1 Kernelcache Patches (`scripts/patch_bootchain.py`)
Base binary: `iPhone1,2` (`N82AP`) 4.1 (`8B117`) Mach-O (`8,015,872 B`), repacked via `xpwntool` into unencrypted `complzss` IMG3 (`kernelcache.m68ap.4.1.img3`, decompressed Mach-O SHA-256: `9ef8a7c74bc181771db1b23c40cbf79ae7069b1ded889568ea9ba5e4e4c6deee`):

1. **`AppleS5L8900XAES::start` UID key unlock (`0x57ed00` / `0x805b5d00`)**:
   - `0030a0e3 -> 0130a0e3` (`mov r3, #1`), forcing `fHasUIDKey = 1`.
2. **`AppleKeyStore::load_effaceable_key` (`0x644b40` / `0x8067bb40`)**:
   - Writes deterministic 32-byte `M68AP_DKEY_4.1_8B117_KEYSTORE_01` into `[r6, #0x58]`, sets `fHaveDKey = 1`, branches to `0x8067bcd8`.
3. **`AppleKeyStore` selector 14 auto-bootstrap (`0x64729c` -> `0x644ba0..0x644c18`)**:
   - Intercepts `aks_get_system_keybag` miss and runs `create_keybag` (`0x8067d73c`) + `set_system_keybag` (`0x8067cd94`) automatically in a dead-code cave (`0x8067bba0`).
4. **Mutable pure-RAM `AppleEffaceableNOR` / `AppleEffaceableStorage` (`0x5d7000..0x5dce40`)**:
   - Stubs NOR I/O methods (`getGroupCount=2`, `getUnitSize=4096`, `eraseGroup/writeUnit/readUnit/formatStorage/effaceLocker -> 0`, `isFormatted -> 1`) so NOR is never touched.
   - Trampolines `getLocker` (`0x8060e050`) and `setLocker` (`0x8060e07a`) to Thumb-1 handlers in the RWX cave (`0x80613c00`, `0x80613c50`) backed by a mutable 52-byte `BAG1` buffer (`0x80613dfc..0x80613e40`), enabling `keybagd` to persist `systembag.kb` and fixing 4-digit simple passcodes.
5. **Transplanted 3.1.3 `MuxIOH5Adapter` + restored H5 ioctls (`0x803324e0..0x8035c9a0`)**:
   - iOS 4.1 for iPhone 3G (`N82AP`) compiled out `MuxIOH5Adapter` and left only `MuxIOSPIAdapter`. This patch transplants 3.1.3 `MuxIOH5Adapter` (`0xc0610e18..0xc0611c8c`, `3700 B` code; `1076 B` strings; `163` relocated Thumb literal pool entries; adjusted `MuxBuffer` offsets `+0x28/+0x2c -> +0x24/+0x28`; added `MuxBufferManager::getBuffer` 4-arg shim @ `0x80333944` -> `0x8034ae79`) into dead `BasebandSPI` caves (`0x803324e0`, `0x80333500`), patches `MuxIOSPIAdapter` vtable (`0x8035b400`) and instance size (`0x80 -> 0x84`), and restores `ASMIOCGETFLAGS` (`0x4004792c`) / `ASMIOCSETFLAGS` (`0xc0087936`) in `AppleSerialMultiplexer::bsdIoctl` (`0x80348418`) calling `MuxIOH5Adapter::enableH5`.
   - Note: `AppleBaseband.kext` in 4.1 already retained the `baseband,m68` personality natively.
6. **`Sandbox.kext` builtin `CommCenter` profile H5 fix (`0x380b9c`, `0x380ec0`, `0x384a38`, `0x384d5c`)**:
   - In 4.1 `Sandbox.kext`, the compiled AppleMatch NFA bytecode for the builtin `CommCenter` profile (`fo=0x3807a4..0x38624c`) only whitelisted `/dev/mux.spi-baseband` and `/dev/dlci.spi-baseband.`, silently returning `EPERM` when `CommCenter` tried to `open("/dev/mux.h5-baseband", O_RDWR)` (causing a crash-loop of 35+ PIDs before `cdevsw->d_open` was ever reached).
   - Patching all 4 big-endian NFA chains (`0x10` literal states) from `spi-` to `h5-` (bypassing the unused `'i'` state directly to `'-'`) unblocked both `/dev/mux.h5-baseband` and `/dev/dlci.h5-baseband.*`, resolving both 2G baseband bring-up and Bluetooth power initialization cleanly.

### 4. Restore Ramdisk (`scripts/patch_ramdisk_usb.py`)
- `/System/Library/AppleUSBDevice/USBDeviceConfiguration.plist`: sets `devices["iPhone1,1"]["ConfigurationDescriptors"] = "standardMuxOnly"` (fixes macOS USB enumeration in 4.1 Restore Ramdisk).
- `/usr/sbin/asr`: patches `0x1340e` (`10 48 -> f5 e7`) to skip DMG signature check and recalculates CodeDirectory (`0xfade0c02`) page 19 SHA-1 digest in place.

### 5. Custom RootFS (`scripts/build_custom_ipsw.py`)
Injected into `4.1 N82AP` RootFS (`018-7060-114.dmg`, `HFSX`):
- `/System/Library/CoreServices/SpringBoard.app/M68AP.plist`: programmatically generated from 4.1 `N82AP.plist` with 6 M68 overrides (`delay-sleep-for-headset-click=True`, `gps=False`, `marketing-name="iPhone"`, `mms=False`, `peer-peer=False`, `telephony-maximum-generation=2.5`).
- `/private/etc/bluetool/iPhone1,1.{boot,deepsleep,init}.script`: extracted from 3.1.3 RootFS.
- `/System/Library/PrivateFrameworks/Celestial.framework/M68/` (12 plists) & `/System/Library/Frameworks/AVFoundation.framework/M68/` (4 plists): cloned from `N82`.
- `/System/Library/LaunchDaemons/`: adds `iPhone1,1` to `fairplayd.N82.plist` and `securekeyvaultd.N82.plist`, and excludes `iPhone1,1` in `fairplayd.default.plist`.
- `/usr/libexec/lockdownd`: patches `0xd830` (`va 0xe830`, `2c209de5 -> 5f0100ea` `b 0xedb4`) for FactoryActivated boot without Apple activation servers.
- `/Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin/VirtualAudio`: patches model table entry @ `0x1c9d48` (`N82 -> M68`).
- `/System/Library/Caches/com.apple.kernelcaches/kernelcache`: installs patched `kernelcache.m68ap.4.1.img3`.

---

## For Developers

Contributors looking to fix the remaining hardware issues can pick up directly from our static & runtime findings:

1. **Bottom Speaker & Microphone (`VirtualAudio` `!dev` / `560227702`)**:
   - **Observed syslog**: `VirtualAudio_PlugIn` fails at `RoutingManager.cpp{392}` with `std::runtime_error: "Unable to set category."` -> `CreateVirtualAudioDevice()` fails -> all `SystemSoundServer` / playback calls fail with `error 560227702` (`kAudioHardwareBadDeviceError`).
   - **Root cause clue**: iOS 4.1 `AppleWM8758Audio` (`0x8054e000` in KC4) uses M68-era data sources (`'line'`, `'emic'`), whereas 4.1 `VirtualAudio` removed all `RoutingHandler_*_M68` classes (retaining only `GetRoutingDatabase_{K48,N81,N82,N88,N90}`) and expects N82's `WM8991` ports/controls (`'imic'`, `'smic'`, `'rcvr'`, `'spkr'`).
   - **Fix directions**: Either patch `AppleWM8758Audio` / `AppleEmbeddedAudio` in kernelcache to expose the FourCC port/control layout `GetRoutingDatabase_N82` expects (or map M68 in `VirtualAudio` to a generic/compatible routing path).
2. **Vibrator**:
   - **Clue**: `N82AP` uses `/arm-io/timer/vibrator` (`device_type = 'pwm'`). `M68AP` has no PWM vibrator node in DeviceTree; 3.1.3 `VirtualAudio` and `Celestial` invoke `_CTServerConnectionSetVibratorState` via baseband/PMU/GPIO. Need to inspect 3.1.3 `CommCenter` / `Celestial` / `libSystem` / `AppleBaseband` to wire iOS 4.1 vibration triggers to the 2G vibrator hardware.
3. **DeepSleep Hang**:
   - Once `CommCenter`/H5/Bluetooth are running, letting the device enter DeepSleep causes it to hang permanently (unable to wake). Check PMU wake/sleep GPIO configuration in DeviceTree (`/arm-io/power`, `/arm-io/i2c0/pmu`, `/buttons/function-wake_button_hold`), `S5L8900X` sleep/resume handlers, and `AppleBaseband` / `MuxIOH5Adapter` `powerStateWillChangeTo` / `setPowerState`.
4. **Sensors (`als,tsl2561` & Proximity)**:
   - Compare 3.1.3 vs 4.1 `AppleTSL2561` / `IOHID` / `BackBoard`/CoreServices sensor plugins and DeviceTree `/arm-io/i2c0/als` + `prox` properties.
5. **Wi-Fi Reconnect Quirk**:
   - `AppleMRVL868x` succeeds on initial connect, fails on second connect until forgotten. Investigate `configd`/`wifid` `eapolclient` or `AppleMRVL868x` PM/MAC state across disconnect/reconnect.

---

## Credits

- **planetbeing & `xpwn` contributors**: `xpwntool`, `dmg`, `hfsplus`, IMG3/8900 and `complzss`/`encrcdsa` format tooling.
- **libimobiledevice Project** (`Nikias Bassen / nikias` & contributors): `irecovery`, `libirecovery`, `idevicerestore`, `idevicesyslog`, `ideviceinfo`, `usbmuxd`, `libplist`, `libtatsu`.
- **LukeZGD / Legacy-iOS-Kit**: Universal macOS (`x86_64` + `arm64`) prebuilt CLI binaries and dynamic libraries bundled in `tools/macos/`.
- **iH8sn0w**: **iREB** (reliable S5L8900 Pwned DFU utility for iPhone 2G).
- **iPhone Dev-Team**: Historical S5L8900 `Pwnage` / `redsn0w` research.
- **The iPhone Wiki & AppleDB**: Public firmware keys and IPSW metadata for iPhone 2G 3.1.3 (`7E18`) and iPhone 3G 4.1 (`8B117`).
- And special thanks to all the anonymous researchers, developers, and contributors in the legacy iOS jailbreak community whose open-source tools, scripts, and documentation made this possible.

---

## License & Legal Disclaimer

Build/patching scripts and documentation in this repository are released under the [MIT License](LICENSE). Third-party open-source tools in `tools/macos/` retain their respective upstream licenses (GPL/LGPL).

iOS, IPSW packages, kernels, DeviceTrees, and system binaries are the intellectual property of Apple Inc. This repository does **not** contain or distribute any Apple copyrighted firmware or binaries. Use at your own risk.

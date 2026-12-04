[English](README.md) | [简体中文](README.zh-CN.md) | [Flashing Guide (EN)](FLASHING.md) | [刷入教程 (简体中文)](FLASHING.zh-CN.md)

# Flashing & Tethered Boot Guide (English)

This guide explains how to build, flash the custom iOS 4.1 (`8B117`) RootFS to NAND, and tethered-boot an **iPhone 2G (`iPhone1,1` / `M68AP`)** cleanly and safely.

> **Read Before Proceeding**:
> - **This guide is very experimental. And you will be responsible for any harm done to your devices.**
> - **The Device needs to be running os 3.1.3 and activated. After the flash all existing data on your iPhone 2G will be erased.**
> - **Baseband and NOR remain untouched** (`-e -c -x -R`, zero `.bbfw` files). Your original 3.1.3 NOR bootchain and 2G baseband stay intact.
> - **Tethered boot**: Every cold reboot drops back to stock 3.1.3 Recovery/DFU until you tethered-boot via Pwned DFU + `./scripts/tethered_boot.sh`.
> - **Known quirks after flashing**:
>   - **Sync**: Host sync may unexpectedly prompt for a passcode — tap **Cancel** on the prompt to continue.
>   - **Wi-Fi**: Reconnecting a second time to a saved network fails — tap **Forget this Network** and reconnect.
>   - **DeepSleep**: Letting the phone enter DeepSleep causes it to freeze until force-rebooted (`Power + Home` for ~10s).

---

## Prerequisites

1. **Host OS & Build Dependencies**: macOS (verified on macOS `15.8.3` `x86_64`; bundled `tools/macos/*` are universal `x86_64` + `arm64` binaries), Python 3.11+, Xcode Command Line Tools (`xcode-select --install`), and `pycryptodome` (`pip3 install -r requirements.txt`).
2. **Download & Prepare**: Extract the Release archive (`iPhone2G-iOS4.1-h5sandbox-release.zip`, which contains no Apple or modified firmware) or clone the repository, clear macOS Gatekeeper quarantine, and enter the folder:
   ```zsh
   unzip iPhone2G-iOS4.1-h5sandbox-release.zip
   xattr -dr com.apple.quarantine iPhone2G-iOS4.1
   cd iPhone2G-iOS4.1
   ```
3. **Pwned DFU Utility**: An iPhone 2G S5L8900 Pwned DFU tool — **iREB** (`iPhone 2G` option, Windows). Please note that this step is not recommended to operate with a VM on macOS, as iREB only works with WTF Mode. If Finder connects to the device, it is highly possible that it will enter normal DFU and ruins everything. For the same reason, prevent iTunes from automatically connecting the device. If it happens, please make sure any related process is closed and re-enter WTF/DFU.
4. **Stock IPSWs**: Place both unmodified official Apple IPSWs in `ipsw/` (see [`ipsw/README.md`](ipsw/README.md)):
   - `ipsw/iPhone1,1_3.1.3_7E18_Restore.ipsw`
   - `ipsw/iPhone1,2_4.1_8B117_Restore.ipsw`
5. **Build locally first**:
   ```zsh
   ./build_all.sh
   ```
   Wait until `out/` contains `iBSS.m68ap.pwned.dfu`, `iBSS.m68ap.stock.dfu`, `iBEC.m68ap.4.1.dfu`, `DeviceTree.m68ap.4.1.img3`, `kernelcache.m68ap.4.1.img3`, `ramdisk_4.1_restore.img3`, and `custom_ipsw_4.1_m68ap/`.

---

## Step 1: Enter Genuine Pwned DFU Mode

1. Place your iPhone 2G into **WTF Mode** (`0x1222`) / DFU on Windows (make sure iTunes is closed so it does not auto-connect) and run **iREB** (`iPhone 2G` mode) to put S5L8900 into **Pwned DFU**.
2. Plug the iPhone 2G into your Mac over USB and run our preflight check:
   ```zsh
   ./scripts/tethered_boot.sh --check
   ```
   - Also write down your **ECID** printed in `=== Device Info ===` (for example `ECID: 0x00000123456789ab`), as you will pass it to `flash_4.1_rootfs.sh --ecid <YOUR_ECID>`.
   - Expected result: `[OK] Pwned DFU check PASSED: patched iBSS booted into Recovery Mode.`
   - If it fails and says bootloader is still verifying IMG3 signatures (or run `./scripts/tethered_boot.sh --diag` to confirm), force-reboot (`Power + Home` 10s), re-enter WTF/DFU on Windows (with iTunes/Finder not interfering), and re-run **iREB**.

---

## Step 2: Boot the 4.1 Restore Ramdisk & Verify USB Enumeration

With the device in Pwned DFU (or already at Pwned Recovery from Step 1 `--check`):

```zsh
./scripts/tethered_boot.sh --ramdisk
```

What happens:
1. Uploads patched `iBSS` -> `iBEC` -> `DeviceTree.m68ap.4.1.img3` -> `ramdisk_4.1_restore.img3` (`standardMuxOnly` + patched `asr`) -> `kernelcache.m68ap.4.1.img3`.
2. Boots the 4.1 Restore Ramdisk on the phone (screen shows verbose kernel boot logs ending in `restored_external` startup).
3. Polls macOS `ioreg IOUSB` up to 30 seconds for **`PID=0x1290` (`iPhone 2G Normal/Restore Mode`)**.

If `PID=0x1290` does not appear within 30 seconds:
- Unplug and re-plug the 30-pin USB cable **once** (leaving the Ramdisk running on the phone), then check again:
  ```zsh
  ./scripts/tethered_boot.sh --usb-check
  ```

---

## Step 3: Flash the Custom iOS 4.1 RootFS to NAND

Once `./scripts/tethered_boot.sh --usb-check` shows `PID=0x1290`, flash the custom RootFS using your device ECID from Step 1:

```zsh
./scripts/flash_4.1_rootfs.sh --ecid 0x<YOUR_ECID>
```

Safety checks enforced automatically by `flash_4.1_rootfs.sh`:
- Scans `out/custom_ipsw_4.1_m68ap/` and **aborts immediately** if any `.bbfw` exists.
- Invokes `tools/macos/idevicerestore -i <ECID> -e -c -x -R -d -d -d -y out/custom_ipsw_4.1_m68ap/`:
  - `-x`: excludes all NOR and Baseband updates.
  - `-c`: custom firmware mode.
  - `-e`: erase restore (clean NAND partition + RootFS flash).

### Troubleshooting USB Handle Conflicts on macOS
If `idevicerestore` fails to connect to the Restore Ramdisk via system `/var/run/usbmuxd`:
1. Probe private `usbmuxd`:
   ```zsh
   ./scripts/flash_4.1_rootfs.sh --probe-only
   ```
2. If system `com.apple.usbmuxd` or `com.apple.deviceinterfaced` holds exclusive access to `AppleUSBMux`, temporarily unload them (requires `sudo`; automatically restored on exit):
   ```zsh
   ./scripts/flash_4.1_rootfs.sh --ecid 0x<YOUR_ECID> --stop-system-usbmuxd
   ```

When flashing completes, the device reboots automatically. Because NOR retains stock 3.1.3 bootloaders, it will **not** boot iOS 4.1 untethered — proceed to Step 4!

---

## Step 4: Tethered Boot into iOS 4.1 (`h5sandbox`)

1. Put the iPhone 2G into **Pwned DFU** again (`WTF Mode` -> **iREB** `iPhone 2G` on Windows).
2. Connect to your Mac and run:
   ```zsh
   ./scripts/tethered_boot.sh
   ```
3. Verbose kernel logs scroll on screen, followed by SpringBoard boot into **iOS 4.1 (`8B117`)**.
4. Verify USB device connection & inspect live syslog from macOS:
   ```zsh
   ./scripts/tethered_boot.sh --usb-check
   ./tools/macos/ideviceinfo
   ./tools/macos/idevicesyslog > m68_4.1_syslog.txt
   ```
   - *Reminder*: Every time the phone fully powers off, restarts, or freezes in DeepSleep, hold `Power + Home` (~10s), enter Pwned DFU, and repeat `./scripts/tethered_boot.sh`. Your NAND `/private/var` data stays preserved across tethered boots!

---

## Diagnostic Kernelcaches (Optional / For Developers)

If you build with `./build_all.sh --diag-variants` (or `python3 scripts/patch_bootchain.py --diag-variants`), diagnostic kernelcaches are written to `out/diag/` and can be tested without reflashing NAND via `--kc`:

```zsh
# Example: persistent on-screen verbose console + H5/cdevsw IOLog breadcrumbs
./scripts/tethered_boot.sh --kc out/diag/kernelcache.m68ap.4.1.h5_screenlog.img3

# Example: boot without MuxIOH5Adapter / Sandbox H5 patches
./scripts/tethered_boot.sh --kc out/diag/kernelcache.m68ap.4.1.noh5.img3
```

---

## Returning to Stock iOS 3.1.3

NOR and the 2G baseband were never modified:
1. Enter DFU or Recovery Mode (`Power + Home` 10s).
2. Download or supply unmodified `ipsw/iPhone1,1_3.1.3_7E18_Restore.ipsw` (see [`ipsw/README.md`](ipsw/README.md)) and restore it via Finder / iTunes / `idevicerestore` (`./tools/macos/idevicerestore -e ipsw/iPhone1,1_3.1.3_7E18_Restore.ipsw`).

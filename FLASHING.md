[English](README.md) | [简体中文](README.zh-CN.md) | [Flashing Guide (EN)](FLASHING.md) | [刷入教程 (简体中文)](FLASHING.zh-CN.md)

# iPod touch 1G (`iPod1,1` / `N45AP`) Flashing, Jailbreak & Untethered Guide (English)

This guide explains how to build and flash real **iOS 4.1 (`8B117`)** onto an **iPod touch 1G (`iPod1,1` / `N45AP`, S5L8900, `BDID=0x02`)** — supporting **Untethered Cold Boot** (default, verified on real hardware), **Jailbreak** (`Cydia`, `APT`, `dpkg`, `MobileSubstrate`, `OpenSSH`), and **Tethered Boot (`-x`, NOR untouched)**.

> **Read Before Proceeding**:
> - **Verified on Real Hardware**: Untethered cold boot + Jailbroken iOS 4.1 (`8B117`) into SpringBoard has been verified on a real iPod touch 1G (`iPod1,1` / `N45AP`). You are still responsible for any risk to your device.
> - **All existing data will be erased**: Back up your iPod touch 1G first. Flashing performs an erase restore (`-e`) that repartitions NAND (`SystemPartitionSize = 1024 MiB` in the 4.1 Restore Ramdisk, supporting 8 GB / 16 GB / 32 GB models) and wipes user data.
> - **Untethered NOR vs. Tethered (`-x`)**:
>   - **Untethered (default `[Y]`)**: Flashes verified `LLB.n45ap.4.1.untether.img3`, GPT-patched `iBoot.n45ap.4.1.untether.img3`, and hybrid `DeviceTree.n45ap.4.1.img3` to S5L8900 CFI NOR (`641,396 B`, `-4,464 B` vs stock, ~309 KiB free before NVRAM `0xFC000`) alongside the 4.1 RootFS, enabling independent cold boot without a computer.
>   - **Tethered (`[n]`)**: Strictly passes `-x` to keep stock 3.1.3 NOR untouched; requires tethered boot from macOS after every power-off.
>   - **Always Recoverable**: S5L8900 BootROM is immutable mask ROM — holding Power + Home for 10s always enters DFU Mode to restore stock iOS 3.1.3 or run tethered boot.

---

## Recommended: Interactive All-in-One Kit `./flash_n45.sh` (Persistent Finder Shield)

Modeled after **Legacy-iOS-Kit**, run `./flash_n45.sh` from the repository root to build and flash in one continuous session:
- **Immediately pauses** macOS Finder device agents (`AMPDevicesAgent`, `AMPDeviceDiscoveryAgent`, `MobileDeviceUpdater`) on startup and **automatically resumes** them on exit (or pass `--no-finder` and resume later with `./flash_n45.sh --resume-finder`).
- Automatically tracks device state and captures your **ECID** in Pwned DFU.

```zsh
./flash_n45.sh
```

Main menu:
- **`[1] Build Custom iOS 4.1 Firmware`**: Auto-downloads `iPhone1,2_4.1_8B117_Restore.ipsw` & `iPod2,1_4.1_8B117_Restore.ipsw`, guides placing `iPod1,1_3.1.3_7E18_Restore.ipsw`, prompts **`Include Jailbreak? [Y/n]`** (default `Y`), and builds + verifies both Tethered and Untethered NOR images.
- **`[2] Flash iOS 4.1 to iPod touch 1G`**: Prompts **`Install Untethered Cold Boot? [Y/n]`** (default `Y`), shows a brief risk notice (press **Enter** to proceed), and runs Pwnage 2.0 → 4.1 Restore Ramdisk → `idevicerestore`.
- **`[3] Advanced Options`**: Standalone Tethered Boot, Pwnage 2.0 DFU Only, Boot Ramdisk Only, Flash RootFS Only (`-x`), Untethered RAM Lab (`iBoot fsboot` / OpeniBoot RAM / NOR Audit), Diagnostics / Syslog, Restore Stock iOS 3.1.3, and OpeniBoot N45AP compilation.

> The manual step-by-step commands below remain available for debugging or automation.

---

## Prerequisites

1. **Host OS & Dependencies**: macOS (`tools/macos/*` are universal `x86_64` + `arm64` binaries), Python 3.11+, and Xcode Command Line Tools (`xcode-select --install`).
2. **Clear Gatekeeper Quarantine** (if extracted from a zip archive):
   ```zsh
   xattr -dr com.apple.quarantine .
   ```
3. **No Windows / iREB Needed (Native macOS Pwnage 2.0)**: Modeled after **Legacy-iOS-Kit**'s `device_s5l8900xall()`, this repo builds `out/WTF.s5l8900xall.pwned.dfu` (`SRTG: iBoot-636.66.3x`) directly and `./scripts/tethered_boot.sh --pwn` temporarily suspends macOS Finder device agents (`AMPDevicesAgent`, `AMPDeviceDiscoveryAgent`, `MobileDeviceUpdater`, automatically resumed on exit) so Finder never hijacks **WTF Mode (`0x1222`)**.
   - **S5L8900 USB Tip**: On USB-C / Apple Silicon Macs, use a **simple USB-C-to-USB-A dongle** rather than a multi-port USB-C dock/hub if S5L8900 fails to enumerate in DFU.
   - *Optional fallback*: Windows **iREB** (`iPod touch 1G` mode) still works if preferred.
4. **Verify Built Artifacts & Custom IPSW**:
   - To build everything from scratch, run `./build_all.sh` (see [`ipsw/README.md`](ipsw/README.md) for the three required Apple IPSWs).
   - If the firmware components are already built and you only want to assemble/verify `out/WTF.s5l8900xall.pwned.dfu` and the `idevicerestore` custom IPSW directory:
     ```zsh
     .venv/bin/python scripts/build_n45_ipsw.py
     .venv/bin/python scripts/verify_n45.py
     ```
   - Confirm `out/` contains:
     - `out/WTF.s5l8900xall.pwned.dfu` (native macOS Pwnage 2.0 payload)
     - `out/iBSS.n45ap.4.1.dfu`, `out/iBSS.n45ap.stock.dfu`, `out/iBEC.n45ap.4.1.dfu`
     - `out/DeviceTree.n45ap.4.1.img3`, `out/kernelcache.n45ap.4.1.img3`, `out/ramdisk.n45ap.4.1.img3`
     - `out/custom_ipsw_4.1_n45ap/` (with `Restore.plist` and `BuildManifest.plist`)
   - Optional offline dry-run (no USB access):
     ```zsh
     ./scripts/tethered_boot.sh --pwn --dry-run
     ./scripts/tethered_boot.sh --dry-run
     ./scripts/flash_4.1_rootfs.sh --ecid 0x00000123456789ab --dry-run
     ```

---

## Step 1: Enter Pwned DFU Directly on macOS from WTF Mode (`0x1222`) & Get ECID

1. **Start `--pwn` FIRST** (so macOS Finder agents are suspended before you press buttons to enter WTF Mode):
   ```zsh
   ./scripts/tethered_boot.sh --pwn
   ```
2. Follow the prompt to put your USB-connected iPod touch 1G into **WTF Mode (`0x1222`)**:
   - Hold `Power (Top) + Home` for ~10s until the screen goes black (+2s).
   - Release `Power (Top)` and keep holding `Home` for ~10s until `Detected WTF Mode (0x1222)` appears.
3. The script automatically sends `out/WTF.s5l8900xall.pwned.dfu` (Pwnage 2.0), waits for **Pwned DFU (`0x1227`)**, verifies **`SRTG: iBoot-636.66.3x`** and **`CPID: 0x8900 / BDID: 0x02 (n45ap)`**, and prints your **`Detected ECID: 0x...`** (save it for Step 3).
4. (Optional) Verify patched `iBSS.n45ap.4.1.dfu` enters Recovery Mode:
   ```zsh
   ./scripts/tethered_boot.sh --check
   ```
   - Note: If your device is already in `WTF Mode (0x1222)`, running `--check`, `--ramdisk`, or `./scripts/tethered_boot.sh` directly will also auto-pwn via Pwnage 2.0.

---

## Step 2: Boot the 4.1 Restore Ramdisk & Verify USB Enumeration (`PID=0x1291`)

With the device in Pwned DFU (or already at Pwned Recovery from Step 1 `--check`):

```zsh
./scripts/tethered_boot.sh --ramdisk
```

What happens:
1. Sends `iBSS.n45ap.4.1.dfu` -> `iBEC.n45ap.4.1.dfu` -> hybrid `DeviceTree.n45ap.4.1.img3` -> patched `ramdisk.n45ap.4.1.img3` (`iPod1,1 / 0x1291 / standardMuxOnly` + patched `asr`) -> `kernelcache.n45ap.4.1.img3`.
2. Verbose kernel logs scroll on screen until `restored_external` starts.
3. Polls macOS `ioreg IOUSB` for up to 30 seconds waiting for **`PID=0x1291` (`iPod touch 1G Normal/Restore Mode`)**.

If `PID=0x1291` does not appear within 30 seconds:
- Unplug and re-plug the 30-pin USB cable **once** (leaving the Ramdisk running), then check:
  ```zsh
  ./scripts/tethered_boot.sh --usb-check
  ```
- If still absent, reboot into Pwned DFU and inspect USB/PMU kernel logs on screen:
  ```zsh
  ./scripts/tethered_boot.sh --ramdisk --usb-debug
  ```

---

## Step 3: Flash the Custom iOS 4.1 RootFS to NAND

Once `--usb-check` confirms **`PID=0x1291`**, flash the custom RootFS using your ECID from Step 1:

```zsh
./scripts/flash_4.1_rootfs.sh --ecid 0x<YOUR_ECID>
```

Safety checks automatically enforced by `flash_4.1_rootfs.sh`:
- Confirms `out/offline-verification.json` passed.
- Runs `idevicerestore --ipsw-info` to verify `out/custom_ipsw_4.1_n45ap/` strictly targets `iPod1,1 / N45AP / ChipID 8900 / BoardID 02 / iOS 4.1 (8B117)`.
- Scans `out/custom_ipsw_4.1_n45ap/` and aborts if any `.bbfw` file exists.
- Verifies `PID=0x1291` is present on macOS IOUSB before invoking restore.
- Runs `tools/macos/idevicerestore -i <ECID> -e -c -x -R -d -d -d -y out/custom_ipsw_4.1_n45ap/`:
  - `-x`: excludes NOR and baseband updates;
  - `-c`: custom firmware mode;
  - `-e`: erase restore (`MinimumSystemPartition=800 MiB`, 8/16/32 GB padding);
  - `-R`: restores directly from Restore Mode Ramdisk.
- Saves the full debug restore transcript to `work/flash_n45_<timestamp>.log`.

### Troubleshooting USB Handle Conflicts on macOS
If `idevicerestore` cannot connect to the Restore Ramdisk via system `/var/run/usbmuxd`:
1. Try `idevicerestore`'s native exclusive USB mode first:
   ```zsh
   ./scripts/flash_4.1_rootfs.sh --ecid 0x<YOUR_ECID> --exclusive-usb
   ```
2. Or probe USB claiming with bundled private `usbmuxd`:
   ```zsh
   ./scripts/flash_4.1_rootfs.sh --probe-only
   ```
3. If system `com.apple.usbmuxd` or `com.apple.deviceinterfaced` holds exclusive access, temporarily unload them (requires `sudo`; automatically restored on exit):
   ```zsh
   ./scripts/flash_4.1_rootfs.sh --ecid 0x<YOUR_ECID> --stop-system-usbmuxd
   ```

When flashing finishes, the device reboots automatically. Because stock 3.1.3 NOR is untouched, proceed to Step 4 to tethered-boot iOS 4.1.

---

## Step 4: Tethered Boot into iOS 4.1 (`8B117`)

1. Re-enter **Pwned DFU** directly on macOS via Pwnage 2.0:
   ```zsh
   ./scripts/tethered_boot.sh --pwn
   ```
2. Tethered-boot iOS 4.1:
   ```zsh
   ./scripts/tethered_boot.sh
   ```
3. Observe verbose kernel boot logs on screen as iOS 4.1 (`8B117`) boots from NAND.
4. Check USB status and capture live syslog from macOS:
   ```zsh
   ./scripts/tethered_boot.sh --usb-check
   ./tools/macos/ideviceinfo
   ./tools/macos/idevicesyslog > n45_4.1_syslog.txt
   ```
   - *Reminder*: After any full power-off or reboot, hold `Power + Home` (~10s), re-enter Pwned DFU, and run `./scripts/tethered_boot.sh`. Your NAND `/private/var` data stays intact.
   - To test an alternate/diagnostic kernelcache without reflashing NAND:
     ```zsh
     ./scripts/tethered_boot.sh --kc /path/to/custom_kernelcache.img3
     ```

---

## Returning to Stock iOS 3.1.3

NOR was never modified:
1. Enter standard DFU or Recovery Mode (`Power + Home` ~10s).
2. Restore unmodified `ipsw/iPod1,1_3.1.3_7E18_Restore.ipsw` via Finder / iTunes or:
   ```zsh
   ./tools/macos/idevicerestore -e ipsw/iPod1,1_3.1.3_7E18_Restore.ipsw
   ```

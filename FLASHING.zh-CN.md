[English](README.md) | [简体中文](README.zh-CN.md) | [Flashing Guide (EN)](FLASHING.md) | [刷入教程 (简体中文)](FLASHING.zh-CN.md)

# iPod touch 1G（`iPod1,1` / `N45AP`）刷入与引导教程（简体中文）

本文将指导如何将已构建的真正 iOS 4.1（`8B117`）RootFS 刷入 **iPod touch 1G（`iPod1,1` / `N45AP`，S5L8900，`BDID=0x02`）** 的 NAND 闪存，并完成不完美引导（Tethered Boot）。

> **操作前必读**：
> - **实验性警告**：本移植处于实验阶段（离线构建与校验已全部通过，实机硬件兼容性仍需按下列步骤实测），刷机产生的一切后果均由操作者本人负责。
> - **数据会被抹除**：刷入前请先备份原 iPod touch 1G（3.1.3）数据；刷入过程使用擦除恢复（`-e`），会重新分区并清空 NAND 全部原有数据（系统分区 `MinimumSystemPartition = 800 MiB`，兼容 8 GB / 16 GB / 32 GB 机型）。
> - **绝不触碰 NOR**：刷机脚本强制传参 `-e -c -x -R`（`-x` 严格排除 NOR 与基带刷写），并强制校验零 `.bbfw` 文件；同时 `custom_ipsw_4.1_n45ap` 内的 `LLB`/`iBoot` 也保留原厂 3.1.3 签名版本作为纵深防护。板载 3.1.3 NOR 引导链保持原样，可随时刷回官方 3.1.3。
> - **不完美引导（Tethered Boot）**：每次完全关机、重启或休眠卡死后，设备都会回到原厂 3.1.3 引导链（无法直接冷启 4.1），需要再次进入 Pwned DFU 后在 Mac 上执行 `./scripts/tethered_boot.sh` 进入 iOS 4.1。
> - **首次实机排错建议**：由于 iPod touch 1G 尚未完成全部硬件实机验证（如 WM8758 音频路由、DeepSleep、Wi-Fi 重连、RAM keybag 跨重启行为），建议先在第二步用 `--ramdisk` 验证内核首启与 USB 枚举，并在刷入后保留 `work/flash_n45_*.log` 与 `idevicesyslog` 日志。

---

## 推荐方式：交互式刷机工具箱 `./flash_n45.sh`（全程屏蔽 Finder）

参考 **Legacy-iOS-Kit** 的交互式设计，直接运行仓库根目录的 `./flash_n45.sh` 即可在**同一个持续会话中完成全部刷机与引导步骤**：
- 启动后立刻挂起 macOS 访达设备进程（`AMPDevicesAgent` / `AMPDeviceDiscoveryAgent` / `MobileDeviceUpdater`），**整个刷机与引导过程不中断、不提前唤醒访达**，仅在你按 `0` 退出工具箱时自动恢复（如需退出后仍保持屏蔽，可加 `--no-finder`，之后用 `./flash_n45.sh --resume-finder` 恢复）。
- 顶部实时显示设备状态，进入 Pwned DFU 后**自动捕获并记住 ECID**，后续步骤无需手动复制粘贴。

```zsh
./flash_n45.sh
```

菜单功能一览：
- **`[1]` 一键完整刷入 iOS 4.1（全流程向导）**：`WTF (0x1222) -> Pwnage 2.0 -> 4.1 Ramdisk (PID=0x1291) -> 刷写 RootFS (-e -c -x -R) -> 重进 WTF -> 不完美引导进 iOS 4.1` 一气呵成。
- **`[2]` 不完美引导进入已刷好的 iOS 4.1**：每次重启/关机后一键 `WTF Pwn + NAND 开机引导`。
- **`[3]` / `[4]` / `[5]`**：分步执行 Pwned DFU、引导 Ramdisk、刷写 RootFS（刷机失败可当场切换 `--exclusive-usb` / `--stop-system-usbmuxd` 重试而不唤醒访达）。
- **`[6]` 诊断与日志**：内置 `--check`、`--diag`、`--usb-check`、`--probe-only`、`ideviceinfo`、`idevicesyslog` 实时日志保存。
- **`[7]` 恢复官方原厂 iOS 3.1.3**。

> 以下分步命令文档保留供单步调试或脚本自动化参考。

---

## 准备工作

1. **操作与构建主机**：macOS（`tools/macos/*` 为 `x86_64` + `arm64` 通用二进制），安装 `Python 3.11+` 与 Xcode Command Line Tools（`xcode-select --install`）。
2. **解除隔离标记**（如从压缩包解压）：
   ```zsh
   xattr -dr com.apple.quarantine .
   ```
3. **无需 Windows / iREB（原生 macOS Pwnage 2.0）**：本工程已参考 **Legacy-iOS-Kit** 的 `device_s5l8900xall()` 实现，直接在构建阶段生成 `out/WTF.s5l8900xall.pwned.dfu`（Pwnage 2.0，`SRTG: iBoot-636.66.3x`），并在 `./scripts/tethered_boot.sh --pwn` 中临时挂起 macOS 访达设备守护进程（`AMPDevicesAgent` / `AMPDeviceDiscoveryAgent` / `MobileDeviceUpdater`，脚本退出时自动恢复），防止 macOS 自动抢占 **WTF Mode（`0x1222`）**。
   - **USB 连接提示（S5L8900 专有）**：在 Apple Silicon 或 USB-C Mac 上，若 S5L8900 在 WTF/DFU 阶段无法枚举，请使用**简单的单口 USB-C 转 USB-A 转接头**，不要通过复杂的多口 USB-C 扩展坞。
   - *备选方案*：如仍希望在 Windows 下操作，也可以使用 **iREB**（务必选择 `iPod touch 1G`）。
4. **确认构建产物与定制 IPSW 已就绪**：
   - 如需从头重建，执行 `./build_all.sh`（所需三份官方 IPSW 校验见 [`ipsw/README.md`](ipsw/README.md)）。
   - 如已完成固件构建、仅需生成或重新打包 `out/WTF.s5l8900xall.pwned.dfu` 与 `idevicerestore` 定制刷机包目录，可执行：
     ```zsh
     .venv/bin/python scripts/build_n45_ipsw.py
     .venv/bin/python scripts/verify_n45.py
     ```
   - 确认 `out/` 中已存在：
     - `out/WTF.s5l8900xall.pwned.dfu`（macOS 原生 Pwnage 2.0 载荷）
     - `out/iBSS.n45ap.4.1.dfu`、`out/iBSS.n45ap.stock.dfu`、`out/iBEC.n45ap.4.1.dfu`
     - `out/DeviceTree.n45ap.4.1.img3`、`out/kernelcache.n45ap.4.1.img3`、`out/ramdisk.n45ap.4.1.img3`
     - `out/custom_ipsw_4.1_n45ap/`（含 `Restore.plist` 与 `BuildManifest.plist`）
   - 可离线演练确认脚本与刷机包校验通过（不访问 USB）：
     ```zsh
     ./scripts/tethered_boot.sh --pwn --dry-run
     ./scripts/tethered_boot.sh --dry-run
     ./scripts/flash_4.1_rootfs.sh --ecid 0x00000123456789ab --dry-run
     ```

---

## 第一步：在 macOS 上直接从 WTF Mode（`0x1222`）进入 Pwned DFU 并获取 ECID

1. **先在 Mac 上运行 `--pwn`（务必先跑命令，再按机身按键进入 WTF/DFU，确保访达已挂起不会抢占 `0x1222`）**：
   ```zsh
   ./scripts/tethered_boot.sh --pwn
   ```
2. 按终端提示将已连接 USB 的 iPod touch 1G 置入 **WTF Mode（`0x1222`）**：
   - 同时长按 `顶部电源键 + Home 键` 约 10 秒直至黑屏（黑屏后再多按约 2 秒）；
   - 松开 `顶部电源键`，继续按住 `Home 键` 约 10 秒，直到终端提示 `Detected WTF Mode (0x1222)`。
3. 脚本会自动发送 `out/WTF.s5l8900xall.pwned.dfu`（Pwnage 2.0），等待设备重新枚举进入 **Pwned DFU（`0x1227`）**，校验 **`SRTG: iBoot-636.66.3x`** 及 **`CPID: 0x8900 / BDID: 0x02 (n45ap)`**，并输出 **`Detected ECID: 0x...`**（记下它，第三步刷机需要传入 `--ecid 0x...`）。
4. （可选）运行预检确认修补后的 `iBSS.n45ap.4.1.dfu` 正常引导进 Recovery Mode：
   ```zsh
   ./scripts/tethered_boot.sh --check
   ```
   - 正常输出应包含：`[OK] Pwnage 2.0 Pwned DFU confirmed (SRTG: iBoot-636.66.3x).` 与 `[OK] Pwned DFU check PASSED: patched N45AP iBSS booted into Recovery Mode.`。
   - 若提示 `SRTG` 不是 `iBoot-636.66.3x`（说明之前被访达抢先送进了普通 DFU），直接重新运行 `./scripts/tethered_boot.sh --pwn` 并在访达挂起状态下长按 `电源键 + Home 键` 10 秒重进 WTF Mode 即可；也可运行 `./scripts/tethered_boot.sh --diag` 诊断。
   - *说明*：若设备已处于 `WTF Mode (0x1222)`，直接运行 `--check`、`--ramdisk` 或 `./scripts/tethered_boot.sh` 也会自动触发 Pwnage 2.0 过渡到 Pwned DFU。

---

## 第二步：内存引导 4.1 恢复 Ramdisk 并验证 USB 枚举（`PID=0x1291`）

当设备处于 Pwned DFU（或刚完成第一步 `--check` 停留在 Pwned Recovery）时执行：

```zsh
./scripts/tethered_boot.sh --ramdisk
```

脚本会自动执行：
1. 依次发送 `iBSS.n45ap.4.1.dfu` -> `iBEC.n45ap.4.1.dfu` -> 混合 `DeviceTree.n45ap.4.1.img3` -> 已修补的 `ramdisk.n45ap.4.1.img3`（原生 `iPod1,1 / 0x1291 / standardMuxOnly` 且绕过 `asr` 签名校验）-> `kernelcache.n45ap.4.1.img3`。
2. 屏幕滚动输出详细内核启动日志后进入 4.1 恢复环境（`restored_external`）。
3. 自动轮询 macOS `ioreg IOUSB` 最多 30 秒，等待 **`PID=0x1291`（`iPod touch 1G Normal/Restore Mode`）** 枚举出现。

若 30 秒内未出现 `PID=0x1291`：
- **在 iPod touch 1G 保持运行 Ramdisk 的状态下拔插一次 30-pin 数据线**，随后检查枚举状态：
  ```zsh
  ./scripts/tethered_boot.sh --usb-check
  ```
- 若仍未枚举，可在重启重进 Pwned DFU 后附加 `--usb-debug` 查看屏幕上的 PMU/USB 内核调试日志：
  ```zsh
  ./scripts/tethered_boot.sh --ramdisk --usb-debug
  ```

---

## 第三步：安全擦写刷入定制 iOS 4.1 RootFS 到 NAND

当 `--usb-check` 确认看到 **`PID=0x1291`** 后，使用第一步查到的设备 ECID 执行刷机：

```zsh
./scripts/flash_4.1_rootfs.sh --ecid 0x<你的ECID>
```

脚本内置的安全机制会自动生效：
- 校验 `out/offline-verification.json` 离线验证通过。
- 通过 `idevicerestore --ipsw-info` 校验 `out/custom_ipsw_4.1_n45ap/` 身份严格匹配 `iPod1,1 / N45AP / ChipID 8900 / BoardID 02 / iOS 4.1 (8B117)`。
- 校验 `out/custom_ipsw_4.1_n45ap/` 中严格不存在任何 `.bbfw` 文件。
- 预检 macOS IOUSB 已出现 `PID=0x1291`（避免误在非恢复态调用）。
- 调用 `tools/macos/idevicerestore -i <ECID> -e -c -x -R -d -d -d -y out/custom_ipsw_4.1_n45ap/`：
  - `-x`：严格排除 NOR 与 Baseband 刷写；
  - `-c`：定制固件模式；
  - `-e`：擦除重分区并刷写 NAND（`MinimumSystemPartition=800 MiB`，兼容 8/16/32 GB）；
  - `-R`：直接从已引导的 Restore Mode Ramdisk 开始恢复。
- 完整刷机调试日志自动保存至 `work/flash_n45_<时间戳>.log`。

### 如遇 macOS 系统 USB 句柄占用冲突
如果系统自带的 `/var/run/usbmuxd` 或 `deviceinterfaced` 导致 `idevicerestore` 无法连接 Restore Ramdisk：
1. 先尝试 `idevicerestore` 内置的独占 USB 模式：
   ```zsh
   ./scripts/flash_4.1_rootfs.sh --ecid 0x<你的ECID> --exclusive-usb
   ```
2. 若仍失败，可用自带私有 `usbmuxd` 探测日志：
   ```zsh
   ./scripts/flash_4.1_rootfs.sh --probe-only
   ```
3. 若日志显示被系统 `com.apple.usbmuxd` 或 `com.apple.deviceinterfaced` 独占，可加 `--stop-system-usbmuxd`（需输入 `sudo` 密码，脚本退出时会自动恢复系统守护进程）：
   ```zsh
   ./scripts/flash_4.1_rootfs.sh --ecid 0x<你的ECID> --stop-system-usbmuxd
   ```

刷入完成后设备会自动重启。因为 NOR 仍保留原厂 3.1.3 引导链，设备不会直接冷启进入 4.1，请继续执行第四步。

---

## 第四步：不完美引导进入 iOS 4.1（`8B117`）

1. 在 Mac 上再次通过原生 Pwnage 2.0 进入 **Pwned DFU**：
   ```zsh
   ./scripts/tethered_boot.sh --pwn
   ```
   （按提示将 iPod touch 1G 置入 WTF Mode `0x1222`，等待自动进入 `SRTG: iBoot-636.66.3x` Pwned DFU。）
2. 执行不完美引导：
   ```zsh
   ./scripts/tethered_boot.sh
   ```
3. 屏幕将滚动详细内核启动日志，随后进入 iOS 4.1（`8B117`）系统。
4. 在 Mac 上验证 USB 连接并抓取设备信息与实时系统日志（便于排查音频、触控、Wi-Fi、休眠等实机状态）：
   ```zsh
   ./scripts/tethered_boot.sh --usb-check
   ./tools/macos/ideviceinfo
   ./tools/macos/idevicesyslog > n45_4.1_syslog.txt
   ```
   - *提示*：每次完全关机、重启或睡死后，长按 `电源键 + Home 键` 约 10 秒重启并再次进入 Pwned DFU，重新执行 `./scripts/tethered_boot.sh` 即可回到 iOS 4.1，NAND 中 `/private/var` 的用户数据会保留。
   - 如需加载自定义/诊断内核测试（无需重刷 NAND），可使用 `--kc` 参数：
     ```zsh
     ./scripts/tethered_boot.sh --kc /path/to/custom_kernelcache.img3
     ```

---

## 恢复官方原厂 iOS 3.1.3

整个过程未修改过 NOR：
1. 将 iPod touch 1G 置入标准 DFU 或 Recovery 模式（长按 `电源键 + Home 键` 约 10 秒）。
2. 使用未修改的官方 `ipsw/iPod1,1_3.1.3_7E18_Restore.ipsw`（校验见 [`ipsw/README.md`](ipsw/README.md)），通过 Finder / iTunes 或：
   ```zsh
   ./tools/macos/idevicerestore -e ipsw/iPod1,1_3.1.3_7E18_Restore.ipsw
   ```
   即可完全恢复原厂 iOS 3.1.3。

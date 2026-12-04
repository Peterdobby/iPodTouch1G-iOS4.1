[English](README.md) | [简体中文](README.zh-CN.md) | [Flashing Guide (EN)](FLASHING.md) | [刷入教程 (简体中文)](FLASHING.zh-CN.md)

# 刷入与引导教程（简体中文）

本文将指导如何完整构建、将定制 iOS 4.1（`8B117`）RootFS 刷入 **iPhone 2G（`iPhone1,1` / `M68AP`）** 的 NAND 闪存，并完成引导进入桌面。

> **操作前必读**：
> - **本教程具有实验性质，如果你的设备因为刷机产生任何后果均由操作者本人负责**
> - **刷入需要预先运行在已激活的3.1.3系统，且过程会抹除 iPhone 2G 上的全部原有数据**（仅保留 3.1.3 NOR 与基带）。
> - **绝不触碰基带与 NOR**：脚本使用 `-e -c -x -R` 参数且强制检查零 `.bbfw` 文件，板载 3.1.3 NOR 引导链与 2G 基带保持原样。
> - **不完美引导（Tethered Boot）**：每次手机完全关机、重启或睡死后，都会回到原厂 3.1.3 的恢复/DFU 模式，需要再次进入特殊 DFU 后在 Mac 上执行 `./scripts/tethered_boot.sh` 进入 4.1。
> - **实机使用已知注意事项**：
>   - **电脑同步（Sync）**：同步时可能异常弹出密码输入框，点击 **取消** 即可继续同步。
>   - **Wi-Fi**：已连接过的网络第二次自动/手动重连会失败，点击 **忽略此网络（Forget）** 后重新输入密码即可恢复连接。
>   - **DeepSleep 睡死**：尽量避免长时间息屏进入深睡（目前进入 DeepSleep 会卡死，需同时长按 `电源键 + Home 键` 约 10 秒强制重启）。

---

## 准备工作

1. **操作与构建主机**：macOS（已实测 `macOS 15.8.3` `x86_64`；`tools/macos/*` 为 `x86_64` + `arm64` 通用二进制），安装 `Python 3.11+`、Xcode Command Line Tools（`xcode-select --install`）以及 `pycryptodome`（`pip3 install -r requirements.txt`）。
2. **解压与解除隔离**：下载解压 Release 压缩包（`iPhone2G-iOS4.1-h5sandbox-release.zip`，**不含任何苹果原厂或修改后的固件**）或克隆本仓库，移除 macOS Gatekeeper 隔离标记并进入目录：
   ```zsh
   unzip iPhone2G-iOS4.1-h5sandbox-release.zip
   xattr -dr com.apple.quarantine iPhone2G-iOS4.1
   cd iPhone2G-iOS4.1
   ```
3. **DFU 引导准备工具**：Windows 上的 **iREB**（选择 **iPhone 2G** 入口），用于让 S5L8900 iPhone 2G 进入可接收定制 IMG3 的 DFU 状态。该步骤不建议在 macOS 虚拟机操作，因为 iREB 必须让设备处于 WTF Mode 才能工作，而 macOS 的访达很容易会接管并使设备提前进入普通 DFU 导致失败。同理，避免 Windows 上的 iTunes 自动弹出与设备通信，如果发生，请确保关闭所有相关进程后重新进入 WTF/DFU。
4. **苹果官方 IPSW**：将以下两份未修改原厂固件放入 `ipsw/` 目录（校验值见 [`ipsw/README.md`](ipsw/README.md)）：
   - `ipsw/iPhone1,1_3.1.3_7E18_Restore.ipsw`
   - `ipsw/iPhone1,2_4.1_8B117_Restore.ipsw`
5. **本地运行完整构建**：
   ```zsh
   ./build_all.sh
   ```
   构建成功后，`out/` 目录下会生成 `iBSS.m68ap.pwned.dfu`、`iBSS.m68ap.stock.dfu`、`iBEC.m68ap.4.1.dfu`、`DeviceTree.m68ap.4.1.img3`、`kernelcache.m68ap.4.1.img3`、`ramdisk_4.1_restore.img3` 及定制刷机包目录 `out/custom_ipsw_4.1_m68ap/`。

---

## 第一步：进入支持无签名 IMG3 的 DFU 状态并校验

1. 在 Windows 下（确保关闭 iTunes 避免抢占设备）让处于 **WTF Mode（`0x1222`）** / DFU 状态的 iPhone 2G 通过 **iREB（选 iPhone 2G）** 进入 **Pwned DFU**。
2. 将手机接入 Mac 的 USB 接口，运行预检脚本确认状态并获取设备 ECID：
   ```zsh
   ./scripts/tethered_boot.sh --check
   ```
   - 在输出 `=== Device Info ===` 中记下你的 **ECID**（例如 `ECID: 0x00000123456789ab`），第三步刷机需要传入 `--ecid 0x...`。
   - 正常输出应为：`[OK] Pwned DFU check PASSED: patched iBSS booted into Recovery Mode.`。
   - 若提示仍在校验 IMG3 签名（或运行 `./scripts/tethered_boot.sh --diag` 确认），请长按 `电源 + Home` 10 秒重启并重新进 WTF/DFU 后再跑一次 iREB。

---

## 第二步：内存引导 4.1 恢复 Ramdisk 并验证 USB 枚举

设备处于特殊 DFU（或刚跑完第一步 `--check` 处于定制 Recovery）时执行：

```zsh
./scripts/tethered_boot.sh --ramdisk
```

脚本会自动执行：
1. 依次发送 `iBSS` -> `iBEC` -> 混合 `DeviceTree.m68ap.4.1.img3` -> 已修补的 `ramdisk_4.1_restore.img3`（已设为 `standardMuxOnly` 且绕过 `asr` 签名）-> `kernelcache.m68ap.4.1.img3`。
2. 手机屏幕滚动输出内核日志后进入 4.1 恢复环境（`restored_external`）。
3. 自动轮询 macOS `ioreg IOUSB` 最多 30 秒，等待 **`PID=0x1290`（`iPhone 2G Normal/Restore Mode`）** 枚举出现。

若 30 秒内未出现 `PID=0x1290`：
- **在手机保持运行 Ramdisk 的状态下拔插一次 30-pin 数据线**，随后检查枚举状态：
  ```zsh
  ./scripts/tethered_boot.sh --usb-check
  ```

---

## 第三步：安全擦写刷入定制 iOS 4.1 RootFS 到 NAND

当 `--usb-check` 确认看到 `PID=0x1290` 后，使用第一步查到的设备 ECID 执行刷机：

```zsh
./scripts/flash_4.1_rootfs.sh --ecid 0x<你的ECID>
```

脚本内置的安全机制会自动生效：
- 检查 `out/custom_ipsw_4.1_m68ap/` 中严格不存在任何 `.bbfw` 基带文件，一旦发现立即中止。
- 使用 `tools/macos/idevicerestore -i <ECID> -e -c -x -R -d -d -d -y out/custom_ipsw_4.1_m68ap/`：
  - `-x`：严格排除 NOR 与 Baseband 刷写；
  - `-c`：定制固件模式；
  - `-e`：擦除重刷 NAND 系统与数据分区。

### 如遇 macOS 系统 USB 句柄占用冲突
如果系统自带的 `/var/run/usbmuxd` 无法将连接转交 `idevicerestore`：
1. 可先用自带私有 `usbmuxd` 探测日志：
   ```zsh
   ./scripts/flash_4.1_rootfs.sh --probe-only
   ```
2. 若日志显示被系统 `com.apple.usbmuxd` 或 `com.apple.deviceinterfaced` 独占，可加 `--stop-system-usbmuxd` 参数（需输入 `sudo` 密码，脚本退出时会自动恢复系统守护进程）：
   ```zsh
   ./scripts/flash_4.1_rootfs.sh --ecid 0x<你的ECID> --stop-system-usbmuxd
   ```

刷入完成后手机会自动重启。因为 NOR 仍保留 3.1.3 原厂引导链，此时请继续看第四步。

---

## 第四步：引导进入 iOS 4.1 桌面（`h5sandbox`）

1. 让 iPhone 2G 再次进入 Pwned DFU 状态（WTF Mode -> Windows 下 **iREB** `iPhone 2G`）。
2. 连上 Mac 运行：
   ```zsh
   ./scripts/tethered_boot.sh
   ```
3. 屏幕将滚动详细内核启动日志，随后进入 SpringBoard 桌面（iOS 4.1 `8B117`）。
4. 可在 Mac 上验证设备连接并抓取实时系统日志（`syslog`）：
   ```zsh
   ./scripts/tethered_boot.sh --usb-check
   ./tools/macos/ideviceinfo
   ./tools/macos/idevicesyslog > m68_4.1_syslog.txt
   ```
   - *提示*：每次手机重启或睡死后，只要再次进特殊 DFU 并执行 `./scripts/tethered_boot.sh` 即可重新回到桌面，NAND 中 `/private/var` 的应用与用户数据会完整保留。

---

## 诊断用内核（可选 / 面向开发者）

如果构建时加入了 `--diag-variants`（`./build_all.sh --diag-variants`），可在 `out/diag/` 下获得用于排错的多种二分内核缓存，并通过 `--kc` 无损直接加载测试，无需重刷 NAND：

```zsh
# 例如：解锁全局屏幕持续内核日志 + cdevsw/H5 IOLog 跟踪
./scripts/tethered_boot.sh --kc out/diag/kernelcache.m68ap.4.1.h5_screenlog.img3

# 例如：关闭 MuxIOH5Adapter 与 Sandbox H5 补丁
./scripts/tethered_boot.sh --kc out/diag/kernelcache.m68ap.4.1.noh5.img3
```

---

## 恢复官方原厂 iOS 3.1.3

整个过程未修改过 NOR 与 2G 基带：
1. 将手机置入标准 DFU 或 Recovery 模式（长按 `电源 + Home` 约 10 秒）。
2. 将原厂 `iPhone1,1_3.1.3_7E18_Restore.ipsw` 放入 `ipsw/` 目录（校验值见 [`ipsw/README.md`](ipsw/README.md)），直接通过 Finder / iTunes 或 `./tools/macos/idevicerestore -e ipsw/iPhone1,1_3.1.3_7E18_Restore.ipsw` 刷回原厂 iOS 3.1.3 即可完全复原。

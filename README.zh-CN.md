[English](README.md) | [简体中文](README.zh-CN.md) | [Flashing Guide (EN)](FLASHING.md) | [刷入教程 (简体中文)](FLASHING.zh-CN.md)

# iPod touch 1G（`N45AP`）— 真正 iOS 4.1（`8B117`）移植（完美越狱独立启动 + 预越狱）

目标：**`iPod1,1` / `N45AP` / `S5L8900` / `BDID=0x02`**

本项目为初代 **iPod touch 1G（`iPod1,1` / `N45AP`）** 从官方原厂 IPSW 构建并刷入真正的 **iOS 4.1（`8B117`）**，支持 **原生 NOR 完美冷启动（Untethered Cold Boot）** 与 **可选预越狱（Cydia、APT、dpkg、MobileSubstrate、OpenSSH）**，提供纯 macOS 一站式交互工具（`./flash_n45.sh`，一启动即自动屏蔽 Finder，退出自动恢复）。

> **当前状态（已真机完整验证）**：
> - **已在真实 iPod touch 1G（`iPod1,1` / `N45AP`）上实测通过完美独立冷启动（Untethered）+ 预越狱（Jailbreak）**：
>   - 关机断电后无需连电脑即可原生冷启动进入 iOS 4.1（`8B117`）主界面（`BootROM -> 去签名 LLB -> GPT 补丁 iBoot -> 混合 DeviceTree -> NAND HFSX kernelcache -> iOS 4.1 SpringBoard`）。
>   - **预越狱版（`--jailbreak`）** 集成 ARMv6 兼容的 Cydia、APT、dpkg、MobileSubstrate、可写 `fstab` 与 OpenSSH，并将 4.1 Restore Ramdisk 的系统分区扩容至 `1024 MiB`。
>   - 完整保留**不碰 NOR 的不完美引导模式（Tethered `-x`）**与 **OpeniBoot N45AP** 备选方案；S5L8900 BootROM 不可篡改，随时可长按 Power+Home 10s 进 DFU 刷回官方 3.1.3。
> - **核心技术突破**：3.1.3 原厂 `iBoot-636.66.33` 仅支持 MBR（`0x1BE`），而 iOS 4.1 将 NAND 格式化为 GPT（`IOGUIDPartitionScheme`）。我们在 `iBoot` 末尾空闲区 `0x18025b00` 注入了 885 字节纯 Thumb-1 GPT/MBR 分区解析钩子（NOR 总计 `641,396 B`，比原厂还少 `4,464 B`，距 `0xFC000` NVRAM 余量约 `309 KiB`），并结合 Restore Ramdisk 内核的 5 处 `AppleImage3NORAccess` 补丁实现原生 NOR 写入。

## 快速开始（macOS）

```zsh
# 启动交互式工具箱（启动即挂起 Finder 设备进程防抢占，退出自动恢复）
./flash_n45.sh
```

主界面精简为 3 个入口：
1. **`[1] Build Custom iOS 4.1 Firmware`（制作自制固件）**：
   - 自动从苹果官方 CDN 下载并校验 `iPhone1,2_4.1_8B117_Restore.ipsw` 与 `iPod2,1_4.1_8B117_Restore.ipsw`；
   - 引导手动放入（或直接拖入终端路径）`iPod1,1_3.1.3_7E18_Restore.ipsw`；
   - 询问是否集成越狱 **`Include Jailbreak ...? [Y/n]`**（默认 **`Y`**）；
   - 自动构建自制固件、完美启动 NOR 引导链并跑完 17 项离线校验。
2. **`[2] Flash iOS 4.1 to iPod touch 1G`（一键刷机）**：
   - 询问是否刷入完美启动 **`Install Untethered Cold Boot ...? [Y/n]`**（默认 **`Y`**）；
   - 提示风险后直接按 **Enter** 即可开始（选 `n` 则走不碰 NOR 的 Tethered 流程）；
   - 全程引导 DFU → Pwnage 2.0 → 4.1 Restore Ramdisk → `idevicerestore` 刷写并自动冷启动。
3. **`[3] Advanced Options`（高级选项）**：
   - 包含全部独立步骤：不完美引导启动、仅进 Pwnage 2.0 DFU、仅引导 Ramdisk、仅刷 RootFS（`-x`）、完美启动 RAM 实验室（`iBoot fsboot` / OpeniBoot RAM / NOR 审计）、USB 诊断与日志、恢复官方 3.1.3、编译 OpeniBoot 备选镜像等。

## 所需官方苹果固件（放入 `ipsw/` 目录）

本仓库不包含任何苹果受版权保护的固件文件（校验值见 [`ipsw/README.md`](ipsw/README.md)）：

| 固件文件名 | 在自制固件构建中的作用 | 获取方式 |
|---|---|---|
| `ipsw/iPod1,1_3.1.3_7E18_Restore.ipsw` | N45AP 原生引导链（`LLB`/`iBSS`/`iBEC`/`iBoot`）、`WTF.s5l8900xall`（Pwnage 2.0）、基础 `DeviceTree`、触控固件、音频路由 plist 及回退原厂 3.1.3 | **需用户手动提供**（3.1.3 曾为付费更新，放入 `ipsw/` 或在 `./flash_n45.sh` → `[1]` 中直接拖入） |
| `ipsw/iPhone1,2_4.1_8B117_Restore.ipsw` | S5L8900 ARMv6 iOS 4.1（`8B117`）内核、4.1 恢复 Ramdisk（`restored_external` + `asr`）与 `BuildManifest` 模板 | `./flash_n45.sh` → `[1]` 或 `./build_all.sh` **自动从苹果官方 CDN 下载并校验 SHA-1** |
| `ipsw/iPod2,1_4.1_8B117_Restore.ipsw` | ARMv6 iPod 端 iOS 4.1（`8B117`）完整用户空间 RootFS（`launchd`、`SpringBoard`、`dyld_shared_cache_armv6` 等） | `./flash_n45.sh` → `[1]` 或 `./build_all.sh` **自动从苹果官方 CDN 下载并校验 SHA-1** |

命令行非交互构建方式：
```zsh
./build_all.sh --jailbreak --untethered
```

详细步骤、USB 排错与回退官方 3.1.3 见 **[刷入与完美越狱教程（简体中文）](FLASHING.zh-CN.md)**；详细技术说明见 **[PORTING.zh-CN.md](PORTING.zh-CN.md)**。

## 致谢（Credits）

- **特别感谢 [K39Aine](https://github.com/K39Aine) 及其 [iPhone2G-iOS4.1](https://github.com/K39Aine/iPhone2G-iOS4.1) 项目**（基线 `b1559b3`）：本移植直接建立在 K39Aine 的 S5L8900 iOS 4.1 引导链补丁、混合 DeviceTree 构建、内核 `AppleKeyStore` / 纯内存 `AppleEffaceableNOR` 补丁、恢复 Ramdisk 修补与定制 IPSW 工具链之上；完整保留上游提交历史、[LICENSE](LICENSE) 与上游说明文档（[`docs/upstream/`](docs/upstream/)）。
- **[LukeZGD / Legacy-iOS-Kit](https://github.com/LukeZGD/Legacy-iOS-Kit)**：`tools/macos/` 通用二进制工具、`iPhone1,2` iOS 4.1（`8B117`）预越狱内核/RootFS 流程与 ARMv6 Cydia/APT/MobileSubstrate/OpenSSH 包、S5L8900 Pwnage 2.0 方案及 macOS Finder 进程挂起防抢占思路。
- **[iDroid-Project / openiBoot](https://github.com/iDroid-Project/openiBoot)**：S5L8900 `iPodTouch1G`（`N45AP`）CFI NOR 布局参考与可选 chainload 备选实现。
- **planetbeing 与 `xpwn` 贡献者**：`xpwntool`、`dmg`、`hfsplus`。
- **libimobiledevice 项目组**：`irecovery`、`idevicerestore`、`idevicesyslog`、`ideviceinfo`、`usbmuxd` 及相关动态库。
- **iPhone Dev-Team**：S5L8900 Pwnage 2.0 与早期完美越狱启动链研究。
- **The iPhone Wiki & AppleDB**：公开整理 `iPod1,1` 3.1.3（`7E18`）、`iPhone1,2` 4.1（`8B117`）与 `iPod2,1` 4.1（`8B117`）固件解密密钥。

[English](README.md) | [简体中文](README.zh-CN.md) | [Flashing Guide (EN)](FLASHING.md) | [刷入教程 (简体中文)](FLASHING.zh-CN.md)

# iPod touch 1G（`N45AP`）— 真正 iOS 4.1（`8B117`）移植

目标：**`iPod1,1` / `N45AP` / `S5L8900` / `BDID=0x02`**

本项目在**不修改 NOR** 的前提下，为初代 **iPod touch 1G（`iPod1,1` / `N45AP`）** 从官方原厂 IPSW 构建并刷入真正的 **iOS 4.1（`8B117`）**，提供纯 macOS 一站式交互工具（`WTF 0x1222` -> Pwnage 2.0 -> 恢复 Ramdisk -> NAND 刷写 -> 不完美引导），无需 Windows / iREB。

> **当前状态（已真机验证启动）**：
> - **已成功在真实 iPod touch 1G（`iPod1,1` / `N45AP`）上启动真正的 iOS 4.1（`8B117`）并进入主页面（SpringBoard）**：macOS 原生 Pwnage 2.0（`WTF 0x1222 -> Pwned DFU`）、4.1 恢复 Ramdisk（`PID=0x1291`）、NAND 分区与 RootFS 刷写（`-e -c -x -R`）、`FactoryActivated` 免激活补丁与真机开机均已实测通过。
> - **目前为不完美引导（Tethered Boot）**：板载原厂 3.1.3 NOR 引导链保持原样（安全且可随时恢复官方 3.1.3），每次完全关机或重启后需通过 macOS 运行 `./flash_n45.sh`（选 `[2]`）进行不完美引导启动。
> - 各项外设功能（音频路由、Wi-Fi 重连、休眠唤醒等）仍在持续测试与完善中。

## 所需官方苹果固件（放入 `ipsw/` 目录）

本仓库不包含任何苹果受版权保护的固件文件。构建前按如下要求准备（支持软链接，校验值见 [`ipsw/README.md`](ipsw/README.md)）：

| 固件文件名 | 在自制固件构建中的作用 | 获取方式 |
|---|---|---|
| `ipsw/iPod1,1_3.1.3_7E18_Restore.ipsw` | 提供 N45AP 原生引导链（`LLB`/`iBSS`/`iBEC`/`iBoot`）、`WTF.s5l8900xall`（用于 Pwnage 2.0）、基础 `DeviceTree`、多点触控固件、原生音频路由 plist，以及回退原厂 3.1.3 | **必须由用户自行提供**（3.1.3 曾为付费更新，不在苹果公开免登录目录中） |
| `ipsw/iPhone1,2_4.1_8B117_Restore.ipsw` | 提供 S5L8900 ARMv6 iOS 4.1（`8B117`）内核缓存、4.1 恢复 Ramdisk（`restored_external` + `asr`）与 4.1 `BuildManifest` 模板 | 可提前放入 `ipsw/`；若缺失，`./build_all.sh` 会**自动从苹果官方 CDN 下载并校验 SHA-1** |
| `ipsw/iPod2,1_4.1_8B117_Restore.ipsw` | 提供完整的 ARMv6 iPod 端 iOS 4.1（`8B117`）用户空间 RootFS（`launchd`、`SpringBoard`、`dyld_shared_cache_armv6`、媒体配置等） | 可提前放入 `ipsw/`；若缺失，`./build_all.sh` 会**自动从苹果官方 CDN 下载并校验 SHA-1** |

## 快速开始（macOS）

```zsh
# 1. 从官方 IPSW 构建自制固件并执行完整离线校验
./build_all.sh

# 2. 启动英文交互式工具箱（参考 Legacy-iOS-Kit，运行期间全程屏蔽 Finder，
#    一站式完成 WTF Pwn -> Ramdisk -> 刷写 RootFS -> 不完美引导进主页面）
./flash_n45.sh
```

详细步骤、USB 排错与回退官方 3.1.3 见 **[刷入与引导教程（简体中文）](FLASHING.zh-CN.md)**；详细技术说明见 **[PORTING.zh-CN.md](PORTING.zh-CN.md)**。

## 致谢（Credits）

- **特别感谢 [K39Aine](https://github.com/K39Aine) 及其 [iPhone2G-iOS4.1](https://github.com/K39Aine/iPhone2G-iOS4.1) 项目**（基线 `b1559b3`）：本移植直接建立在 K39Aine 的 S5L8900 iOS 4.1 引导链补丁、混合 DeviceTree 构建、内核 `AppleKeyStore` / 纯内存 `AppleEffaceableNOR` 补丁、恢复 Ramdisk 修补与定制 IPSW 工具链之上；本仓库完整保留上游提交历史、[LICENSE](LICENSE) 与上游说明文档（[`docs/upstream/`](docs/upstream/)）。
- **[LukeZGD / Legacy-iOS-Kit](https://github.com/LukeZGD/Legacy-iOS-Kit)**：提供 `tools/macos/` 通用二进制工具、S5L8900 `WTF.s5l8900xall` Pwnage 2.0 方案及 macOS Finder 进程挂起防抢占思路。
- **planetbeing 与 `xpwn` 贡献者**：`xpwntool`、`dmg`、`hfsplus`。
- **libimobiledevice 项目组**：`irecovery`、`idevicerestore`、`idevicesyslog`、`ideviceinfo`、`usbmuxd` 及相关动态库。
- **iPhone Dev-Team**：S5L8900 Pwnage 2.0 漏洞与早期研究。
- **The iPhone Wiki & AppleDB**：公开整理 `iPod1,1` 3.1.3（`7E18`）、`iPhone1,2` 4.1（`8B117`）与 `iPod2,1` 4.1（`8B117`）固件解密密钥。

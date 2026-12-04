[English](README.md) | [简体中文](README.zh-CN.md) | [Flashing Guide (EN)](FLASHING.md) | [刷入教程 (简体中文)](FLASHING.zh-CN.md)

# iPhone 2G (`M68AP`) — iOS 4.1 (`8B117`) 移植项目

在初代 **iPhone 2G（`iPhone1,1` / `M68AP`，S5L8900）** 上构建并**不刷写 NOR 与基带**、以**非完美引导（Tethered Boot）**方式运行 **iPhone 3G（`iPhone1,2` / `N82AP`）iOS 4.1（`8B117`）** 的完整工具链与技术文档。

> **防止变砖保障**：
> - **无 `.bbfw` 基带固件**：构建与刷入流程严格校验并排除任何 `.bbfw` 文件（`idevicerestore -e -c -x -R`），完整保留初代 2G 原厂基带。
> - **无 NOR 擦写**：板载 NOR 保持原厂 iOS 3.1.3（`7E18`），4.1 内核的 `AppleEffaceableNOR` 已被重定向至纯内存存储，绝不读写 NOR Flash。
> - **可逆**：由于板载 NOR 与基带未被修改，随时强制重启进入 DFU/恢复模式并刷回官方 `iPhone1,1_3.1.3_7E18_Restore.ipsw` 即可恢复原厂 3.1.3 系统。
> - **电脑引导启动**：由于 NOR 中原厂 3.1.3 `LLB`/`iBoot` 仅信任原厂签名，每次冷启动均需先进入兼容的无签名引导 DFU 状态，再通过电脑执行 `./scripts/tethered_boot.sh` 引导进入 4.1。

---

## 当前功能与硬件状态（`h5sandbox` 阶段）

以下状态均已通过 `h5sandbox` 版本在 **iPhone 2G（`iPhone1,1` / `M68AP`）实机** 验证确认：

| 模块 / 功能 | 当前状态 | 实测详情与说明 |
|---|---|---|
| 实体按键 | **正常** | 电源键（Hold）、Home 键（Menu）、音量加减、静音拨片全部工作正常 |
| 多点触控 | **正常** | 保留 M68 `spi2` 触控控制器与 3.1.3 触控固件，触摸响应正常 |
| 30-pin 尾插 | **正常** | USB 复用枚举（`0x05ac:0x1290`）、充电、`idevicesyslog` 与 `ideviceinfo` 均正常 |
| 基带通信 | **正常** | `MuxIOH5Adapter` 移植 + `Sandbox.kext` H5 放行修复后：可正常读取 IMEI，SIM 就绪，并已接收到 **2G 手机信号** |
| Wi-Fi | **正常（有限制）** | `AppleMRVL868x` 可正常连接网络；**已知问题**：连接已保存网络第二次会失败，需先点击“忽略此网络（Forget）”再重新输入密码连接 |
| 蓝牙 | **正常** | 在本次 `h5sandbox` 构建中已可正常开启（`BTServer` / `BlueTool` / `AppleBasebandUserClient` 初始化通过） |
| 电池状态 | **正常** | PMU 电量百分比与充电状态正常读取（已通过 DeviceTree `/charger/pmu-measured` 修复 0% 问题） |
| 后置相机 | **正常** | 可正常取景拍照 |
| 3.5mm 耳机接口 | **正常** | 插入有线耳机音频输出正常（`hp_detect` 检测正常） |
| 锁屏密码 | **正常** | 包括 **4 位简易密码**已修复可用（通过纯内存可变 `BAG1` 区域与内存 system keybag 自动初始化实现） |
| 电脑同步（Sync） | **异常（可绕开）** | 连接同步时可能异常弹出需要输入密码的提示框，**点击“取消”即可继续正常同步** |
| 睡眠（DeepSleep） | **异常** | 设备一旦进入深睡（DeepSleep）会直接睡死，无法唤醒（需长按电源+Home 强制重启） |
| 底部扬声器（外放） | **无声** | `mediaserverd` 中 `VirtualAudio` 报错 `RoutingManager.cpp{392}: "Unable to set category."` -> `error 560227702`（`!dev`） |
| 麦克风 | **不可用** | 录音与通话麦克风无输入（同样受限于 `WM8758` 与 `WM8991` 的 `VirtualAudio` 路由不匹配） |
| 震动器 | **不可用** | M68AP 硬件不使用 N82AP 的 PWM 震动节点，需要补齐 M68 原生震动控制通路 |
| 传感器 | **不可用** | 环境光传感器（`als,tsl2561`）及距离传感器尚未适配 |

---

## 仓库目录结构

```text
iPhone2G-iOS4.1/
├── README.md                    # 英文主说明文档（默认）
├── README.zh-CN.md              # 简体中文说明文档
├── FLASHING.md                  # 英文刷入与引导教程
├── FLASHING.zh-CN.md            # 简体中文刷入与引导教程
├── LICENSE                      # MIT 协议（含 tools/macos 第三方工具许可证说明）
├── requirements.txt             # Python 依赖（pycryptodome）
├── build_all.sh                 # 一键端到端复现构建脚本
├── ipsw/
│   └── README.md                # 所需的两个官方原厂 IPSW 文件名与 SHA-256 校验值
├── scripts/
│   ├── unpack_ipsw.py           # 从原厂 IPSW 解密内核、DeviceTree、iBoot 等组件
│   ├── parse_dt.py              # 二进制 DeviceTree 解析与结构对比工具
│   ├── analyze_kernels.py       # （仅 Git 仓库）内核 Mach-O 段与 __PRELINK_INFO kext 对比工具
│   ├── vfdecrypt.py             # 纯 Python 实现 encrcdsa v2 DMG 解密器
│   ├── hfs_audit.py             # 纯 Python UDIF blkx + HFS+/HFSX 只读审计工具
│   ├── decrypt_and_audit_fs.py  # 解密 3.1.3 RootFS、4.1 RootFS 与 4.1 恢复 Ramdisk
│   ├── build_hybrid_dt.py       # 构建 M68AP 混合 4.1 DeviceTree IMG3
│   ├── patch_bootchain.py       # 修补 LLB/iBSS/iBEC/iBoot 与 4.1 内核缓存
│   ├── patch_ramdisk_usb.py     # 修补 4.1 恢复 Ramdisk USB 配置与 asr 校验
│   ├── build_custom_ipsw.py     # 定制 4.1 RootFS 并生成 out/custom_ipsw_4.1_m68ap/
│   ├── tethered_boot.sh         # 内存引导脚本（支持 --check、--diag、--ramdisk、--kc）
│   └── flash_4.1_rootfs.sh      # 安全刷写 RootFS 脚本（强制 -e -c -x -R 与零 .bbfw 校验）
└── tools/
    └── macos/                   # 随库附带的 macOS 通用架构（x86_64 + arm64）命令行工具及动态库
        ├── dmg, hfsplus, xpwntool, irecovery, idevicerestore, idevicesyslog, ideviceinfo, usbmuxd
        └── lib/
```

本仓库**不包含**任何苹果受版权保护的固件或二进制文件，也不含任何个人设备标识。全部构建产物均由你在本地提供的两份苹果原厂 IPSW 确定性生成。

---

## 本地构建环境与依赖

### 已验证的本地构建环境
- **操作系统**：`macOS 15.8.3`（Build `24H241`，`x86_64`；`tools/macos/` 内附带工具均为 **`x86_64` + `arm64` 通用二进制**）
- **Python 版本**：`Python 3.11.5`
- **Python 依赖**：`pycryptodome 3.20.0`（`pip3 install -r requirements.txt`）
- **反汇编校验工具**：Xcode Command Line Tools（`Apple LLVM version 17.0.0` `objdump`，通过 `xcode-select --install` 安装）
- **附带 macOS CLI 工具（`tools/macos/`）**：
  - 来自 `xpwn`：`xpwntool`、`dmg`、`hfsplus`（仅依赖 macOS 系统 `libz` / `libbz2` / `libSystem`）
  - 来自 `libimobiledevice`：`irecovery`、`idevicerestore`、`idevicesyslog`、`ideviceinfo`、`usbmuxd` 及全部 7 个 `@executable_path/lib/*.dylib` 依赖库（`libimobiledevice`、`libirecovery`、`libusbmuxd`、`libimobiledevice-glue`、`libplist`、`libtatsu`、`libideviceactivation`）
- **设备进入前置环境（外部工具）**：
  - Windows 上的 **iREB**（选择 **iPhone 2G** 模式），用于将 **WTF Mode** 下的初代 iPhone 2G（S5L8900）置入 **Pwned DFU** 状态。（*若在 macOS 虚拟机中运行 Windows，需确保访达不会抢先接管 WTF Mode 导致提前跳进普通 DFU；不熟悉关闭访达接管的用户不建议在虚拟机内操作。Windows 端也请确保关闭 iTunes 避免自动抢占。*）

### 一键复现构建

> **Release 压缩包说明**：GitHub Release 压缩包（`iPhone2G-iOS4.1-h5sandbox-release.zip`）仅打包构建/刷机脚本、macOS 通用 CLI 工具与文档，**不包含任何苹果原厂或修改后的固件**。下载解压（或克隆本仓库）后，将两份官方 IPSW 放入 `ipsw/` 并在本地执行 `./build_all.sh` 即可完成构建。

1. 安装依赖与 Xcode Command Line Tools：
   ```zsh
   xcode-select --install
   pip3 install -r requirements.txt
   ```
2. 将两份未修改的苹果原厂固件放入 `ipsw/` 目录（详见 [`ipsw/README.md`](ipsw/README.md)）：
   - `ipsw/iPhone1,1_3.1.3_7E18_Restore.ipsw`（`SHA-256: ae27cb853cb57ba679f576400bee71ffe689ccd55763383ec8b9c6f422874e4e`）
   - `ipsw/iPhone1,2_4.1_8B117_Restore.ipsw`（`SHA-256: c3b82ba016c633bfe3b52b6758e3c208135c32bbd33c54790c84d37d21dee3e9`）
3. 执行完整构建：
   ```zsh
   ./build_all.sh
   ```
   可选参数：`./build_all.sh --diag-variants` 会额外在 `out/diag/` 生成用于二分排错的诊断内核（如 `noh5`、`h5trace`、`h5_screenlog`）。

4. 构建完成后，请按照 **[`FLASHING.zh-CN.md`](FLASHING.zh-CN.md)** 执行刷入与引导。

---

## 技术实现细节

### 1. 引导链修补（`scripts/patch_bootchain.py`）
以原厂 3.1.3 `LLB`、`iBSS`、`iBEC`、`iBoot` 为基底：
- **原位 IMG3 与 `8900` 容器封装**：
  - `LLB`（基址 `0x22000000`）、`iBSS`（`0x22000000`）和 `iBEC`（`0x18000000`）均在原 IMG3 的 `DATA` 分区**原位覆盖（`patch_img3_in_place`）**，保留原始 `SHSH`/`CERT`/`sigCheckArea` 结构；同时借助 `WTF.m68ap.RELEASE.dfu` 的 `0x800` 头部封装明文 `fmt=4` `8900` 容器（`iBSS.m68ap.pwned.8900.dfu`、`WTF.m68ap.4.1.dfu`）。
- **核心二进制补丁**：
  - **跳过后续阶段签名校验**：将 `bl image3_validate_signature; subs r4, r0, #0`（`fff7abfd041e`）改为 `movs r4, #0; str r4, [sp, #0x20]; b +0x138`（`002408949ce0`）。
  - **修复 `gBootArgs.virtBase`（`0xc0000000 -> 0x80000000`）**：将 `movs r3, #0xc0`（`c0231b064360`）改为 `movs r3, #0x80`，匹配 iOS 4.1 内核虚拟地址布局。
  - **内核缓存路径**：将 `kernelcache.s5l8900x` 缩短为 `.../kernelcache`。
  - **修复 `RAMDisk` 物理地址传递（`patch_ramdisk_phys`）**：将 `59466368326882460868a168c91a5144` 替换为 `6368a168c91a09188a46584600683268`，确保 `/chosen/memory-map/RAMDisk` 记录物理地址而非虚拟地址，满足 4.1 `ml_static_ptovirt` 要求。
  - **解锁发布版 `iBEC` 普通引导参数与 `debug-enabled`**：将 `0x7bf0` 字面量指针从 `0x18013684` 重定向至 `0x18016be8`（`-v debug=0x14e amfi=0xff cs_enforcement_disable=1`），并在 `0x7f3a`（`03f0fdfc -> 01200120`）强制开启 `/chosen/debug-enabled=1`。

### 2. 混合 DeviceTree（`scripts/build_hybrid_dt.py`）
以 `3.1.3 M68AP` 设备树为基底并分配新 `AAPL,phandle`：
1. 将 `/arm-io/usb-otg` 替换为 4.1 `/arm-io/usb-complex`（修正 `function-dock_parent` -> `/dock` 与 `function-usb_500_100` -> `/charger`）。
2. 为 `/arm-io/otgphyctrl` 添加 `phy-tuning-val = 0`。
3. 为 `/arm-io/uart0/iap` 补充 `function-dock_parent` 引用 M68 `/dock`。
4. 移植 `/dock` 的 `function-acc_sleep_pwr`、`function-usb_dock_control`、`primary-port-id`。
5. 为 `/arm-io/clcd` 添加 `dot-pitch`（`163`）。
6. 移植 `/arm-io/i2c0/pmu` 的 `backlight-id`、`chargetrap-enabled` 及 `/charger/pmu-measured`（修复电量显示 0%）。
7. 填充 `/chosen` 占位属性（`die-id`、`display-rotation=0`、`display-scale=1`、`software-bundle-version`、`debug-enabled=1`）。
8. 复制 4.1 `/defaults` 节点。
9. 为 `/arm-io/flash-controller0/disk` 补充 31 个 4.1 NAND 属性。
10. 将 `effaceable` 子节点挂入 `/arm-io/nor-flash` 供 `AppleEffaceableNOR` 匹配，同时**保持 `/arm-io/nor-flash/raw-device` 及 `spi2` 多点触控节点原样不变**。

### 3. iOS 4.1 内核缓存补丁（`scripts/patch_bootchain.py`）
基于 `iPhone1,2`（`N82AP`）4.1（`8B117`）Mach-O（`8,015,872 B`），经 `xpwntool` 重压缩为未加密 `complzss` IMG3（`kernelcache.m68ap.4.1.img3`，解压后 Mach-O SHA-256：`9ef8a7c74bc181771db1b23c40cbf79ae7069b1ded889568ea9ba5e4e4c6deee`）：

1. **`AppleS5L8900XAES::start` 解锁 UID 密钥（`0x57ed00` / `0x805b5d00`）**：
   - 将 `0030a0e3` 改为 `0130a0e3`（`mov r3, #1`），强制 `fHasUIDKey = 1`。
2. **`AppleKeyStore::load_effaceable_key`（`0x644b40` / `0x8067bb40`）**：
   - 写入固定 32 字节 `M68AP_DKEY_4.1_8B117_KEYSTORE_01` 到 `[r6, #0x58]`，置 `fHaveDKey = 1` 并跳转至 `0x8067bcd8`。
3. **`AppleKeyStore` selector 14 自动构建系统 Keybag（`0x64729c` -> `0x644ba0..0x644c18`）**：
   - 当 `aks_get_system_keybag` 未命中时，在死代码洞 `0x8067bba0` 中调用 `create_keybag`（`0x8067d73c`）+ `set_system_keybag`（`0x8067cd94`）。
4. **纯内存可变 `AppleEffaceableNOR` / `AppleEffaceableStorage`（`0x5d7000..0x5dce40`）**：
   - 屏蔽所有 NOR 读写与擦除驱动接口（`getGroupCount=2`、`getUnitSize=4096`、`eraseGroup/writeUnit/readUnit/formatStorage/effaceLocker -> 0`、`isFormatted -> 1`），保证零 NOR 操作。
   - 将 `getLocker`（`0x8060e050`）与 `setLocker`（`0x8060e07a`）跳板至 RWX 洞（`0x80613c00` / `0x80613c50`），后端采用 52 字节纯内存 `BAG1` 缓冲区（`0x80613dfc..0x80613e40`），使 `keybagd` 可正常持久化 `systembag.kb`，**彻底修复 4 位简易密码**。
5. **移植 3.1.3 `MuxIOH5Adapter` 并恢复 H5 ioctl（`0x803324e0..0x8035c9a0`）**：
   - 4.1 针对 3G（`N82AP`）移除了 `MuxIOH5Adapter` 仅保留 `MuxIOSPIAdapter`。本补丁将 3.1.3 的 `MuxIOH5Adapter`（`0xc0610e18..0xc0611c8c`，`3700 B` 代码、`1076 B` 字符串、重定位 `163` 个 Thumb 字面量、修正 `MuxBuffer` 字段偏移 `+0x28/+0x2c -> +0x24/+0x28`、构造 `MuxBufferManager::getBuffer` 垫片 `0x80333944 -> 0x8034ae79`）整体移植进 4.1 `BasebandSPI` 死代码洞（`0x803324e0` / `0x80333500`），替换 `MuxIOSPIAdapter` 虚表（`0x8035b400`）与实例大小（`0x80 -> 0x84`），并在 `AppleSerialMultiplexer::bsdIoctl`（`0x80348418`）恢复 `ASMIOCGETFLAGS`（`0x4004792c`）与 `ASMIOCSETFLAGS`（`0xc0087936`）调用 `MuxIOH5Adapter::enableH5`。
   - 4.1 原生 `AppleBaseband.kext` 内置已保留 `baseband,m68` 匹配项。
6. **修补 `Sandbox.kext` 内置 `CommCenter` 规则放行 H5 节点（`0x380b9c`、`0x380ec0`、`0x384a38`、`0x384d5c`）**：
   - 4.1 `Sandbox.kext` 编译后的 `CommCenter` AppleMatch 正则字节码（`fo=0x3807a4..0x38624c`）仅放行了 `/dev/mux.spi-baseband` 与 `/dev/dlci.spi-baseband.`，导致 `CommCenter` 打开 `/dev/mux.h5-baseband` 时在内核 `mac_vnode_check_open` 阶段被 `EPERM` 拦截，触发 35+ 次崩溃重启循环并卡死在启动画面。
   - 本补丁将全部 4 处大端 AppleMatch NFA 状态链（两份 `mux`、两份 `dlci`）中的 `spi-` 改写为 `h5-`（并让 `'5'` 状态直接越过冗余的 `'i'` 指向 `'-'`），同时恢复了 **2G 基带信号与蓝牙开启功能**。

### 4. 恢复 Ramdisk 修补（`scripts/patch_ramdisk_usb.py`）
- `/System/Library/AppleUSBDevice/USBDeviceConfiguration.plist`：将 `devices["iPhone1,1"]["ConfigurationDescriptors"]` 设为 `"standardMuxOnly"`，修复 4.1 恢复 Ramdisk 在 macOS 上的 USB 枚举。
- `/usr/sbin/asr`：修补偏移 `0x1340e`（`10 48 -> f5 e7`）跳过镜像签名校验，并原位重算更新 `CodeDirectory`（`0xfade0c02`）第 19 页 SHA-1 哈希槽。

### 5. 定制 RootFS（`scripts/build_custom_ipsw.py`）
注入 `4.1 N82AP` RootFS（`018-7060-114.dmg`，`HFSX`）：
- `/System/Library/CoreServices/SpringBoard.app/M68AP.plist`：由原厂 4.1 `N82AP.plist` 程序化生成并应用 6 项 M68 差异覆写（`delay-sleep-for-headset-click=True`、`gps=False`、`marketing-name="iPhone"`、`mms=False`、`peer-peer=False`、`telephony-maximum-generation=2.5`）。
- `/private/etc/bluetool/iPhone1,1.{boot,deepsleep,init}.script`：自 3.1.3 RootFS 提取并注入。
- `/System/Library/PrivateFrameworks/Celestial.framework/M68/`（12 个 plist）与 `/System/Library/Frameworks/AVFoundation.framework/M68/`（4 个 plist）：克隆自 `N82`。
- `/System/Library/LaunchDaemons/`：为 `fairplayd.N82.plist`、`securekeyvaultd.N82.plist` 添加 `iPhone1,1`，并在 `fairplayd.default.plist` 中排除 `iPhone1,1` 避免无限重启。
- `/usr/libexec/lockdownd`：修补 `0xd830`（`va 0xe830`，`2c209de5 -> 5f0100ea` `b 0xedb4`）启用出厂已激活（FactoryActivated）路径。
- `/Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin/VirtualAudio`：将机型表偏移 `0x1c9d48` 的 `N82` 改为 `M68`。
- `/System/Library/Caches/com.apple.kernelcaches/kernelcache`：写入修补后的 `kernelcache.m68ap.4.1.img3`。

---

## 开发者内容：

欢迎开发者基于已有分析线索继续完善剩余硬件功能：

1. **底部扬声器与麦克风（`VirtualAudio` `!dev` / `560227702`）**：
   - **已捕获日志**：`mediaserverd` 中 `VirtualAudio_PlugIn` 在 `RoutingManager.cpp{392}` 抛出 `std::runtime_error: "Unable to set category."`，导致 `CreateVirtualAudioDevice()` 失败，所有音效与外放均报 `error 560227702`（`kAudioHardwareBadDeviceError`）。
   - **原因定位**：4.1 内核虽保留 `AppleWM8758Audio`（`0x8054e000`），但其暴露的 FourCC 数据源/端口仍为 M68 早期形式（`'line'`、`'emic'`）；而 4.1 `VirtualAudio` 删除了全部 `RoutingHandler_*_M68`，`GetRoutingDatabase_N82` 期望匹配 `WM8991` 的 `'imic'`、`'smic'`、`'rcvr'`、`'spkr'` 端口控件。
   - **后续方向**：修改内核 `AppleWM8758Audio` / `AppleEmbeddedAudio` 暴露兼容 N82 `GetRoutingDatabase_N82` 的端口/控件结构，或在 `VirtualAudio` 中为 M68 映射适配路由。
2. **震动器**：
   - **已探明线索**：4.1 `N82AP` 使用 DeviceTree `/arm-io/timer/vibrator`（`device_type = 'pwm'`）；`M68AP` 没有 PWM 震动节点，3.1.3 `VirtualAudio` 与 `Celestial` 均通过 `_CTServerConnectionSetVibratorState` 走基带/PMU/GPIO 路径控制。
3. **DeepSleep 睡死**：
   - 在 `h5sandbox` 启用完整基带与蓝牙后，设备进入 DeepSleep 会彻底卡死。需排查 DeviceTree 唤醒源（`/arm-io/power`、`/arm-io/i2c0/pmu`、`/buttons/function-wake_button_hold`）、`S5L8900X` 睡眠唤醒流程及 `AppleBaseband` / `MuxIOH5Adapter` 电源状态回调（`powerStateWillChangeTo` / `setPowerState`）。
4. **传感器（`als,tsl2561` 光线/距离）**：
   - 对比 3.1.3 与 4.1 内核及用户态传感器驱动、DeviceTree `/arm-io/i2c0/als` 属性与校准表。
5. **Wi-Fi 二次重连失败**：
   - 排查 `configd` / `wifid` 或 `AppleMRVL868x` 在断开与重连之间的电源/状态缓存问题。

---

## 致谢（Credits）

- **planetbeing 与 `xpwn` 贡献者**：提供 `xpwntool`、`dmg`、`hfsplus` 以及 IMG3/8900/`complzss`/`encrcdsa` 格式工具。
- **libimobiledevice 项目组**（`Nikias Bassen / nikias` 及所有贡献者）：提供 `irecovery`、`libirecovery`、`idevicerestore`、`idevicesyslog`、`ideviceinfo`、`usbmuxd`、`libplist`、`libtatsu`。
- **LukeZGD / Legacy-iOS-Kit**：提供 `tools/macos/` 中打包使用的 macOS 通用架构（`x86_64` + `arm64`）工具链预编译二进制。
- **iH8sn0w**：**iREB**（稳定支持 iPhone 2G S5L8900 DFU 的经典工具）。
- **iPhone Dev-Team**：早期 S5L8900 `Pwnage` / `redsn0w` 技术研究。
- **The iPhone Wiki & AppleDB**：公开整理 iPhone 2G 3.1.3（`7E18`）与 iPhone 3G 4.1（`8B117`）固件解密密钥。
- 特别感谢Legacy iOS 越狱社区中所有匿名研究者、开发者与贡献者，正是你们的开源工具、脚本与文档让这一切成为可能。

---

## 开源协议与免责声明

本仓库中的构建脚本、补丁代码及文档采用 [MIT License](LICENSE) 开源；`tools/macos/` 目录下的第三方开源工具遵循其原有上游协议（GPL/LGPL）。

iOS 系统、IPSW 固件包、内核、DeviceTree 及系统二进制文件的知识产权归 Apple Inc. 所有，本仓库**不分发**任何苹果原厂二进制或固件文件。使用本工具刷机存在一定风险，请在完全理解操作后自行承担风险使用。

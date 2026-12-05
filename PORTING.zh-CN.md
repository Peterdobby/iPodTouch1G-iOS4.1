# 实际进度：N45AP iOS 4.1 移植

日期：2026-12-05（Asia/Shanghai）。基线：上游 `b1559b3`，工作分支 `codex/n45ap-ios41`。

## 已完成的代码与构建

- `build_all.sh` 默认进入 N45 全流程；`build_n45.sh` 自动安装 pycryptodome、Capstone 和 Unicorn，复用上游 XPwn/macOS 工具。输入从 `ipsw/` 读取，指定的两份固件通过符号链接引用原件。第三份为 iPod2,1 4.1；缺失时按已记录的 Apple URL 下载并验证大小与 SHA-1。另记录所有输入的 SHA-256。
- `prepare_n45.py` 使用 N45 专用 DeviceTree/iBoot 密钥解密，内核复用上游解压器并验证 Adler32；N45/N72 RootFS 实际解密并解析。
- `build_n45_dt.py` 复用上游 DeviceTree 实现，改用 N45 原生树和 `i2c1/pmu`。保留原生 NAND 属性及触控、音频、按键、电源、NOR 布局，补足 31 项 4.1 NAND 属性，移植 USB-complex/defaults/effaceable 等 4.1 接口。75 个节点和 75 个唯一 phandle，已检查引用。
- `build_n45_boot.py` 对 N45 原生 LLB/iBSS/iBEC/iBoot 应用上游签名、virtBase、内核路径、RAMDisk 地址补丁。每项补丁执行原字节断言。N45 iBSS/iBEC 为 98,304 字节，不能套用 M68 的 102,400 字节 WTF/8900 封装；此分支没有生成这种错误封装。原生 stock WTF 仅提取留作研究。
- N45 iBEC 普通 boot-args 指针位于 `0x70f0`，原值 `0x18012eac`；重定向到原证书文本槽 `0x15f0c`。debug-enabled 检查位于 `0x743a`，原指令 `03f0bdfc`。地址从 N45 原始 Thumb 代码确认，未沿用 M68 偏移。
- 内核来自 iPhone1,2 4.1 `8B117`，8,015,872 字节 ARMv6 Mach-O。复用上游 UID AES、D-key、系统 keybag 和 RAM effaceable 补丁，**不运行 M68 MuxIOH5 移植或 CommCenter H5 sandbox 补丁**；相关代码区已与原内核逐字节比较。预链接驱动包含 S5L8900、AppleNANDLegacyFTL、AppleMRVL868x 和 AppleWM8758Audio。存在匹配驱动不等于硬件工作已验证。
- RootFS 使用完整 N72 4.1 用户空间。launchd、SpringBoard 可执行文件和 ARMv6 dyld shared cache 保持原版并经比较；SystemVersion 为真正 `4.1/8B117`，没有伪造版本号。增加 N45AP 能力表，关闭不存在的蓝牙、麦克风、音量键、Nike、电话及多任务能力；保留原生 iPod 0x1291 USB 身份；对 `/usr/libexec/lockdownd` 应用 `FactoryActivated` 补丁（`0xd830: 2c209de5 -> 5f0100ea`，跳转 `0xedb4`，因为苹果激活服务器对 `iPod1,1 + 4.1` 返回 `Device Unknown`）。
- 注入 N45 3.1.3 原生 multitouch 数据；4.1 N72 媒体配置作为 schema 基底，并合入 N45 原生音频路由 plist。VirtualAudio 的 N72 型号槽改为 N45；这是待实测的音频候选，不能据此宣称 WM8758 音频已修复。
- 删除 5 个启动项：CommCenter、两个 CommCenter helper、BTServer、MobileInternetSharing。预链接内核中的基带驱动和用户态 CoreTelephony 库保留，以免破坏链接；N45 树没有对应硬件节点，也没有引入基带固件。
- 恢复 Ramdisk 复用上游 ASR 补丁及签名页哈希重算；选择 `iPod1,1 / 0x1291 / standardMuxOnly`，回读验证通过。

## 已执行的离线验证

执行入口：`./build_all.sh`；详细日志保存在 `work/build-n45-full.log` 和各阶段 `work/*.log`。可复核的结构化结果为 `out/offline-verification.json`。

验证包括：DeviceTree 原生节点与 NAND 属性保留、phandle 引用、内核 IMG3/LZSS/Adler32 完整回读、最终 UDIF/HFSX 中 26 项注入文件 SHA-256、5 项启动服务删除、原版 4.1 关键程序及 ARMv6 cache、USB 身份、ASR 原位指令及 CodeDirectory SHA-1。

Unicorn 以 ARM1176 模型执行实际补丁：三份启动程序写入 `virtBase=0x80000000`；D-key 32 字节写入和成功跳转；RAM keybag 的 0/4/52/64/80 字节 set/get、64 字节截断和错误 locker ID。它只验证这些局部代码，不模拟完整 S5L8900 或 iOS 启动。

HFSX 完整性检查使用只读虚拟镜像和 `fsck_hfs -fn`，检查 catalog、extents、attributes 和 bitmap；检查后卸载虚拟镜像。普通文件直接运行 fsck 会因 block-size ioctl 失败，已改为 CRawDiskImage 只读附加方式。

## 产物和刷机流程

- `out/WTF.s5l8900xall.pwned.dfu`：参考 Legacy-iOS-Kit `device_s5l8900xall()` 生成的 Pwnage 2.0 载荷（62,686 B，`SRTG: iBoot-636.66.3x`，与 Legacy-iOS-Kit 补丁产物 SHA-256 逐字节一致），支持在 macOS 上直接从 WTF Mode（`0x1222`）进入 Pwned DFU（`0x1227`），无需 Windows/iREB。
- `out/custom_ipsw_4.1_n45ap/`：`idevicerestore` 兼容定制刷机包目录（`Restore.plist` + `BuildManifest.plist` + N45AP 4.1 RootFS/Ramdisk/Kernel/DeviceTree/DFU 组件；`MinimumSystemPartition=800 MiB`，`SystemPartitionPadding` 覆盖 8/16/32 GB；`all_flash.n45ap.production/` 保留原厂 3.1.3 签名 `LLB`/`iBoot` 作为纵深防护；零 `.bbfw`；已通过 `tools/macos/idevicerestore --ipsw-info` 校验为 `iPod1,1 / ChipID 8900 / BoardID 02 / n45ap`）。
- `out/candidate_4.1_n45ap/`：原始离线候选组件包（RootFS DMG、N45 iBSS/iBEC/iBoot、混合 DeviceTree、4.1 内核和目标身份 plist）。
- `out/ramdisk.n45ap.4.1.img3`：N45 4.1 恢复 Ramdisk（`iPod1,1 / 0x1291 / standardMuxOnly` + `asr` 补丁及 CodeDirectory 重算）。
- `out/boot-patches.json`、`rootfs-changes.json`、`inputs.json`、`offline-verification.json`、`SHA256SUMS`：来源、修改和检查记录。
- `work/build/rootfs_4.1_n45ap.hfs`：保留供文件系统检查的原始工作镜像。

刷机与引导入口（均已适配 N45AP，详细教程见 `FLASHING.zh-CN.md`）：
- `scripts/build_n45_ipsw.py`：由已构建的 `out/` 组件组装并校验 `out/custom_ipsw_4.1_n45ap/`（已接入 `build_n45.sh`）。
- `scripts/tethered_boot.sh`：完整 N45AP 内存引导与预检脚本（强校验 `CPID=0x8900` 与 `MODEL=n45ap`/`BDID=0x02`，识别 WTF `0x1222`，支持 `--check`、`--diag`、`--ramdisk` + `PID=0x1291` 轮询、`--usb-debug`、`--usb-check`、`--kc`、`--dry-run`）。
- `scripts/flash_4.1_rootfs.sh`：完整 N45AP 安全刷机脚本（强制校验 `offline-verification.json`、`idevicerestore --ipsw-info` 目标身份、零 `.bbfw` 与 `PID=0x1291` 预检，调用 `idevicerestore -e -c -x -R` 排除 NOR/基带，支持 `--exclusive-usb` / `--probe-only` / `--stop-system-usbmuxd` / `--dry-run`，日志自动保存至 `work/flash_n45_*.log`）。
- `scripts/n45_boot.py`：Python 版离线计划与 RAM 加载器，默认仅打印命令不访问 USB。

## 剩余实机验证项

1. **实机首启**：需要一台 iPod touch 1G（8/16/32 GB）及适用于 N45/S5L8900 的 Pwned DFU 工具（如 Windows 下 iREB 选择 `iPod touch 1G`）。按 `FLASHING.zh-CN.md` 先执行 `--check` 和 `--ramdisk` 验证内核首启、屏幕日志和 `PID=0x1291` USB 枚举。
2. **NAND 分区与实际刷入**：`custom_ipsw_4.1_n45ap` 已配置 `MinimumSystemPartition=800 MiB` 与 8/16/32 GB `SystemPartitionPadding`，实际 NAND 挂载、重分区与 ASR 写入需在目标机通过 `flash_4.1_rootfs.sh` 验证并留存 `work/flash_n45_*.log`。
3. **音频、GPU、触控、USB、Wi-Fi、传感器和休眠**：均需实际内核日志/`idevicesyslog` 及运行结果。尤其 WM8758 和 N72 VirtualAudio 路由差异不能靠静态字符串替换证明已解决。
4. **密钥和锁屏**：上游研究补丁使用固定 D-key 与 RAM effaceable store。局部执行通过不代表跨重启 keybag/密码持久化正确，也不具备原厂安全属性；首次实验不应依赖锁屏密码保护或保存重要数据。

资源暂不缺 IPSW 或主机工具链；现在缺的是 N45 实机及上述实测数据。上游 iPhone 2G 功能表只作为历史参考，不作为 N45 功能声明。

## 本次运行结果

完整入口 `./build_all.sh` 已执行并以状态码 0 退出；`work/build-n45-full.log` 记录 11 组 PASS。最终 RootFS DMG 约 289 MiB。Python 编译检查、shell 语法检查和 `git diff --check` 通过；默认 RAM loader 命令计划已实际运行，未访问 USB。

本次修复过的构建问题：N45 96 KiB 启动载荷不能用 M68 的 100 KiB 假设；iBEC 证书文本长度断言；XPwn 内核重压缩必须使用已解密的 complzss IMG3 模板，直接用加密 stock 模板会生成未压缩 DATA；Unicorn ARM1176 常量需要从 arm_const 导入。当前完整构建已覆盖这些修复。

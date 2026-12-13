# qc-hawi-customloader

> **Author**: XingChenRS  
> **License**: GNU AGPL-3.0-only (see [LICENSE](LICENSE)). Qualcomm `gbl_root_canoe`-derived files in `loader/` retain their upstream BSD-3-Clause terms.  
> **Full development tree** (full Superfastboot / GOP menu / multiboot / Linux 7.4+ / UniXNU): [XingChenRS/sm8975-efiloader](https://github.com/XingChenRS/sm8975-efiloader)

在 Qualcomm SM8975 (`Hawi`) 及同代设备上实现可定制 UEFI 启动链与极简 Android 启动修补（无签名树、无图形菜单、仅保留最小 Superfastboot 与动态特征 `MemPatchDrv` 驻留驱动）。

## 原理概要

TZ 在校验非 PIL（经 TZ 验签加载）的 TA（如 `keymaster`、`uefisecapp`）时存在 fail-open：只要 hash 段不变，修改代码段仍可通过校验。由此衍生两种用法：

1. **持久化解锁（`keymaster`）**：修改 `keymaster` 写入 RPMB 的 `is_unlocked` / `is_critical_unlocked`（适用于无二层解锁校验的机型，如小米、一加）。
2. **加载自定义 EFI（`uefisecapp` + `qmcs`）**：通过 `uefisecapp` 注入 `SecureBoot=0` 与 `BootNext` / `Boot####` 指向 `qmcs` 分区中的 `\EFI\Boot\BootMenu.efi`，使 OSLoader 在启动原厂 `LinuxLoader` 前先执行自定义 EFI。

## 预编译成品与脚本下载（GitHub Releases）

> **发布策略说明**：本仓库源码树仅跟踪干净源码与构建脚本；预编译镜像 `qmcs-release.img`、`BootMenu.efi`、`MemPatchDrv.efi` 以及主机侧 TA 补丁脚本 `keymaster-patcher.py`、`uefisecapp-patcher.py` 均统一发布于 **[GitHub Releases](https://github.com/XingChenRS/qc-hawi-customloader/releases)**，不再直接提交入 git 代码树。

### 基本使用步骤

1. 从 [Releases](https://github.com/XingChenRS/qc-hawi-customloader/releases) 下载 `qmcs-release.img`、`uefisecapp-patcher.py`（及按需下载 `keymaster-patcher.py`）并核对 `SHA256SUMS.txt`。
2. 在具备临时 root / 备份能力的环境下，**先完整备份原机原版本 `uefisecapp` / `keymaster` / `qmcs` 分区镜像**。
3. 使用 `uefisecapp-patcher.py` 处理原机 `uefisecapp` 镜像并刷入，同时刷入 `qmcs-release.img` 到 `qmcs` 分区：
   ```sh
   python uefisecapp-patcher.py -i uefisecapp_a.img -p '\EFI\Boot\BootMenu.efi' -o uefisecapp_a.anyefi.img
   ```
4. 如需解锁 BL（适用于无二层校验机型），使用 `keymaster-patcher.py` 处理原机 `keymaster` 镜像并刷入；解锁完成后建议还原官方 `keymaster`，**但不要还原 `uefisecapp`**，否则 `BootOrder` 复原将不再加载 `qmcs` 中的自定义 EFI。

## 运行期行为

### 1. 最小 `BootMenu.efi`（`loader/`）
- **正常启动（未按音量下）**：静默 1000 ms 检测窗口后加载并启动同分区 `\efisp\MemPatchDrv.efi` 驻留驱动，返回 `EFI_WARN_STALE_DATA` 移交原厂 `LinuxLoader`。
- **按住音量下键**：进入极简 Superfastboot（屏显仅 `FASTBOOTMODE` 与唯一 `> Exit` 选项；忽略音量键，按电源键或主机执行 `fastboot oem exit` 安全退出且不加载驻留驱动）。
- 已合入有界 USB TX 等待（3s 控制 / 10s 数据 / 2s 退出 + `AbortXfer` 排空）与 `Stop()` 优先的 DMA 缓冲释放顺序修复，避免主机提前断开导致 Superfastboot 假死。

### 2. 跨机型动态特征驻留驱动 `MemPatchDrv.efi`（`driver/src/mempatch.rs`）
驱动通过 hook `BootServices->LoadImage / StartImage` 在内存中解析原厂 `LinuxLoader` PE32+ `.text` 段，全路径 **fail-closed**（无匹配或歧义零写入），运行日志追加至 `\MEMPATCH.LOG`：

1. **跨 OEM 通用 `AvbSlotVerify` 动态特征补丁**（已验证 RM12 SM8975、Honor SM8975、OnePlus 16）：
   - 以 `and wRd, wRn, #1` + `mov w8,#1; mov w9,#0x39` + 标准 epilogue（`mov w0,wN; add sp; bl; ldp; autiasp; ret`）在 `±0x400` 窗口内唯一锚定；
   - 改写 `allow` 位提取为 `mov wRd, #1`，改写返回值为 `mov w0, #0`，不解锁 BL 即可放行自定义镜像。
2. **荣耀机型兼容补丁（默认开启，非荣耀机型严格 fail-closed 跳过）**：
   - **`oeminfo` item 130 判定函数**：匹配 `mov w0,#0x82; mov w2,#0x180; bl; tbnz w0,#0x1f; mov w8,#1` 并回溯 `paciasp; sub sp,sp,#imm` 函数入口，改写为 `mov w0,#1; ret`；
   - **`BootDetector` 校验失败路径**：匹配 `mov w0,wzr; bl; sub w8,w27,#3; cmp w8,#2` 及前 `0x80` 窗口内唯一 `mov w27,#6`，将局部状态码 `6 -> 3` 并 `NOP` 掉 `BootDetector` 调用，防止绕过 AVB wrapper 放行。

## 源码目录结构

```text
.
├── LICENSE                        # GNU AGPL-3.0-only (XingChenRS)
├── README.md
├── build_release.ps1              # 一键构建 BootMenu.efi / MemPatchDrv.efi 并打包 qmcs-release.img
├── driver/                        # Rust (aarch64-unknown-uefi) MemPatchDrv 源码
│   ├── .cargo/config.toml
│   ├── Cargo.toml
│   ├── Cargo.lock
│   └── src/mempatch.rs
├── loader/                        # 精简 EDK2 BootMenu & FastbootLibRelease 源码
│   ├── LinuxLoader.c
│   ├── LinuxLoaderRelease.inf
│   ├── FastbootMainRelease.c
│   ├── FastbootLibRelease.inf
│   └── QcomModulePkgRelease.dsc
└── tools/
    ├── build_release_loader.bat   # 调用已打补丁的 gbl_root_canoe EDK2 树构建 BootMenu.efi
    ├── pack_qmcs.py               # 30 MiB 4K 扇区 FAT12 打包与回读 SHA-256 校验
    └── templates/qmcs_bpb_4k.bin  # 4K FAT12 BPB 模板
```

## 从源码构建

### 仅构建驻留驱动 `MemPatchDrv.efi`（独立可编）
需要 Rust toolchain 及 `aarch64-unknown-uefi` target：
```powershell
cd driver
cargo build --release --target aarch64-unknown-uefi --bin mempatch
```

### 完整构建 `BootMenu.efi` + `MemPatchDrv.efi` + `qmcs-release.img`
构建 `BootMenu.efi` 依赖已应用 [sm8975-efiloader](https://github.com/XingChenRS/sm8975-efiloader) 中 `loader/patches/sm8975-unified-loader.patch` 的 `gbl_root_canoe` (`71e6898e`) EDK2 源码树与 Android NDK Clang：
```powershell
$env:EFILOADER_REPO_ROOT = "C:\path\to\sm8975-efiloader"   # 或直接设置 $env:GBL_ROOT_CANOE
.\build_release.ps1
```
产物将输出至本地 `out/`（已加入 `.gitignore`）。

## 注意

仅供自有设备的研究、开发与恢复用途。刷机存在风险，操作前请务必完整备份原厂分区镜像以便回滚。

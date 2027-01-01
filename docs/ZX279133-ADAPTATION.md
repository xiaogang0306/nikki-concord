# ZX279133 光猫适配说明

本 fork 面向中兴 **ZX279133 / ZX279132** aarch64 光猫（ZWRT / ImmortalWrt，apk 包管理，可用内存约 407 MiB）做裁剪与适配。上游仓库为 [user-7392/nikki-concord](https://github.com/user-7392/nikki-concord)，本 fork 不对上游 Rust 核心做破坏性改动，所有对 Concord 核心的修改都以独立补丁的形式放在 `core/` 下，便于随上游版本对齐。

## 一、本 fork 已经落地的改动

### 1. Tailscale 下放行已加密的面板端口（`core/concord-ts-controller.patch`）

上游 Concord 的策略是：`mesh.tailscale.inbound.tcp/udp` 里列出的端口，凡是核心自身监听器占用的端口（代理端口、`dns.listen`、`external-controller` 面板端口）一律拒绝，防止把本地服务暴露给 tailnet。

这带来一个问题：面板（`external-controller`，默认 9090）一旦占用了某个端口，Tailscale 入站就不能再使用同一个端口，从 Tailscale 网络外部访问面板时必须换一个端口。

补丁在 `crates/engine/src/engine/peer_ports.rs` 的 `refuse_own_ports` 里做了精准区分：

- **代理端口、`dns.listen`**：继续严格拒绝，行为与上游一致。
- **`external-controller`（面板端口）**：
  - **未设置 `secret`**：仍然拒绝，避免把无密码面板暴露给 Tailnet；
  - **已设置非空 `secret`**：放行。这样可以显式把面板端口写进 `mesh.tailscale.inbound.tcp`，手机连上 Tailscale 后直接用 `http://<Tailscale IP>:9090/ui` 打开面板，与在局域网内一致。

安全性由三层保障：`inbound.tcp` 显式放行 + Tailscale ACL + Concord 面板 `secret`。配套测试见补丁中的 `a_protected_controller_port_is_open_to_the_tailnet`：空 secret 仍然拒绝，非空 secret 才放行。

> 说明：包内 `first-boot.sh` 会在首次启动时自动生成随机 `api_secret`，所以现网默认是"有 secret"状态；手动清空 secret 后，面板端口会重新回到仅本机可访问。

### 2. 对低内存光猫的保守取舍

- 核心默认解压到内存运行（RAM 模式），Flash 直装作为可选项，沿用上游策略。
- 不引入新的常驻后台组件；去广告 / 规则集等仍走既有 tmpfs 与 nft set 机制。

## 二、中兴 NPU TUN 控制（Fake-IP/端口位图辅助，当前无完整数据面卸载）

参照 ZWRT 仓库里的 [luci-app-prism](https://github.com/fxfall/ZWRT/tree/master/package/fxfall/luci-app-prism)，本 fork 采用与 prism-rs 相同的内核接口：`kmod-nnp` 提供的 `/dev/nnp`（旧名 `/dev/zx279133-ctl`）上 `NNP_IOC_TUN_CFG_V2`（ioctl 0x0e，216 字节结构体，兼容旧 `'N'` magic）的 **TUN v2 二进制控制面**。

### 实测结论（ZWRT r34 / 内核 7.3.10，`kmod-nnp` 源码 `ae810f2`）

- **驱动没有实现完整数据面卸载**：`nnp_ctl_cdev.c` 的 `APPLY_FULL` 只读取 `port_bitmap_ptr/bytes` 和 `ENABLED/active`，据此设置 `tun_enabled / tun_active / ppu_tun_armed / ppu_dport_armed / fw_loaded`；`fakeip/lan/fwmark/bypass` 等字段被忽略，`DIRECT_BATCH` 只增减计数器，`S_DL_DIRECT_READY` 从未置位。
- **Fake-IP 硬件识别是驱动自动完成的**：`nnp_kmod.c` 自动 seed SDT15（64 buckets，固定 `198.18.0.0/15`）并把命中包 punt 回 CPU，因此 `rx_fakeip_hits` 会增长，但这只代表硬件识别出 Fake-IP 包，不代表数据面绕过了 CPU/TUN。
- **对比测试没有可测收益**：在光猫透明代理下下载海外 100 MB 文件交替开关 NPU 配置：单连接 3 轮开启 9.45 MiB/s、0.0537 CPU秒/MB、整机 CPU 45.5%，关闭 9.44 MiB/s、0.0530 CPU秒/MB、整机 CPU 42.7%；双并发各 2 轮开启 16.24/16.31 MiB/s、CPU 0.0636/0.0696 s/MB，关闭 16.45/17.86 MiB/s、CPU 0.0609/0.0639 s/MB。关闭 NPU 开关后 `rx_fakeip` 计数仍继续增长，说明该计数来自驱动自动逻辑，与本 helper 无关。
- 早期文档/日志中的 “NPU direct-TUN offload armed” 表述过强，已按上述事实更正；helper 默认改为**关闭**（`routing.npu_offload` 默认 `0`），作为实验性诊断项保留。

### 实现组成

1. **`files/npu/nikkic-npu.c` → `/usr/libexec/nikkic/nikkic-npu`**
   参照 ZWRT `luci-app-prism/src/prism-mem.c`（MIT）重写的精简版 NPU TUN 控制工具，保留 `tun-sync / tun-disable / tun-stat / tun-get` 子命令，UAPI 结构体与 ioctl 号（`_IOWR('N', 0x0e, 216B) = 0xc0d84e0e`）用 `_Static_assert` 锁死：
   - 默认设备名 `nikkic`、Fake-IP 默认 `198.18.0.1/16`；IPv6 Fake-IP 缺省回退 `fc00::/18`（与 prism 一致）；
   - CN 列表默认指向 `/usr/share/nikkic/cn-bypass/geoip_cn.nft` / `geoip6_cn.nft`，解析器直接支持 nft interval-set 文本；
   - 端口位图为全部 TCP/UDP 端口开启、排除 0 和 53（与 prism 默认一致）；
   - 字段与 prism `prism-mem` 对照，216 字节请求头、bypass v4/v6 数组、16 KiB 端口位图逐字节一致（供后续驱动实现完整卸载时复用）；
   - 支持 `--dry-run` 只打印合并后区间数。
   由 `build-root.py` 用 Zig `cc -target aarch64-linux-musl -static -Os -s` 静态编译并打包，不依赖目标机 libc 版本。

2. **`files/npu.sh` → `/etc/nikkic/scripts/npu.sh`**
   `apply | disable | status [--json]` 三个子命令：
   - 仅当 TUN 数据面在线（`$TEMP_DIR/tun-device` 或 profile `.tun.device` 存在且网卡 UP）且 DNS 为 `fake-ip` 时才下发；
   - 从 UCI 读取 `routing.npu_offload`（默认 `0`，需显式开启）、`routing.tun_fw_mark`、`proxy.ipv6_proxy`、`proxy.bypass_china_mainland_ip`，从运行 profile 读取 Fake-IP 网段；
   - LAN 设备按 `network.lan.device` → `network.lan.ifname` → `br-lan` 顺序解析；
   - 调用 `nikkic-npu tun-sync ...`，随后读取 `tun-stat --json`，仅在 `dl_direct_ready=true` 时记录“已卸载”，否则明确记录“仅 Fake-IP/端口位图同步，CPU TUN 路径不变”；
   - `disable` 调 `nikkic-npu tun-disable`（注：即使 disable，驱动自动 Fake-IP 识别计数仍可能增长）。

3. **init 钩子（`build-root.py` 生成的 `/etc/init.d/nikkic`）**
   - `install_hijack_table` 成功安装 nft 劫持表之后调用 `npu.sh apply`（开关开启时才会下发）；失败只记日志，不阻断服务；
   - `cleanup_hijack` 开头（持有 fw4 include 锁后）先 `npu.sh disable`，停止/失败回滚/切换模式时清理内核状态。

### 开关与边界

- UCI：`nikkic.routing.npu_offload`，默认 `0`；设为 `1` 才会调用 `tun-sync`，另可用环境变量 `NIKKIC_NPU_DISABLE=1` 强制关闭。
- 设备不存在（无 `/dev/nnp`、无 `/dev/zx279133-ctl`）、非 TUN 模式、或 helper 下发出错时均安全降级，无副作用。
- 当前只做 **Fake-IP/端口位图元数据同步**，不宣称数据面卸载；`tun-stat` 中 `tun/lan/flags/route_fwmark/bypass_*` 等配置回读字段因内核 `GET_STATS` 不回填而为空/0，不代表实际下发配置为空。
- 仍未实现 **SEC / KTLS** 侧卸载：Concord 是 Rust 内核，没有中兴 SEC 的 UAPI hook，也没有 KTLS 发送路径。
- 供排障使用：`/etc/nikkic/scripts/npu.sh status --json` 输出内核侧 `active / ppu_tun_armed / ppu_dport_armed / dl_direct_ready` 与计数（`rx_fakeip_hits`、`rx_route_hits`、`rx_cn_acl_bypasses` 等）。

## 三、部署相关问题修复

### 1. `npu.sh` 缺少 `/lib/functions.sh`

r3 包里的 `npu.sh` 调用了 `config_get_bool/config_get` 却没有先 source `/lib/functions.sh`，导致光猫上 `config_get_bool: not found`。本版已补上 `. /lib/functions.sh 2>/dev/null || :`。

### 2. `geoip.metadb` 未随包交付导致首次启动卡住

r3 安装后 `/etc/nikkic/run/core/geoip.metadb` 缺失，核心在 `[INFO] Can't find MMDB, start download` 卡住（光猫直连 GitHub 超时）。本版：
- `build-root.py` 增加 `--geoip-mmdb`，CI 构建时从 MetaCubeX `meta-rules-dat` 下载 `geoip.metadb` 并打包到 `/etc/nikkic/run/core/geoip.metadb`；
- `/lib/upgrade/keep.d/nikkic` 加入 `/etc/nikkic/run/core/geoip.metadb`，系统升级时保留。

### 3. 系统 Tailscale 与内置 Tailscale 冲突

光猫固件升级后系统 `/etc/init.d/tailscale` 会被重新启用并启动 `tailscaled`，而 nikkic 的运行 profile 同时启用了内置 `mesh.tailscale`。本版新增 `/etc/nikkic/scripts/tailscale-guard.sh`，在核心启动前检查运行 profile：仅当 `.mesh.tailscale.enable=true` 时自动 `disable` + `stop` 系统 Tailscale；未启用内置 Tailscale 时不动系统服务。

## 三、后续在 Rust 内核里接入 NPU/SEC 的落点

1. **UAPI 契约**：对齐 ZWRT `package/kernel/nnp/src/nnp_uapi.h`（`/dev/nnp`，magic `'V'`，旧 `'N'` 由驱动归一化），结构体大小由内核 `_Static_assert` 锁定。
2. **SEC / KTLS**：若后续上游 Concord 提供出口 hook，可评估 `/dev/zx*-sec` 与 KTLS 发送路径；当前不宣称支持。
3. **开关透传**：如接入 SEC，可在 procd 启动核心时透传与 prism-rs 对齐的环境变量。
4. **交叉编译**：核心二进制按 `pack.py` 的 ELF 架构校验（aarch64，machine ID 183），辅助工具用 Zig 静态编译。

## 四、补丁顺序

`core/` 下的补丁在构建时按以下顺序套用到 pinned 版本的 Concord 源码（版本号见 `core/upstream-revision`）：

1. `concord.patch`（上游既有）
2. `concord-openwrt-controller.patch`（上游既有）
3. `concord-ts-controller.patch`（本 fork 新增：Tailscale 面板端口放行）

`.github/workflows/check-core.yml` 会在 CI 里依次套用上述补丁，并对 `concord-engine` 做编译检查和 `peer_ports`  admission 测试。

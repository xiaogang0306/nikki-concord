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

> 说明：包内 `first-boot.sh` 会在首次启动时自动生成随机 `api_secret`，所以现网默认是有 secret 状态；手动清空 secret 后，面板端口会重新回到仅本机可访问。

### 2. 对低内存光猫的保守取舍

- 核心默认解压到内存运行（RAM 模式），Flash 直装作为可选项，沿用上游策略。
- 不引入新的常驻后台组件；去广告 / 规则集等仍走既有 tmpfs 与 nft set 机制。

## 二、中兴 NPU 硬件卸载：现状与边界

### prism-rs 在 ZX279133 上是怎么做的

参照 ZWRT 仓库里的 [luci-app-prism](https://github.com/fxfall/ZWRT/tree/master/package/fxfall/luci-app-prism) 和 [luci-app-flowproxy](https://github.com/fxfall/ZWRT/tree/master/package/fxfall/luci-app-flowproxy)，中兴平台的硬件卸载分两块：

1. **内核侧 SEC / TUN fastpath**：专用编译的 mihomo / sing-box 分支内核通过 `/dev/nnp`、`/dev/zx279133-ctl` 的 UAPI（见 flowproxy 的 `flowproxy_npu.h`）把直连与回程数据面交给 NPU 流表卸载；内核通过环境变量（如 `MIHOMO_NO_HW_SEC`、`SINGBOX_NO_HW_SEC`、`PRISM_NO_HW_SEC`、`PRISM_NO_KTLS`）控制 SEC 卸载与 KTLS 是否启用。
2. **fw4 / nft 数据面协同**：脚本在 fw4 include 里维护直连 TUN 桥接、nft set 与连接跟踪，让可卸载的流量在进入代理核心之前就走 fastpath，减少 CPU 开销。

### Concord 这边目前的限制

Concord 是 **Rust 实现**的核心，当前上游**没有**接入中兴 NPU 的 UAPI，也没有 SEC 卸载 / KTLS 路径。因此本 fork **暂不宣称**已经实现内核侧硬件卸载：

- 本 fork 没有在 Concord Rust 内核里增加 `/dev/nnp`、`/dev/zx279133-ctl` 的 ioctl 调用；
- 没有内核侧的 SEC/TUN fastpath 对接，也没有 KTLS 卸载；
- 环境变量透传位与 UCI 开关作为后续接入的预留，当前 Concord 核心不消费这些变量。

数据面协同上沿用的是既有机制：Mainland IP 绕过通过 `cn-bypass.sh` 维护的 nft set，让大陆直连流量在进入核心 TUN 前就由 nft 放行，减少进入 Rust 核心的流量；这些规则保留了上游约定的 `ct mark` 位，不影响其他防火墙规则。

## 三、后续在 Rust 内核里接入 NPU 的落点

如果后续要在 Concord 上补齐内核侧卸载，参考接入点：

1. **UAPI 契约**：对齐 ZWRT `luci-app-flowproxy/src/flowproxy_npu.h` 里的结构体、ioctl 号和 ABI 大小（`_Static_assert` 锁定），不要直接引用 ZWRT 内部源码。
2. **数据面位置**：在出栈 / 回程路径上，对直连（DIRECT）流量判断能否交给 NPU 流表；代理隧道流量仍走核心。
3. **开关透传**：在 procd 启动核心时透传与 prism-rs 对齐的环境变量（`*_NO_HW_SEC`、`*_NO_KTLS` 等），由内核侧读取。
4. **交叉编译**：aws_lc_rs 等 C 依赖需要在 OpenWrt SDK / aarch64 交叉工具链下编译；核心二进制按 `pack.py` 的 ELF 架构校验（aarch64，machine ID 183）。

## 四、补丁顺序

`core/` 下的补丁在构建时按以下顺序套用到 pinned 版本的 Concord 源码（版本号见 `core/upstream-revision`）：

1. `concord.patch`（上游既有）
2. `concord-openwrt-controller.patch`（上游既有）
3. `concord-ts-controller.patch`（本 fork 新增：Tailscale 面板端口放行）

`.github/workflows/check-core.yml` 会在 CI 里依次套用上述补丁，并对 `concord-engine` 做编译检查和 `peer_ports` admission 测试。

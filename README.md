# 🚀 VPP PPPoE Client Plugin

[![ci](https://img.shields.io/github/actions/workflow/status/Hi-Jiajun/vpp-pppoeclient/ci.yml?branch=main&style=flat-square&label=ci)](https://github.com/Hi-Jiajun/vpp-pppoeclient/actions/workflows/ci.yml)
[![stars](https://img.shields.io/github/stars/Hi-Jiajun/vpp-pppoeclient?style=flat-square&logo=github&label=stars)](https://github.com/Hi-Jiajun/vpp-pppoeclient/stargazers)
[![forks](https://img.shields.io/github/forks/Hi-Jiajun/vpp-pppoeclient?style=flat-square&logo=github&label=forks)](https://github.com/Hi-Jiajun/vpp-pppoeclient/network/members)
[![release](https://img.shields.io/github/v/release/Hi-Jiajun/vpp-pppoeclient?style=flat-square&label=release)](https://github.com/Hi-Jiajun/vpp-pppoeclient/releases/latest)
[![license](https://img.shields.io/github/license/Hi-Jiajun/vpp-pppoeclient?style=flat-square&label=license)](./LICENSE)

> **📄 源码在哪里 / Where is the source code?**
> 当前 `main` 分支存放文档、许可证、打包脚本与 GitHub Actions 工作流；**插件 C 源码位于 [`master` 分支](https://github.com/Hi-Jiajun/vpp-pppoeclient/tree/master)**（根目录即 `CMakeLists.txt`、`pppoeclient.c`、`node.c`、`pppox/` 等，完全对齐上游 VPP `src/plugins/pppoeclient/` 布局），日常开发与 FD.io Gerrit 上游评审同步自 [`Hi-Jiajun/vpp@feat/pr-pppoeclient`](https://github.com/Hi-Jiajun/vpp/tree/feat/pr-pppoeclient/src/plugins/pppoeclient)。

为 [FD.io VPP](https://fd.io/) 数据面设计的高性能用户态 PPPoE 客户端插件：完整实现 RFC 2516 PPPoE 发现与会话生命周期、PAP/CHAP-MD5 认证、IPCP / IPv6CP 双栈地址协商、DHCPv6 IA-NA / PD 前缀委派联动、VLAN / QinQ / 通配子接口自动学习与 TCP MSS Clamping。

🌏 **[English README →](./README_EN.md)**

---

## ✨ 核心特性

- **纯 Apache-2.0 用户态原生实现**：完全运行于 VPP 向量化数据面，基于 `vppinfra` 原语从零实现 RFC 1661/1334/1994/1321/1332/1877/5072 原生 PPP 控制面；零第三方 `pppd` 源码，且**插件自身零 `OpenSSL`（`libssl`/`libcrypto`）直接链接与动态库依赖**（兼容 `-DVPP_CRYPTO_ENGINES=none`，预编译产物经 `readelf` 强制校验无 `libssl`/`libcrypto` `DT_NEEDED`）
- **单插件整合与零轮询调度**：PPPoE 发现、PPPoX 原生控制面（LCP / PAP / CHAP-MD5 / RFC 1321 MD5 / IPCP / IPv6CP，支持最长 255 字节凭据）统一打包为单一 `pppoeclient_plugin.so`，由单一事件驱动时间轮 `tw_timer_wheel_1t_3w_1024sl_ov` 调度，空闲时零唤醒
- **VLAN / QinQ 与通配子接口**：原生支持单层 Dot1Q、双层 QinQ（`802.1ad` + `802.1q`）及 wildcard / `default` 子接口的会话 VLAN 自动学习与 `O(1)` bihash 分发，可与官方服务端 `pppoe_plugin.so` 和平共存
- **TCP MSS Clamping 与 MTU 约束**：数据面自动按链路 L3 MTU 钳制 IPv4/IPv6 TCP SYN MSS 避免分片；普通 1500 MTU 以太网光猫场景建议显式配置 `mtu 1492 mru 1492`（未指定 `mtu` 时 LCP 默认按 1500 请求，MSS 兜底按 1492 计算）
- **动态多实例拨号（移除 `NUM_PPP = 128` 静态上限）**：每条 PPPoE 会话映射独立虚拟接口（支持 `name wan0` 自定义业务接口名），基于 VPP 动态 `pool` 与 `O(1)` `clib_bihash` 按可用主堆内存弹性扩容（单线程与双 worker 回归测试均已覆盖超过 128 路并发建链、在线动态扩池与回收）
- **DHCPv6 IA-NA / PD 零耦合集成**：运行时通过 `vlib_get_plugin_symbol` 动态解析 `dhcp_plugin.so` 的导出符号，`show pppoe client detail` 与 Binary API 直接呈现公网 IPv6 地址与下游 PD 委派前缀租约状态
- **会话持久化与退出可靠 PADT**：会话状态原子落盘；在 `rdma`、`af_packet`、`af_xdp` 等保留宿主机 Linux 内核 netdev 的驱动下，VPP 进程退出时直接经 raw `AF_PACKET` 套接字补发 PADT 确保局端即时释放在线状态（注：DPDK `vfio-pci` 直通网卡在宿主机内核无对应 netdev，退出阶段不发 raw PADT，但运行态 `del` / `stop` / `restart` 经 VPP 数据面发 PADT 不受影响）
- **精细化退避、抖动与重拨冷却**：
  - PADI 发现重试指数退避（`1s -> 2s -> 4s -> 8s -> 16s -> 30s`，上限 `30s`）；
  - PADR 请求重试指数退避（`1s -> 2s -> 4s -> 8s`，上限 `8s`，超 7 次自动回退重新发现）；
  - PAP/CHAP 鉴权失败独立指数退避（`30s -> 60s -> 120s -> 240s -> 300s`）；
  - 非鉴权断线（对端 PADT / LCP Echo 超时 / 手动 `restart`）走可配置重拨冷却 `cooldown`（**默认 `30s`**，范围 `1..300s`），并支持全局抖动 `set pppoe client backoff-jitter <0..0.5>` 消除重连风暴
- **全维度可观测性**：内置每客户端与全局孤儿控制帧环形历史（`show pppoe client history / summary / debug`），支持按报文类型、采纳结果与无 `Host-Uniq` 回退匹配原因精准过滤
- **完整回归测试与线速性能**：[10,530 行 Python 回归测试（PS 154，共 142 项回归测试）](https://github.com/Hi-Jiajun/vpp/blob/feat/pr-pppoeclient/test/test_pppoeclient.py)，覆盖单线程、双 worker 在线动态扩池与小 buffer 分片链式报文场景；单核转发 **27.78 Mpps**（PPPoE 路径仅 **36.4 cycles/包**），10G 网卡 4 流 TCP 实测 **9.23 Gbps**（详见 [性能基准测试](./docs/PERFORMANCE.md)）

## 🏗️ 架构概览

```mermaid
flowchart LR
  subgraph VPP["VPP Dataplane (userspace)"]
    direction TB
    HW["Physical NIC<br/>(DPDK / AF_XDP / RDMA)"]
    DISP["pppoeclient-dispatch<br/>(device-input arc)"]
    PPPoE["PPPoE Client<br/>(discovery + session fastpath)"]
    PPPoX["PPPoX & Native PPP Stack<br/>(LCP / PAP / CHAP-MD5 / IPCP / IPv6CP)"]
    DHCP["DHCP Plugin<br/>(DHCPv6 IA-NA / PD)<br/><i>dynamic symbol load</i>"]
    TUN["Virtual P2P if<br/>(wan0 / pppox0)"]
  end

  ISP["ISP BRAS<br/>(AC)"] <-- "PADI/PADO/PADR/PADS<br/>+ PPPoE Session" --> HW
  HW --> DISP --> PPPoE
  PPPoE <--> PPPoX
  PPPoX --> TUN
  DHCP -. "dhcp6_*_runtime()" .-> PPPoE
  TUN <--> UPPER["Upper-layer Routing & Linux-CP<br/>(ip4-unicast / ip6-unicast)"]
```

- **控制面与数据面解耦**：PPPoE 发现帧（`pppoeclient-discovery-input`）与原生 PPP 控制帧（`pppox-input`、表驱动 RFC 1661 FSM 及事件驱动 `tw_timer_wheel_1t_3w_1024sl_ov` 定时器）经 `vlib_handoff` 统一汇聚至 VPP 主线程（`thread 0`）无锁处理；会话期 IPv4/IPv6 数据包（`pppoeclient-session-input` / `pppoeclient-session-output`、VLAN/QinQ 封装剥离与 TCP MSS 钳制）在各 Worker 线程无锁并行转发。

## 🚀 快速上手（Quick Start）

### 1. 获取并安装预编译包

从 [Releases](https://github.com/Hi-Jiajun/vpp-pppoeclient/releases/latest) 下载对应发行版安装包（每次不可变发布均附带 `SHA256SUMS`、合规源码归档 `vpp-pppoeclient-source-*.tar.gz`、`SOURCE-SHA256SUMS` 与记录完整 `S/M/P/H` 溯源信息的 `PROVENANCE-MANIFEST.txt`）：

| 发行版 | 包格式 | 架构 | 插件安装目录 |
|---|---|---|---|
| Ubuntu 22.04 / 24.04 | `.deb` | `amd64` | `/usr/lib/x86_64-linux-gnu/vpp_plugins` |
| Debian 12 / 13 | `.deb` | `amd64` | `/usr/lib/x86_64-linux-gnu/vpp_plugins` |
| Fedora 43 | `.rpm` | `x86_64` | `/usr/lib64/vpp_plugins` |
| Rocky Linux 9 / RHEL 9 | `.rpm` | `x86_64` | `/usr/lib64/vpp_plugins` |

```bash
# 校验 SHA-256（推荐）
sha256sum -c SHA256SUMS --ignore-missing

# Debian / Ubuntu（实际文件名含宿主 H、插件 M、打包工程 P 与来源 S 短 SHA）
sudo apt install ./vpp-pppoeclient-plugins-v27.02-rc0-h*-m*-p*-s*-ubuntu24.04.amd64.deb

# Fedora / Rocky / RHEL
sudo dnf install ./vpp-pppoeclient-plugins-v27.02-rc0-h*-m*-p*-s*-fedora43.x86_64.rpm
```

> **宿主 VPP 版本匹配要求**：VPP 开发周期快照（如 `27.02-rc0~...`）不承诺跨提交插件 ABI 兼容。默认严格模式在 DEB/RPM 包元数据中以精确宿主版本区间（`vpp >= <exact>~` 且 `vpp <= <exact>`）约束版本（仅显式传入 `--loose-vpp-dep` 时放宽为同系列版本范围），并在包内 `/usr/share/doc/vpp-pppoeclient-plugins/PROVENANCE-MANIFEST.txt` 中完整记录 `S/M/P/H/T` 溯源提交；安装时请搭配与该清单 `HOST_VPP_COMMIT (H)` 一致的 `vpp` / `vpp-plugin-core` 运行时。
> 无输出设备类重命名守卫（Gerrit [`#46749`](https://gerrit.fd.io/r/c/vpp/+/46749) / `068fd58dc6`）与 DHCPv6 运行时状态导出（Gerrit [`#47868`](https://gerrit.fd.io/r/c/vpp/+/47868) / `a861b9c3b2`）均已正式合入官方 `FDio/vpp@master`，直接基于满足最低基线的官方主干编译即可开箱支持全部拨号、转发与 DHCPv6 IA-NA/PD 运行态观测，无需额外宿主补丁。

### 2. `/etc/vpp/startup.conf` 最小插件配置

```conf
plugins {
  plugin pppoeclient_plugin.so { enable }
  plugin dhcp_plugin.so { enable }      # 需要 DHCPv6 IA-NA / PD 时启用
  plugin linux_cp_plugin.so { enable }  # 需要同步接口与路由至 Linux 内核时启用
}
```

### 3. 常见拨号与双栈网关实战配置

#### 场景 A：物理口一步拨号与在线调参

> 注：`host-uniq` 必须为非 0 正整数（如 `1`）。

```bash
# 物理口置 UP 并一步创建拨号会话
vppctl set interface state GigabitEthernet0/8/0 up
vppctl create pppoe client GigabitEthernet0/8/0 host-uniq 1 name wan0 \
  username user@isp password secret mtu 1492 mru 1492 use-peer-dns add-default-route

# 运行时修改参数（例如将非鉴权断线重拨冷却从默认 30s 改为 45s，或关闭对端 DNS）
vppctl set pppoe client wan0 cooldown 45 no-use-peer-dns

# 查看会话概要、详情与控制帧历史
vppctl show pppoe client
vppctl show pppoe client detail
vppctl show pppoe client history

# 删除客户端
vppctl create pppoe client GigabitEthernet0/8/0 host-uniq 1 del
```

#### 场景 B：单层 VLAN 与双层 QinQ 子接口拨号

> **注意**：物理母口与创建出的 VLAN/QinQ 子接口**都必须执行 `set interface state <if> up`**，否则数据面会按 `LINK_DOWN` 丢弃发包。

```bash
# 单层 VLAN 100 拨号
vppctl set interface state GigabitEthernet0/8/0 up
vppctl create sub-interfaces GigabitEthernet0/8/0 100
vppctl set interface state GigabitEthernet0/8/0.100 up
vppctl create pppoe client GigabitEthernet0/8/0.100 host-uniq 1 name wan0 \
  username user@isp password secret mtu 1492 mru 1492 use-peer-dns add-default-route

# 双层 QinQ（外层 802.1ad S-VLAN 100 + 内层 802.1q C-VLAN 200）
vppctl create sub-interfaces GigabitEthernet0/8/0 100 dot1ad inner-dot1q 200 exact-match
vppctl set interface state GigabitEthernet0/8/0.100 up
vppctl create pppoe client GigabitEthernet0/8/0.100 host-uniq 2 name wan-qinq \
  username user2@isp password secret mtu 1492 mru 1492
```

#### 场景 C：IPv6CP + DHCPv6 IA-NA + DHCPv6-PD 家庭/企业双栈网关

```bash
# 1. 建立 PPPoE 双栈会话（add-default-route 同时启用 IPv4 与 IPv6 默认路由）
vppctl create pppoe client GigabitEthernet0/8/0.100 host-uniq 1 name wan0 \
  username user@isp password secret mtu 1492 mru 1492 use-peer-dns add-default-route

# 2. 在 wan0 上请求 WAN 口 IPv6 地址（IA-NA）与下游委派前缀（IA-PD）
vppctl dhcp6 client wan0
vppctl dhcp6 pd client wan0 prefix group home-pd

# 3. 将委派前缀自动分配给内网 LAN 口
vppctl set interface state GigabitEthernet0/9/0 up
vppctl set ip6 address GigabitEthernet0/9/0 prefix group home-pd ::1/64

# 4. 一键查看 PPPoE 会话 + IPv6CP + DHCPv6 IA-NA/PD 完整状态
vppctl show pppoe client detail
```

#### 场景 D：配合 `linux-cp` 映射 Linux 内核 `ppp0` 接口

> **避坑提示**：`pppox` 属于三层点对点虚拟接口（非以太网设备类），创建 LCP 接口对时**必须显式附带 `tun` 关键字**，否则 `linux-cp` 默认尝试创建二层 TAP 会直接报错拒绝。

```bash
vppctl lcp create wan0 host-if ppp0 tun
```

---

## 📖 CLI 与 Binary API 速查表

以下全部命令中，`<id>|<if>` 均可传入客户端池索引（如 `0`）、PPPoX 接口名（如 `wan0`、`pppox0`）或承载口名称：

| CLI 命令 | 用途说明 |
|---|---|
| `create pppoe client <if>\|sw-if-index <n> host-uniq <n> [name <ifname>] [ac-name <s>] [service-name <s>] [username <s>] [password <s>] [mtu <n>] [mru <n>] [timeout <n>] [use-peer-dns] [add-default-route\|add-default-route4\|add-default-route6] [del]` | 创建或删除 PPPoE 客户端实例 |
| `set pppoe client <id>\|<if> [ac-name <s>\|any] [service-name <s>\|any] [username <s>] [password <s>] [mtu <n>] [mru <n>] [timeout <n>] [cooldown <1..300>] [[no-]use-peer-dns] [[no-]add-default-route{,4,6}]` | 在线更新凭据、过滤条件、冷却时长与路由/DNS 策略 |
| `pppoe client restart <id>\|<if>` | 发送 PADT 断开当前会话并在冷却后重新拨号（亦可唤醒已 `stop` 的客户端） |
| `pppoe client stop <id>\|<if>` | 发送 PADT 主动下线并停留在管理静默态 |
| `show pppoe client` / `show pppoe client detail` | 查看全部客户端摘要表 / 含 IPv4、IPv6CP、DHCPv6 IA-NA/PD 的完整详情 |
| `show pppoe client debug [<id>\|<if>\|orphan] [...]` | 查看底层 `LCP/IPCP/IPv6CP` FSM 状态、协商 MTU/MRU、会话 VLAN 标签栈与原始 TLV |
| `show pppoe client history [<id>\|<if>\|orphan] [max-events <n>] [code pado\|pads\|padt] [parse-errors-only] [disposition ...] [match-reason ...]` | 按多维条件过滤查看最近控制报文逐条事件记录 |
| `show pppoe client summary [<id>\|<if>\|orphan] [...]` | 查看控制面收发统计与匹配归因汇总 |
| `clear pppoe client history <id>\|<if>\|orphan\|all` | 清空指定客户端、孤儿帧或全部控制历史记录 |
| `show pppoe client mtu` / `dns` / `session-time` / `backoff` | 专项巡检协商 MTU、对端 DNS、在线时长累计与退避冷却倒计时 |
| `clear pppoe client backoff {<id>\|<if>\|all} [immediate]` | 重置连续鉴权失败退避计数（加 `immediate` 立即重发 PADI） |
| `set pppoe client backoff-jitter <0..0.5>` | 设置全局退避随机抖动比例（兼容旧拼写 `set pppoeclient backoff-jitter`） |

**Binary API（`pppoeclient.api` `1.0.0`，安装于 `/usr/share/vpp/api/plugins/pppoeclient.api.json`）**：
提供 `pppoeclient_add_del`、`pppoeclient_set_options`、`pppoeclient_session_action`（`RESTART` / `STOP` / `OPEN`）、`pppoeclient_dump` / `pppoeclient_details`、`pppoeclient_control_history_dump` / `pppoeclient_control_history_clear` 共 5 组 RPC，可直接通过 GoVPP、Python `vpp_papi` 或 C VAPI 驱动。

---

## 🧱 从源码编译

### 最低兼容宿主 VPP 基线

本插件布局与上游 VPP `src/plugins/pppoeclient/` 同构，但**并不兼容任意历史 VPP 版本**。目标宿主 VPP 源码树须同时具备以下已合入 `FDio/vpp@master`（`v27.02-rc0` 开发主干）的契约：

1. **`VNET_LINK_ENCAP_PPP` 链路封装定义**（位于 `src/vnet/`，用于 `pppox` 三层点对点设备类）；
2. **接口重命名无输出设备类保护**（Gerrit [`#46749`](https://gerrit.fd.io/r/c/vpp/+/46749) / `068fd58dc6`，确保 `vnet_rename_interface()` 仅对存在 `tx_function` 或 `tx_fn_registrations` 的设备类重命名 TX/output 节点）；
3. **DHCPv6 运行态导出符号**（Gerrit [`#45674`](https://gerrit.fd.io/r/c/vpp/+/45674) / `0a143dac63` 与 [`#47868`](https://gerrit.fd.io/r/c/vpp/+/47868) / `a861b9c3b2`，由 `dhcp_plugin.so` 导出 `dhcp6_ia_na_client_get_runtime`、`dhcp6_pd_client_get_runtime`、`dhcp6_pd_client_get_active_prefix_runtime` 与 `dhcp6_pd_client_get_consumer_runtime`）。

### 清空目标插件目录并叠放编译

> **升级避坑（防旧文件残留）**：若 `~/src/vpp/src/plugins/pppoeclient/` 曾存放过早期版本，**务必先彻底清空该目标目录再复制**（下面示例通过 `rsync -a --delete` 自动清除多余旧文件），防止旧版 `pppox/pppd/` 或 `PROVENANCE.md` 残留导致构建污染或混合许可文件混入。

```bash
# 假设已有满足上述最低基线的 FD.io VPP 检出树位于 ~/src/vpp
git clone -b master https://github.com/Hi-Jiajun/vpp-pppoeclient.git
mkdir -p ~/src/vpp/src/plugins/pppoeclient
rsync -a --delete --exclude='.git' vpp-pppoeclient/ ~/src/vpp/src/plugins/pppoeclient/

cd ~/src/vpp
make install-dep

# 方式 A：极速构建（仅编译核心库与 ppp/dhcp/pppoeclient 插件，跳过外部 DPDK/RDMA 驱动构建，约 2 分钟）
cmake -G Ninja -S src -B build-plugin -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_SKIP_RPATH=ON \
  -DVPP_PLUGINS="ppp;dhcp;pppoeclient" \
  -DVPP_DRIVERS=none -DVPP_CRYPTO_ENGINES=none -DVPP_TOOLS=none -DVPP_TESTS=none
cmake --build build-plugin

# 方式 B：使用 main 分支的打包脚本产出 .deb / .rpm（需同时检出 main 分支与 master 插件源码树）
git clone -b main https://github.com/Hi-Jiajun/vpp-pppoeclient.git vpp-pppoeclient-packaging
./vpp-pppoeclient-packaging/scripts/build-binary-packages.sh --help
# 调用时通过 --plugin-source-dir 指向 master 检出目录（例如 vpp-pppoeclient/）
```

> `master` 分支仅镜像插件源码子树；许可证与合规文件（[`LICENSE`](./LICENSE)、[`NOTICE`](./NOTICE)、[`THIRD_PARTY_LICENSES.md`](./THIRD_PARTY_LICENSES.md)）位于 `main` 分支，正式 Release 另附带完整打包的合规源码归档 `vpp-pppoeclient-source-*.tar.gz` 与 `PROVENANCE-MANIFEST.txt`，再分发源码或二进制包时请一并保留。

---

## 🗂️ 双分支仓库结构与上游 Gerrit 进度

本仓库采用**双分支布局**解耦发布工程与纯代码历史：

```text
main 分支（工程门面与自动化打包）          master 分支（纯 Apache-2.0 插件源码子树，24 个源文件）
├── .github/workflows/                   ├── CMakeLists.txt / FEATURE.yaml
│   ├── ci.yml                           ├── pppoeclient.api / pppoeclient_api.c / pppoeclient_error.def
│   ├── mirror-from-upstream.yml         ├── pppoeclient.h / pppoeclient.c / node.c
│   └── auto-release.yml                 └── pppox/
├── scripts/                                 ├── pppox.h / pppox.c / pppox_error.def / node.c / cli.c
│   ├── build-binary-packages.sh             ├── ppp_proto.h / ppp_fsm.{h,c} / ppp_lcp.{h,c}
│   ├── verify-prebuilt-package.sh           └── ppp_auth.{h,c} / ppp_md5.{h,c} / ppp_ncp.{h,c}
│   ├── check-plugin-license.sh
│   ├── check-host-vpp-contract.sh
│   ├── check-release-absent.sh
│   ├── detect-vpp-version.sh
│   ├── compute-vpp-depends.sh
│   ├── compute-release-identity.sh
│   ├── resolve-git-commit.sh
│   ├── verify-source-provenance.sh
│   ├── package-source-archive.sh
│   ├── sync-master-snapshot.sh
│   ├── get-latest-fdio-stable-tag.sh
│   └── test-release-guards.sh
├── docs/PERFORMANCE{,_EN}.md
└── LICENSE / NOTICE / THIRD_PARTY_LICENSES.md
```

### FD.io Gerrit 上游合入进度

| Gerrit CL | 模块与主题 | 当前状态 |
|---|---|---|
| [`#45673`](https://gerrit.fd.io/r/c/vpp/+/45673) | `vppinfra: zero-initialize crypto contexts with const members` | **MERGED** (`da090867b2`) |
| [`#45674`](https://gerrit.fd.io/r/c/vpp/+/45674) | `dhcp: export DHCPv6 runtime state for PPPoE observability` | **MERGED** (`0a143dac63`) |
| [`#45677`](https://gerrit.fd.io/r/c/vpp/+/45677) | `linux-cp: tolerate missing neighbor on delete` | **MERGED** (`710b0bea14`) |
| [`#46749`](https://gerrit.fd.io/r/c/vpp/+/46749) | `interface: skip tx node rename for no-output device classes` | **MERGED** (`068fd58dc6`) |
| [`#47868`](https://gerrit.fd.io/r/c/vpp/+/47868) | `dhcp: export DHCPv6 runtime state getters` | **MERGED** (`a861b9c3b2`) |
| [`#45678`](https://gerrit.fd.io/r/c/vpp/+/45678) | `pppoeclient: add PPPoE client plugin` | **OPEN**（PS 154 纯 `Apache-2.0` 原生 PPP 控制面与动态池扩容加固，142 项回归测试覆盖单线程与双 worker 在线动态扩池） |
| [`#45675`](https://gerrit.fd.io/r/c/vpp/+/45675) / [`#47281`](https://gerrit.fd.io/r/c/vpp/+/47281) | DPDK MFIB 日志降级 / DHCPv6-PD 无 Link-Local 崩溃修复 | **OPEN**（独立关联补丁） |

[`mirror-from-upstream.yml`](./.github/workflows/mirror-from-upstream.yml) 每日定时检查上游 `src/plugins/pppoeclient` 根树哈希，仅在源码树内容实际变更时通过 `git commit-tree` 以 fast-forward 方式向 `master` 追加快照提交（永不重写历史）；正式发版与自动镜像解耦，仅在人工审批后手动运行 [`auto-release.yml`](./.github/workflows/auto-release.yml)（或手动触发镜像时显式开启 `trigger_release`）产出不可变 Release、6 发行版预编译包与合规源码归档。

## 💖 赞助 <sub>Sponsor</sub>

☕ 如果这个插件或发布包帮到你，欢迎请我喝杯咖啡  
<sub>If this plugin or the prebuilt packages helped you, feel free to buy me a coffee.</sub>

<img src="https://raw.githubusercontent.com/Hi-Jiajun/Hi-Jiajun/master/assets/generated/sponsors/wechat.svg" alt="WeChat sponsor QR" width="220" /> <img src="https://raw.githubusercontent.com/Hi-Jiajun/Hi-Jiajun/master/assets/generated/sponsors/alipay.svg" alt="Alipay sponsor QR" width="220" />

## 📜 License

本仓库（`main` 分支全部脚本/工作流/文档，以及 `master` 分支全部 24 个插件源码文件）均 100% 采用 [Apache-2.0](./LICENSE) 许可，已完全移除此前附带的第三方 `pppd` 代码，且插件产物 `pppoeclient_plugin.so` 自身零 `OpenSSL`（`libssl`/`libcrypto`）直接链接与动态库依赖。版权归属说明见 [`NOTICE`](./NOTICE)，第三方代码清退状态见 [`THIRD_PARTY_LICENSES.md`](./THIRD_PARTY_LICENSES.md)。

---

<sub>Built on top of [FD.io VPP](https://fd.io/). Not an FD.io official project.</sub>

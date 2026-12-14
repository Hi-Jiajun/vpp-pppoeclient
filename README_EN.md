# 🚀 VPP PPPoE Client Plugin

[![ci](https://img.shields.io/github/actions/workflow/status/Hi-Jiajun/vpp-pppoeclient/ci.yml?branch=main&style=flat-square&label=ci)](https://github.com/Hi-Jiajun/vpp-pppoeclient/actions/workflows/ci.yml)
[![stars](https://img.shields.io/github/stars/Hi-Jiajun/vpp-pppoeclient?style=flat-square&logo=github&label=stars)](https://github.com/Hi-Jiajun/vpp-pppoeclient/stargazers)
[![forks](https://img.shields.io/github/forks/Hi-Jiajun/vpp-pppoeclient?style=flat-square&logo=github&label=forks)](https://github.com/Hi-Jiajun/vpp-pppoeclient/network/members)
[![release](https://img.shields.io/github/v/release/Hi-Jiajun/vpp-pppoeclient?style=flat-square&label=release)](https://github.com/Hi-Jiajun/vpp-pppoeclient/releases/latest)
[![license](https://img.shields.io/github/license/Hi-Jiajun/vpp-pppoeclient?style=flat-square&label=license)](./LICENSE)

> **📄 Where is the source code?**
> This `main` branch holds the documentation, license notices, packaging scripts, and GitHub Actions workflows. **The plugin C source tree lives on the [`master` branch](https://github.com/Hi-Jiajun/vpp-pppoeclient/tree/master)** (its root is `CMakeLists.txt`, `pppoeclient.c`, `node.c`, `pppox/`, mirroring VPP's `src/plugins/pppoeclient/` layout), automatically synced from [`Hi-Jiajun/vpp@feat/pr-pppoeclient`](https://github.com/Hi-Jiajun/vpp/tree/feat/pr-pppoeclient/src/plugins/pppoeclient) for FD.io Gerrit review.

A high-performance userspace PPPoE client plugin for the [FD.io VPP](https://fd.io/) dataplane — implementing RFC 2516 discovery and session lifecycle, PAP/CHAP-MD5 authentication, IPCP / IPv6CP dual-stack negotiation, DHCPv6 IA-NA / PD prefix delegation observability, VLAN / QinQ / wildcard sub-interface auto-learning, and TCP MSS clamping.

🌏 **[中文 README →](./README.md)**

---

## ✨ Highlights

- **Pure Apache-2.0 userspace-native**: runs entirely inside VPP's vectorized dataplane with a clean-room `vppinfra` PPP control plane (RFC 1661/1334/1994/1321/1332/1877/5072), zero third-party `pppd` source code, and **zero direct `OpenSSL` (`libssl`/`libcrypto`) link or dynamic library dependency in `pppoeclient_plugin.so` itself** (compatible with `-DVPP_CRYPTO_ENGINES=none` and strictly verified via `readelf`)
- **Single consolidated plugin & event-driven timers**: PPPoE discovery and the native PPPoX control plane (LCP, PAP, CHAP-MD5, self-contained RFC 1321 MD5, IPCP, IPv6CP, credentials up to 255 bytes) ship as a single `pppoeclient_plugin.so`, scheduled by a single `tw_timer_wheel_1t_3w_1024sl_ov` with zero polling when idle
- **VLAN / QinQ & wildcard sub-interfaces**: native single-tag Dot1Q, double-tag QinQ (`802.1ad` + `802.1q`), and wildcard / `default` sub-interface session VLAN auto-learning with `O(1)` bihash dispatch; coexists cleanly with VPP's server-side `pppoe_plugin.so`
- **TCP MSS clamping & MTU control**: clamps IPv4/IPv6 TCP SYN MSS in the dataplane to prevent fragmentation; on standard 1500-MTU Ethernet WAN links, pass `mtu 1492 mru 1492` explicitly (when `mtu` is omitted, LCP defaults to 1500 while TCP MSS fallback uses 1492)
- **Dynamic multi-session scaling (removed static `NUM_PPP = 128` cap)**: each PPPoE session creates a dedicated virtual interface (customizable via `name wan0`), backed by VPP dynamic `pool` and `O(1)` `clib_bihash` storage bounded only by available VPP main heap memory (verified beyond 128 concurrent sessions and live pool growth under both single-thread and dual-worker regression tests)
- **Decoupled DHCPv6 IA-NA / PD integration**: resolves `dhcp_plugin.so` runtime symbols dynamically via `vlib_get_plugin_symbol` with zero hard link-time dependency, exposing WAN IPv6 addresses and delegated prefixes directly in `show pppoe client detail` and Binary API dumps
- **Session persistence & reliable exit PADT**: persists session ID and AC MAC atomically; on drivers backed by a host Linux netdev (`rdma`, `af_packet`, `af_xdp`), VPP exit transmits raw `AF_PACKET` PADT frames directly so ISP BRAS peers release sessions immediately (note: DPDK `vfio-pci` interfaces have no host kernel netdev during process teardown, while runtime `del` / `stop` / `restart` always send PADT through the VPP dataplane)
- **Granular backoff, jitter & rediscovery cooldown**:
  - PADI discovery exponential backoff (`1s -> 2s -> 4s -> 8s -> 16s -> 30s`, cap `30s`);
  - PADR request exponential backoff (`1s -> 2s -> 4s -> 8s`, cap `8s`, falling back to discovery after 7 retries);
  - Dedicated PAP/CHAP auth-failure exponential backoff (`30s -> 60s -> 120s -> 240s -> 300s`);
  - Configurable `cooldown` (**default `30s`**, range `1..300s`) for non-auth disconnects (peer PADT, LCP Echo timeout, operator `restart`), plus global `set pppoe client backoff-jitter <0..0.5>` to prevent reconnection storms
- **Rich observability**: per-client and orphan control-frame ring buffers (`show pppoe client history / summary / debug`) filterable by code, disposition, parse error, and Host-Uniq-less fallback match reason
- **Comprehensive tests & line-rate performance**: [10,530-line Python regression suite (PS 154, 142 regression tests)](https://github.com/Hi-Jiajun/vpp/blob/feat/pr-pppoeclient/test/test_pppoeclient.py) covering single-thread, dual-worker live pool growth, and small-buffer chained-packet paths; **27.78 Mpps** single-core forwarding (**36.4 cycles/packet** for the PPPoE path) and **9.23 Gbps** 4-stream TCP over 10G — see [Performance Benchmarks](./docs/PERFORMANCE_EN.md)

## 🏗️ Architecture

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

- **Control/dataplane split**: PPPoE discovery (`pppoeclient-discovery-input`) and native PPP control packets (`pppox-input`, table-driven RFC 1661 FSM, and event-driven `tw_timer_wheel_1t_3w_1024sl_ov` timers) hand off via `vlib_handoff` to the VPP main thread (`thread 0`) without locks, while established session traffic (`pppoeclient-session-input` / `pppoeclient-session-output`, VLAN/QinQ encap/decap, and TCP MSS clamping) runs locklessly in parallel across worker threads.

## 🚀 Quick Start

### 1. Install a prebuilt package

Download the package for your distribution from [Releases](https://github.com/Hi-Jiajun/vpp-pppoeclient/releases/latest) (every immutable release ships with `SHA256SUMS`, the compliant source archive `vpp-pppoeclient-source-*.tar.gz`, `SOURCE-SHA256SUMS`, and `PROVENANCE-MANIFEST.txt` recording full `S/M/P/H` provenance):

| Distribution | Format | Arch | Plugin install path |
|---|---|---|---|
| Ubuntu 22.04 / 24.04 | `.deb` | `amd64` | `/usr/lib/x86_64-linux-gnu/vpp_plugins` |
| Debian 12 / 13 | `.deb` | `amd64` | `/usr/lib/x86_64-linux-gnu/vpp_plugins` |
| Fedora 43 | `.rpm` | `x86_64` | `/usr/lib64/vpp_plugins` |
| Rocky Linux 9 / RHEL 9 | `.rpm` | `x86_64` | `/usr/lib64/vpp_plugins` |

```bash
# Verify SHA-256 checksums (recommended)
sha256sum -c SHA256SUMS --ignore-missing

# Debian / Ubuntu (asset names encode host H, plugin M, packaging P, and source S short SHAs)
sudo apt install ./vpp-pppoeclient-plugins-v27.02-rc0-h*-m*-p*-s*-ubuntu24.04.amd64.deb

# Fedora / Rocky / RHEL
sudo dnf install ./vpp-pppoeclient-plugins-v27.02-rc0-h*-m*-p*-s*-fedora43.x86_64.rpm
```

> **Host VPP ABI matching**: VPP development snapshots (`27.02-rc0~...`) do not guarantee binary plugin ABI stability across commits. Default strict mode enforces an exact host VPP version window (`vpp >= <exact>~` and `vpp <= <exact>`) in DEB/RPM package metadata (pass `--loose-vpp-dep` only if you explicitly want a series-wide range) and records full `S/M/P/H/T` commit provenance in `/usr/share/doc/vpp-pppoeclient-plugins/PROVENANCE-MANIFEST.txt`; install alongside a `vpp` / `vpp-plugin-core` runtime built from the matching `HOST_VPP_COMMIT (H)`.
> Both the no-output TX node rename guard (Gerrit [`#46749`](https://gerrit.fd.io/r/c/vpp/+/46749) / `068fd58dc6`) and the DHCPv6 runtime state exports (Gerrit [`#47868`](https://gerrit.fd.io/r/c/vpp/+/47868) / `a861b9c3b2`) are merged in official `FDio/vpp@master`, so building against a host checkout meeting the minimum baseline below works out of the box with full DHCPv6 IA-NA/PD runtime observability and zero extra host patches.

### 2. Minimal `/etc/vpp/startup.conf`

```conf
plugins {
  plugin pppoeclient_plugin.so { enable }
  plugin dhcp_plugin.so { enable }      # optional: required for DHCPv6 IA-NA / PD
  plugin linux_cp_plugin.so { enable }  # optional: mirror interfaces/routes into Linux
}
```

### 3. Practical Gateway Configuration Recipes

#### Recipe A: Single-step physical interface dial-up & live tuning

> Note: `host-uniq` must be a non-zero positive integer (for example `1`).

```bash
# Bring the parent interface up and dial in one command
vppctl set interface state GigabitEthernet0/8/0 up
vppctl create pppoe client GigabitEthernet0/8/0 host-uniq 1 name wan0 \
  username user@isp password secret mtu 1492 mru 1492 use-peer-dns add-default-route

# Live update options (e.g. change non-auth cooldown from default 30s to 45s)
vppctl set pppoe client wan0 cooldown 45 no-use-peer-dns

# Inspect session state and control history
vppctl show pppoe client
vppctl show pppoe client detail
vppctl show pppoe client history

# Delete the client
vppctl create pppoe client GigabitEthernet0/8/0 host-uniq 1 del
```

#### Recipe B: Single-VLAN & double-tag QinQ sub-interface dial-up

> **Important**: Both the parent port and the VLAN/QinQ sub-interface **must be set `up`** (`set interface state <if> up`), otherwise outbound frames are dropped with `LINK_DOWN`.

```bash
# Single Dot1Q VLAN 100
vppctl set interface state GigabitEthernet0/8/0 up
vppctl create sub-interfaces GigabitEthernet0/8/0 100
vppctl set interface state GigabitEthernet0/8/0.100 up
vppctl create pppoe client GigabitEthernet0/8/0.100 host-uniq 1 name wan0 \
  username user@isp password secret mtu 1492 mru 1492 use-peer-dns add-default-route

# Double-tag QinQ (outer 802.1ad S-VLAN 100 + inner 802.1q C-VLAN 200)
vppctl create sub-interfaces GigabitEthernet0/8/0 100 dot1ad inner-dot1q 200 exact-match
vppctl set interface state GigabitEthernet0/8/0.100 up
vppctl create pppoe client GigabitEthernet0/8/0.100 host-uniq 2 name wan-qinq \
  username user2@isp password secret mtu 1492 mru 1492
```

#### Recipe C: Dual-stack IPv6CP + DHCPv6 IA-NA + DHCPv6-PD gateway

```bash
# 1. Dial dual-stack PPPoE (add-default-route installs both IPv4 and IPv6 default routes)
vppctl create pppoe client GigabitEthernet0/8/0.100 host-uniq 1 name wan0 \
  username user@isp password secret mtu 1492 mru 1492 use-peer-dns add-default-route

# 2. Request WAN IPv6 address (IA-NA) and delegated prefix (IA-PD) on wan0
vppctl dhcp6 client wan0
vppctl dhcp6 pd client wan0 prefix group home-pd

# 3. Assign a /64 from the delegated prefix group onto a downstream LAN interface
vppctl set interface state GigabitEthernet0/9/0 up
vppctl set ip6 address GigabitEthernet0/9/0 prefix group home-pd ::1/64

# 4. View unified PPPoE + IPv6CP + DHCPv6 IA-NA/PD lease status
vppctl show pppoe client detail
```

#### Recipe D: Mirroring `wan0` into Linux via `linux-cp`

> **Pitfall note**: Because `pppox` is a Layer-3 point-to-point interface class rather than Ethernet, **you must pass `tun`** to `lcp create` (omitting `tun` attempts to create an Ethernet TAP and fails).

```bash
vppctl lcp create wan0 host-if ppp0 tun
```

---

## 📖 CLI & Binary API Reference

Across all commands below, `<id>|<if>` accepts a client pool index (`0`), a PPPoX interface name (`wan0`, `pppox0`), or the bound Ethernet/sub-interface name:

| CLI Command | Description |
|---|---|
| `create pppoe client <if>\|sw-if-index <n> host-uniq <n> [name <ifname>] [ac-name <s>] [service-name <s>] [username <s>] [password <s>] [mtu <n>] [mru <n>] [timeout <n>] [use-peer-dns] [add-default-route\|add-default-route4\|add-default-route6] [del]` | Create or delete a PPPoE client session |
| `set pppoe client <id>\|<if> [ac-name <s>\|any] [service-name <s>\|any] [username <s>] [password <s>] [mtu <n>] [mru <n>] [timeout <n>] [cooldown <1..300>] [[no-]use-peer-dns] [[no-]add-default-route{,4,6}]` | Update credentials, AC/service filters, cooldown, or route/DNS flags live |
| `pppoe client restart <id>\|<if>` | Send PADT and redial after cooldown (also wakes a previously `stop`ped client) |
| `pppoe client stop <id>\|<if>` | Send PADT and hold the client administratively stopped |
| `show pppoe client` / `show pppoe client detail` | Show compact session table / full IPv4, IPv6CP, and DHCPv6 IA-NA/PD details |
| `show pppoe client debug [<id>\|<if>\|orphan] [...]` | Show low-level `LCP/IPCP/IPv6CP` FSM states, negotiated MTU/MRU, learned VLAN stack, and raw TLV hex |
| `show pppoe client history [<id>\|<if>\|orphan] [max-events <n>] [code pado\|pads\|padt] [parse-errors-only] [disposition ...] [match-reason ...]` | Inspect recent control/discovery events with multi-field filters |
| `show pppoe client summary [<id>\|<if>\|orphan] [...]` | Show aggregated control-plane counters and match reasons |
| `clear pppoe client history <id>\|<if>\|orphan\|all` | Clear per-client, orphan, or all control-plane event history |
| `show pppoe client mtu` / `dns` / `session-time` / `backoff` | Focused views for negotiated MTU, peer DNS, uptime totals, and backoff timers |
| `clear pppoe client backoff {<id>\|<if>\|all} [immediate]` | Reset auth-failure backoff state (`immediate` triggers PADI right away) |
| `set pppoe client backoff-jitter <0..0.5>` | Configure global retry jitter fraction (legacy `set pppoeclient backoff-jitter` alias also accepted) |

**Binary API (`pppoeclient.api` `1.0.0`, installed at `/usr/share/vpp/api/plugins/pppoeclient.api.json`)**:
Exposes `pppoeclient_add_del`, `pppoeclient_set_options`, `pppoeclient_session_action` (`RESTART` / `STOP` / `OPEN`), `pppoeclient_dump` / `pppoeclient_details`, and `pppoeclient_control_history_dump` / `pppoeclient_control_history_clear` for GoVPP, Python `vpp_papi`, and C VAPI clients.

---

## 🧱 Build from Source

### Minimum Compatible Host VPP Baseline

The `master` branch mirrors VPP's `src/plugins/pppoeclient/` layout, but **it is not compatible with arbitrary older VPP trees**. The target host VPP checkout must include all three contracts merged in `FDio/vpp@master` (`v27.02-rc0` development series):

1. **`VNET_LINK_ENCAP_PPP` link encapsulation** in `src/vnet/` (used by the Layer-3 `pppox` device class);
2. **No-output device class interface rename guard** (Gerrit [`#46749`](https://gerrit.fd.io/r/c/vpp/+/46749) / `068fd58dc6`, guarding `vlib_node_rename()` inside `vnet_rename_interface()` by `dev_class->tx_function || dev_class->tx_fn_registrations`);
3. **DHCPv6 runtime state getter exports** (Gerrit [`#45674`](https://gerrit.fd.io/r/c/vpp/+/45674) / `0a143dac63` and [`#47868`](https://gerrit.fd.io/r/c/vpp/+/47868) / `a861b9c3b2`, exporting `dhcp6_ia_na_client_get_runtime`, `dhcp6_pd_client_get_runtime`, `dhcp6_pd_client_get_active_prefix_runtime`, and `dhcp6_pd_client_get_consumer_runtime` from `dhcp_plugin.so`).

### Clean Sync and Build

> **Upgrade safety (prevent stale files)**: If `~/src/vpp/src/plugins/pppoeclient/` previously held an older revision, **always empty the destination plugin directory before copying** (`rsync -a --delete` below removes extraneous files automatically) so legacy `pppox/pppd/` files or `PROVENANCE.md` cannot linger in the build tree.

```bash
# Assuming an FD.io VPP checkout at ~/src/vpp meeting the minimum baseline above
git clone -b master https://github.com/Hi-Jiajun/vpp-pppoeclient.git
mkdir -p ~/src/vpp/src/plugins/pppoeclient
rsync -a --delete --exclude='.git' vpp-pppoeclient/ ~/src/vpp/src/plugins/pppoeclient/

cd ~/src/vpp
make install-dep

# Option A: Fast minimal CMake build (~2 minutes, skips external DPDK/RDMA drivers)
cmake -G Ninja -S src -B build-plugin -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_SKIP_RPATH=ON \
  -DVPP_PLUGINS="ppp;dhcp;pppoeclient" \
  -DVPP_DRIVERS=none -DVPP_CRYPTO_ENGINES=none -DVPP_TOOLS=none -DVPP_TESTS=none
cmake --build build-plugin

# Option B: Package into .deb / .rpm using the packaging script from the `main` branch
git clone -b main https://github.com/Hi-Jiajun/vpp-pppoeclient.git vpp-pppoeclient-packaging
./vpp-pppoeclient-packaging/scripts/build-binary-packages.sh --help
# Pass --plugin-source-dir pointing at the `master` checkout (for example vpp-pppoeclient/)
```

> The `master` branch mirrors the plugin sources only; the license files ([`LICENSE`](./LICENSE), [`NOTICE`](./NOTICE), [`THIRD_PARTY_LICENSES.md`](./THIRD_PARTY_LICENSES.md)) live on `main`, and every formal Release additionally publishes a self-contained compliant source tarball `vpp-pppoeclient-source-*.tar.gz` plus `PROVENANCE-MANIFEST.txt` — retain them alongside any source or binary redistribution.

---

## 🗂️ Repository Layout & Upstream Gerrit Status

This repository uses a **two-branch layout** separating release tooling from pure plugin commit history:

```text
main branch (packaging, CI & docs)       master branch (pure Apache-2.0 plugin subtree, 24 source files)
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

### FD.io Gerrit Upstreaming Progress

| Gerrit CL | Subject | Status |
|---|---|---|
| [`#45673`](https://gerrit.fd.io/r/c/vpp/+/45673) | `vppinfra: zero-initialize crypto contexts with const members` | **MERGED** (`da090867b2`) |
| [`#45674`](https://gerrit.fd.io/r/c/vpp/+/45674) | `dhcp: export DHCPv6 runtime state for PPPoE observability` | **MERGED** (`0a143dac63`) |
| [`#45677`](https://gerrit.fd.io/r/c/vpp/+/45677) | `linux-cp: tolerate missing neighbor on delete` | **MERGED** (`710b0bea14`) |
| [`#46749`](https://gerrit.fd.io/r/c/vpp/+/46749) | `interface: skip tx node rename for no-output device classes` | **MERGED** (`068fd58dc6`) |
| [`#47868`](https://gerrit.fd.io/r/c/vpp/+/47868) | `dhcp: export DHCPv6 runtime state getters` | **MERGED** (`a861b9c3b2`) |
| [`#45678`](https://gerrit.fd.io/r/c/vpp/+/45678) | `pppoeclient: add PPPoE client plugin` | **OPEN** (PS 154 pure `Apache-2.0` native PPP control plane and dynamic pool growth hardening, 142 regression tests across single-thread and dual-worker suites) |
| [`#45675`](https://gerrit.fd.io/r/c/vpp/+/45675) / [`#47281`](https://gerrit.fd.io/r/c/vpp/+/47281) | DPDK MFIB debug log level / DHCPv6-PD crash fix without link-local | **OPEN** (independent companion fixes) |

[`mirror-from-upstream.yml`](./.github/workflows/mirror-from-upstream.yml) checks the upstream `src/plugins/pppoeclient` root tree hash daily and appends a fast-forward snapshot commit to `master` via `git commit-tree` only when the tree hash actually changes (never rewriting history). Formal publishing is decoupled from scheduled mirroring: [`auto-release.yml`](./.github/workflows/auto-release.yml) runs only on explicit manual dispatch (or manual mirror dispatch with `trigger_release=true`) to publish immutable Releases, 6 distro packages, and the compliant source archive.

## 💖 Sponsor <sub>赞助</sub>

☕ If this plugin or the prebuilt packages helped you, feel free to buy me a coffee.  
<sub>如果这个插件或发布包帮到你，欢迎请我喝杯咖啡。</sub>

<img src="https://raw.githubusercontent.com/Hi-Jiajun/Hi-Jiajun/master/assets/generated/sponsors/wechat.svg" alt="WeChat sponsor QR" width="220" /> <img src="https://raw.githubusercontent.com/Hi-Jiajun/Hi-Jiajun/master/assets/generated/sponsors/alipay.svg" alt="Alipay sponsor QR" width="220" />

## 📜 License

This entire repository (all scripts, workflows, and docs on `main`, as well as all 24 plugin source files on `master`) is 100% licensed under [Apache-2.0](./LICENSE), with all third-party `pppd`-derived files removed and zero direct `OpenSSL` (`libssl`/`libcrypto`) link or dynamic library dependency in `pppoeclient_plugin.so` itself. See [`NOTICE`](./NOTICE) for copyright attributions and [`THIRD_PARTY_LICENSES.md`](./THIRD_PARTY_LICENSES.md) for the third-party code removal summary.

---

<sub>Built on top of [FD.io VPP](https://fd.io/). Not an FD.io official project.</sub>

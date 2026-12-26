# bridger-ng

面向 OpenWrt 25.12（Linux 6.12）的 Linux bridge 单播二层转发加速器。

网桥本身继续负责源地址学习、泛洪、隔离、STP 和常规转发；`bridger-ng` 只监听内核拓扑与 FDB，对已确认可直转的单播流建立快路径，未命中或失效时直接交还内核。

## 工作原理

```text
报文 → TC eBPF（每核 L1 快表 → 256 槽流表）→ bpf_redirect()
          └─ 未命中 → 4 KiB Ringbuf → bridger-ng（查 FDB / 校验拓扑）
                                          ├→ 更新 eBPF 流表
                                          └→ 同步下发 TC Flower（skip_sw 硬件卸载）
```

- **数据面（`bpf/forward.c`）**：挂载在网桥端口 ingress 与网桥设备 egress，处理无标签及单层 802.1Q 单播帧；跳过组播/广播、ARP、EAPOL、ICMPv6 ND、802.1ad 与叠标签。
- **控制面（`src/`）**：
  - 异步 RTNetlink 通知通道（带内核 cBPF 过滤非桥邻居事件）接收链路、VLAN 与 FDB 变化，及时撤销失效流；
  - 同步 RTNetlink 命令通道执行拓扑同步、FDB 查询与 TC 操作；
  - 控制面共用 256 个单向流槽，按完整流键去重，同一网桥和 VID 下可复用已验证的 FDB 端点。VLAN 成员按属性相同的连续区间保存；
  - 满表时新可加速流可替换 `FLOW_PASS` 负缓存槽，不会淘汰已有加速流。只有全部 256 槽都在加速时，eBPF 才暂停未命中上报；释放槽位后恢复。
- **硬件卸载（`src/net/offload.c`）**：端口间普通单播流自动尝试下发 TC Flower（`skip_sw`），失败不影响 eBPF 软件加速。DSA 端口优先尝试在 conduit 卸载，失败后回退用户端口；通过 sysfs 识别 `mt7530-mdio` / `mt7530-mmio` 以在 conduit 上还原被剥离的 PVID。

## 依赖与构建

- 目标环境：OpenWrt 25.12（Linux 6.12）、`libnl-tiny`、`libbpf >= 1.5`、`libubox`、`libubus`、`libuci`
- 内核模块：`kmod-sched-core`、`kmod-sched-bpf`、`kmod-sched-flower`，带 VLAN 改标硬件卸载需 `kmod-sched-act-vlan`
- 工具链：Meson >= 1.3（C23）与支持 BPF 的 Clang

使用工作区 OpenWrt SDK 构建：

```sh
make -C sdk package/bridger/compile
```

产物为 `/usr/sbin/bridger-ng` 与 `/lib/bpf/bridger-ng-bpf.o`，两者共享流表和缓存状态 ABI，升级时须配套更新。OpenWrt 服务名、UCI 包名和 ubus 对象名均为 `bridger`。

## 配置与运行

配置文件：`/etc/config/bridger`

```text
config defaults
	option bridge_local_tx '1'   # 加速本机经网桥发出的单播流量
	option bridge_local_rx '1'   # 加速发往网桥本机的单播流量
	# list blacklist 'lan*'      # 按网卡名或网桥名通配符排除加速
```

两个开关按 libuci 的布尔值规则解析：`1`、`true` 开启，`0`、`false` 关闭。未配置、值无法识别或使用 `list` 时，默认开启。

黑名单可用多条 `list blacklist`，每条一个模式；也可以写成 `option blacklist 'lan1 lan2 wlan*'`，用空格或制表符分隔多个模式。空项会被忽略。

- 重载配置：`/etc/init.d/bridger reload`（内部调用 `ubus call bridger reload`）
- 调试日志：手动运行 `bridger-ng -d` 输出到 stderr

## 边界与注意事项

- **不加速的场景**：启用 MST 的网桥、启用 `vlan_tunnel` 的端口、802.1ad 及叠标签帧。
- **TC 独占位置**：可与其他服务共享 `clsact`，但 chain 0 的以下位置由 `bridger-ng` 独占，启动时会直接清理该位置遗留规则：
  - 优先级 `0xbb00`，handle `0x627267`（BPF）
  - 优先级 `0xbb03`（Flower 整链）
- **硬件匹配粒度**：MTK PPE 等硬件二层流仅按源/目的 MAC 与可见 VID 匹配（不区分入口和上层协议）。硬件流建立后，匹配的单播 ARP / ICMPv6 ND 也会由硬件转发，可能导致 FDB 老化后短暂回到网桥重新建流；多桥或不同 PVID 共用相同 MAC+VID 时需确认硬件能力。

## 目录结构

| 路径 | 职责 |
|---|---|
| `bpf/forward.c` | TC eBPF 数据面（热缓存、流表转发、VLAN 改标、未命中发现） |
| `include/` | 用户态与 eBPF 共享的流表 ABI |
| `src/bridge/` | 网卡/VLAN 拓扑、FDB 查询、流决策与槽位管理 |
| `src/net/` | 同步/异步 RTNetlink、BPF 加载、TC 挂载与 Flower 卸载 |
| `src/config/` | UCI 配置读取与 `ubus` 重载接口 |
| `openwrt/` | OpenWrt 包配方、默认配置与 procd 脚本 |

# bridger-ng

只加速 Linux bridge 已允许的单向二层转发。网桥负责源学习、隔离、泛洪和常规
转发；不能确认直转条件时交还内核。服务不指定上游、不代理客户端地址、不写 FDB。

```text
UCI / ubus → 配置 ───→ 设备拓扑 → TC 挂载
RTNetlink ───────────→ 拓扑 / FDB → Flow ← 发现环 ← TC eBPF
                                    ├→ 软件 Map（同步）
                                    └→ Flower / PPE（异步）
```

设备拓扑决定哪些端口需要入口程序、哪些桥需要本机 TX 出口程序。TC 挂载模块负责
扫描、确认、重试与撤销。Flow 只读查询 FDB，按桥、入口和出口实例跟踪依赖；
硬件规则单独跟踪实际安装设备和撤销进度，失败不影响软件转发。

**升级前**先将所需隔离策略交由网桥或防火墙实施，再完整停止旧服务，确认旧挂载
已撤销。新版不提供 Fixed Port、MAT、`set_device_config` 或 `mat_status`；
不会清理旧版在 `0xba00`、`0xba10` 上的过滤器。不要同时运行两个版本。

## 目录

| 路径 | 职责 |
|---|---|
| `src/` | 守护进程入口、生命周期和调试输出 |
| `src/config/` | UCI 基础配置、命名黑名单和 ubus 接口 |
| `src/bridge/` | 设备拓扑、VLAN、FDB 查询和转发决策 |
| `src/net/` | RTNetlink、TC 挂载、普通 BPF 加载和 Flower 卸载 |
| `bpf/` | 解析单播帧、发现候选、执行快表动作 |
| `include/` | 守护进程与 eBPF 共用的 ABI |
| `openwrt/` | 包配方、默认配置和 procd 脚本 |

## 构建

本工作区的 `sdk/package/bridger/Makefile` 已引用 `bridger-ng/openwrt/Makefile`。
在工作区根目录使用已准备好的 OpenWrt SDK 构建：

```sh
make -C sdk package/bridger/compile
```

构建目标路径取决于配方所在目录，包名和可执行文件名均为 `bridger-ng`。在其他 SDK 中，
可将 `bridger-ng/openwrt/` 软链接到 SDK 的 `package/bridger-ng`，或从该目录的
Makefile 引入包配方。选择 `CONFIG_PACKAGE_bridger-ng`，不要同时安装 `bridger`。
服务名、ubus 对象和 UCI 配置名仍为 `bridger`。

守护进程使用 Meson ≥ 1.3 和 C23，依赖 libnl-tiny、libbpf ≥ 1.5、libubox、
libubus 和 libuci。`bridger-ng-bpf.o` 由支持 BPF 的 Clang 单独编译。
Meson 的 `debug` 构建为用户态代码启用 ASan 和 LSan，要求目标工具链能链接
`-fsanitize=address,leak`。当前工作区的 AArch64/musl SDK 缺少该运行库。

## 普通决策容量

全进程共用 256 个单向决策槽，包括交给 Linux 正常处理的决策及尚未完成撤销的槽。
满表不淘汰，不为新键查询 FDB，也不排队等待。新通信继续走 Linux bridge；
失效事件释放槽位后，后续通信才会重新触发发现。
一个 8 KiB 通知环上报未命中键，每轮最多消费 32 条。加载后释放 libbpf 对象，
仅保留运行所需的程序和 Map FD。`candidates` LRU 由 BPF 程序引用，不出现在
守护进程的 `/proc/PID/fdinfo` 中。对比内存时按程序关联的 Map ID 去重统计。

普通加速只处理无标签和单层 802.1Q 帧。802.1ad 和叠标签流量交给内核，不写普通快表。
已有设备失效时丢弃未决查询的等待者，后续流量可重新发现；正式决策仍按依赖精确撤销。

启用 MST 的桥不做普通加速或 PPE 卸载：内核未必逐 VLAN 通知转发状态变化。

## 硬件卸载边界

所有桥上的普通转发决策都按方向自动评估卸载资格，无需配置 PPE。
启动清理旧 Flower 期间不安装新硬件规则。
端口间的普通单播决策先写入 eBPF，再异步提交硬件专用的 TC Flower 规则
（`skip_sw`）。硬件命中时直接转发，驱动拒绝、规则未就绪或未命中时仍可走
eBPF。不按有线/无线方向、桥是否启用 VLAN filtering 或其他端口的 PVID 预测
硬件能力。本机收发不参与硬件卸载。
DSA 入口优先尝试 conduit；明确拒绝后再尝试用户端口，结果不确定时先核验旧规则。

启用 802.1Q 过滤时，部分 DSA 驱动会在用户端口前移除匹配 PVID 的标签。
设备发现层通过 sysfs 识别此行为（当前为 `mt7530-mdio`、`mt7530-mmio`）。
仅在这些端口收到无标签帧时，conduit 上的 Flower 规则才还原 PVID 匹配，
先 POP，再按出口需要 PUSH。软件快表和用户端口规则仍按原始观察值匹配。

其他情况下，Flower 匹配收到的标签层数和单层 802.1Q VID，按出口动作提交 POP、PUSH 或
MODIFY，后接端口重定向。标签操作需要内核支持 `act_vlan`
（OpenWrt 的 `kmod-sched-act-vlan`）。缺少支持时保留软件决策。

**部署前须核实硬件匹配范围。** 例如 MTK PPE 可能只按源/目的 MAC 和可见 VID
匹配，不区分入口，且无标签与 VID 0 共用父键。不同桥、不同 PVID、802.1ad、
叠标签和 DSA 特殊标签可能导致错误转发或标签丢失。程序防止同一父键重复安装，
但不能保证硬件区分所有实际报文。安装 ACK 不代表硬件命中或匹配语义等价。

## TC 所有权

遇到已存在的 qdisc 会先核实类型；传统 ingress 不等于 clsact，不会被替换。
可与其他管理器共享 clsact，但须为 bridger 保留 chain 0 的以下过滤器位置：
端口入口和桥出口 BPF 使用优先级 `0xbb00`
和 handle `0x627267`；入口 Flower 使用优先级 `0xbb03` 和每次安装的专属 handle。
这些位置在服务运行期间必须独占。本进程在同代设备上确认的规则正常撤销时直接删除；
启动遗留或写入结果不确定时，先通过 GET 核对程序 ID 或动作 cookie。
Linux 6.12 的 `RTM_DELTFILTER` 按位置删除，不支持原子身份核对。其他程序
替换同一位置可能被误删。

## 服务接口

- procd 直接启动 `/usr/sbin/bridger-ng`。守护进程只接受调试开关 `-d`，通过 libuci
  按包名读取 `bridger`。默认配置文件为 `/etc/config/bridger`；标准 UCI 运行时覆盖
  `/var/run/uci/bridger` 和 `/tmp/.uci/bridger` 中的未提交变更也会生效。
  最多一个 `config defaults` 节；省略该节或方向键时
  `bridge_local_tx`、`bridge_local_rx` 默认开启，显式 `0` 关闭对应方向。
  `list blacklist` 按设备名或桥名匹配，匹配时不加速。
- `/etc/init.d/bridger reload` 调用 `ubus call bridger reload`。启动和重载都由
  libuci 严格解析，校验通过后一次应用完整的基础配置。失败时拒绝启动或保留旧配置。
  省略名单表示清空基础名单。
  重载保留命名黑名单。
- `set_blacklist` 接受 `name` 和字符串数组 `devices`，空数组删除该组。
- 动态配置只存在于当前进程。诊断信息在 `-d` 模式下输出到 stderr。
  启动恢复和退出不删除共享 clsact。

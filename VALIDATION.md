# 验证记录

功能和故障测试在授权Linux测试机的隔离环境中执行，网络仅回环，使用合成API、用户和凭据，不向正式站点上报。线上观察使用正常业务流量，与隔离验收分开记录。原始私有诊断文件及测试环境地址不上传本仓库。

## 连接开销第一批优化

构建源码 `74cba30e016f9617f3a2e93c7ca158a76b085c2b`，同环境基线 `e69f1229d9e6051f538466811043ecc85fee7411`，均使用固定Rust 1.96.0、相同musl和release参数。新版程序SHA256为 `550d07a381e786637c4806cff12c69fec04a86804f8316479aab2865137f498f`，安装包SHA256为 `b58851b69f7a3702e950dfa0c6cb6badd71b241ee0bb9d32de00f2fa9668b4bb`。尚未升级线上或发布GitHub，版本字符串仍为0.1.1，以摘要区分。

改动包括：成功DNS热缓存绕过慢查询许可排队；无限速TCP直接使用读缓冲并复用握手缓冲；拨号统计使用固定枚举类别，输出格式及排序保持。DNS快缓存有1024项/每项16地址上限，保守扣除Hickory缓存期限整秒取整误差及本次查询耗时，不因读取延长期限。上传按实际目标写入字节统计，下载保留原有编码一次的统计语义，本轮没有改写计费定义。

| 远端隔离验证 | 结果 |
|---|---:|
| net/transport/TCP/UDP/daemon/host/command/relay | 284项通过（56/20/56/29/18/32/33/40） |
| Python验收工具单元测试 | 64项通过 |
| net/transport/TCP Clippy | all-targets、拒绝warnings，通过 |
| 官方Mihomo完整运行时 | 37项通过 |
| DNS配置及实际查询 | 10项通过 |
| 实际systemd安装和失败回滚 | 24项通过 |
| 实际Docker安装和失败回滚 | 35项通过 |
| 旧新ABBA普通测量 | 608次通过 |
| 固定负载资源测量 | 8192次短连接、512次保持连接检查、双向总计1GiB负载通过 |
| 真实DNS许可饱和ABBA | 4轮通过，含取消和清理 |

真实DNS压力探针使用64个不同冷查询，扣留全部回复且没有任务完成；第65个公共查询进入等待后取消，实际未发出DNS报文。同一热查询在旧版两轮耗时402.698/401.940ms，新版0.141/0.049ms，冷查询统一约400ms后释放。每轮实际64条逻辑查询、128个UDP报文；逐查询记录证明单一事务编号、两个来源端点及重发间隔，全部收到并回复，不能称没有重发。未直接访问私有许可；饱和判断结合真实请求、零完成/零回复及已核对代码顺序。探针前两轮分别因合成.invalid本地NXDOMAIN、错误的无重发断言失败，均保留，最终r3修正夹具后通过。

资源对照采用ABBA四轮、四种SSR配置，每版本4096次短连接的核心CPU合计0.79s→0.72s；每版本双向512MiB固定负载CPU合计2.81s→2.50s。每配置每版本仅两轮，CPU计时精度10ms并包含运行时后台工作；没有一致健康首包提速，也没有量化证明单连接内存或分配器调用数下降。不能推算公网带宽、最大吞吐或长期稳定性。

前轮已实现的SYN黑洞和AAAA静默路径继续通过：同环境基线/新版分别约254.624/255.145ms与2.347/2.676ms。这是保留原有能力的证据，不是本轮新增提速。本轮按用户决定未再修改或验收Mihomo SSR半关闭。

部署环境准备发现隔离边界遗漏：procps维护脚本执行了两项全局sysctl配置，policy-rc.d未阻止直接调用。实际配置仅kernel.core_pattern=core、kernel.pid_max=4194304；当前值与宿主持久配置一致，但缺少准备前瞬时值，不能证明完全未写入或完整恢复。没有猜测回写。后续部署验收对/proc/sys及sysrq-trigger加只读挂载并核验，记录两项宿主值前后不变；线上原进程保持、自动重启为0。私有systemd首轮另因无关dbus服务处于activating而就绪超时，没有执行产品安装用例；后续仅在私有/run屏蔽已核验无关单元，保留原就绪门槛。

最终部署r3完整通过：systemd 24项、Docker 35项，涵盖首装、幂等执行、配置保护、DNS配置保留、真实失败升级回滚及TCP/UDP回显。两个模式清理完成且无清理错误，宿主两项sysctl前后相同。程序模式屏蔽无关系统服务仅用于隔离验收，不修改用户部署依赖。

原始私有证据归档已下载并核验完整摘要；随后移除本轮隔离目录及4个专用cgroup，释放约8.15GiB。清理前后线上原进程保持、ready正常、自动重启计数0，程序仍为31fc6aeb旧版。这不补足准备阶段缺失的sysctl瞬时基线。

未覆盖：ARM64、真实公网性能和生产容量、长时间压力与争用、动态多报文CNAME、实际长TTL等待到期、全部IPv6路径、主机/daemon重启和掉电。源码修改、静态审查在开发机进行，产品构建、单元、网络及安装执行均在授权远端。

复测在预先准备的隔离环境执行：

```bash
for crate in rust-runtime-net rust-runtime-transport rust-runtime-tcp rust-runtime-udp rust-runtime-daemon rust-runtime-host rust-runtime-command rust-relay; do
  cargo test --manifest-path deploy/nodes/$crate/Cargo.toml --locked --offline
done
python3 -m unittest discover -s deploy/nodes/rust-runtime-acceptance -p 'test_*.py'
for crate in rust-runtime-net rust-runtime-transport rust-runtime-tcp; do
  cargo clippy --manifest-path deploy/nodes/$crate/Cargo.toml --all-targets --locked --offline -- -D warnings
done
```

运行时及基准的实际命令、脱敏结果和独立DNS压力探针随本轮交付报告保存；不要直接在生产环境执行故障注入。


## DNS配置与TCP连接优化

产品构建源码为 `9860d791ead2bf070bd466cef8f92e401ca46d35`；Docker验收脚本随后在 `fb9803d646f355c7c220005bbebe95b2d9933061` 修正两种已实测的 capability 表示兼容，产品程序未改变。Linux amd64 musl程序SHA256为 `31fc6aeb959913d5aec69d416dc1027d6ba9e301fb3254f92a649c19e12943c2`，安装包SHA256为 `3609779b744834272216d793cdcbcfbe121e74b2b6b6565ea39be2bc3fb50cde`。本轮尚未发布到GitHub，程序版本字符串仍为0.1.1，须以摘要区分产物。

| 范围 | 最终结果 |
|---|---:|
| host/command/net/transport/TCP/UDP/daemon/relay单元测试 | 261项通过 |
| 真实Mihomo完整运行时 | 37项通过 |
| DNS配置及实际查询 | 10项通过 |
| 实际systemd安装和回滚 | 24项通过 |
| 实际Docker安装和回滚 | 35项通过 |
| 旧新ABBA四轮、四种配置 | 608次普通测量通过 |

单元测试分组为32/33/43/15/51/29/18/40。两条新调度器边界先在修复前代码上实际得到Timeout，再修正：全局许可为1时等待许可的第二地址无法触发慢连接轮换；四个许可同刻释放时一个新地址导致过量轮换。这是本轮开发过程中发现的问题，不是已证实的旧线上故障。精确时钟测试通过在异步I/O前暂停Tokio时钟修正毫秒tick取整影响，未放宽产品期限。

受控对照每场景每版本各1次：首地址真实SYN黑洞时，旧版约10004.12ms后失败，新版约255.51ms成功；AAAA无响应时，旧版约4005.50ms成功，新版约2.19ms成功。已核验故障命中、业务SYN/查询及健康目标实际接入。它们只证明这些受控条件的改善，不能证明历史线上降速根因或公网提速幅度。健康路径没有一致提速证据；4MiB持续回显包含客户端和夹具开销，不代表核心极限吞吐。

普通传输的48次即时188416字节发送及256次并发连接测量均通过。随后最终31fc6aeb包完成 `benchmark.py --half-close-after-send` 专项：真实Mihomo的ABBA四轮、四种配置中，旧版8次和新版8次均出现EOF，未完成预期4MiB回显；同轮其余592次普通测量通过。四轮清理无错误，运行时及客户端退出码均为0。该专项退出1，不能算全部通过。现有记录缺少单连接发送完成、FIN传播和分段字节证据，不能确认哪一端提前终止；普通持续传输通过也不能覆盖该问题。

Docker首轮失败为私有命名空间中缺失继承的XDG_RUNTIME_DIR目录，SRnodes本身已配置同步；仅修复测试环境。第二轮TCP/UDP成功后，断言遇到Docker返回 `NET_BIND_SERVICE` 与既有实测 `CAP_NET_BIND_SERVICE` 两种精确表示；现在只接受这两个单元素列表并保留drop ALL要求。第三轮完整35项通过，前两轮失败证据保留。

授权单节点升级后，310.039秒内32次采样均ready、无自动重启；配置修订增长5，正常流量上报成功6次。诊断记录187次IPv4建连成功和30次IPv6 AddrNotAvailable。此为短时自然流量观察，不是长期稳定性或公网带宽验收。原配置、管理记录和服务文件保留，旧版完整回滚包保留。

未覆盖：ARM64、IPv6端到端成功、IPv6 DNS服务器、DNS TCP回退、多个在线实例同时改DNS、DNS并发编辑、重启/掉电，以及Docker内直接抓取自定义DNS查询（已验证挂载，实际DNS查询由独立运行时测试覆盖）。

维护期间按用户要求暂停远端操作。维护完成后再次核验实际进程与磁盘程序均为31fc6aeb，节点ready、自动重启计数0；隔离专项期间线上继续同步，当前启动以来流量上报成功7次。原始结果、配置和日志已归档到私有备份，并下载核验摘要。随后确认无测试进程、挂载和专用cgroup后删除本轮隔离目录，释放约6.59GiB；清理前后线上PID保持、ready正常，回滚包保留。

### 后续半关闭根因诊断

在新的仅回环隔离环境使用同一31fc6aeb程序与官方Mihomo v1.19.34二进制，补齐单连接发送完成、SHUT_WR返回、目标收发字节及FIN/RST。最终15项中，直接TCP半关闭、Mihomo DIRECT半关闭和SSR保持写端各3次4MiB完整通过；SSR半关闭3次分别只收到57068/219372/195584字节后EOF。另做1KiB等EOF后响应：直接TCP和DIRECT通过，SSR收到0字节EOF。全部进程正常退出、夹具清理无错误，抓包7877包、内核丢包0。

1KiB连接中，测试端开始半关闭后约0.175ms，Mihomo即向测试端FIN；目标约0.503ms完成响应，SRnodes约0.733ms向Mihomo发出1124字节线上数据，Mihomo约0.743ms返回RST。测试端到250.725ms才清理socket，排除了测试清理提前引发EOF。结合精确提交的`common/net/sing.go`和SSR`protocol.Conn`，确认本轮原因是Mihomo未暴露SSR CloseWrite能力，上传EOF后回退完整Close。该结论限定此官方版本和已测SSR组合，尚未实施修复。

首轮诊断最后抓包批次未排空，最终轮在停止抓包前等候2秒并在EOF后保留socket250ms，根因时序采用最终轮。私有日志、pcap、配置和脚本已归档，原始材料不进入本仓库；新隔离环境已清理，线上进程及程序保持。没有把BrokenPipe/ConnectionReset聚合日志单独用作根因证明。

## v0.1.1 本轮验证

| 范围 | 结果 |
|---|---:|
| host/net/transport/TCP/UDP/daemon/command 单元测试 | 155项通过 |
| 下载入口、摘要与恶意归档拒绝（模拟GitHub下载） | 11项通过 |
| 真实Mihomo PROXY转发与多实例直接运行 | 14项通过 |
| 真实systemd安装、监听参数与失败升级回滚 | 18项通过 |
| 真实Docker安装、监听参数与失败升级回滚 | 26项通过 |
| 真实systemd双实例安装、停止隔离和按ID重装 | 7项通过 |
| 真实Docker双实例安装、停止隔离和按ID重装 | 7项通过 |

本轮确认TCP v1/v2、原生UDP v2、声明来源上报、未认证流量不归属、PROXY头不计入上传、缺失/畸形头拒绝、同端口不同绑定IP并行、端口冲突保留既有实例、停一保一及默认关闭时直连兼容。UDP验收采用每客户端独立上游socket，响应不带反向PROXY头。

单测首轮两条精确5秒计时断言因不足1毫秒的计时对齐失败，修正为有界容差后通过，运行时总截止仍为5秒。真实转发夹具首轮存在同名属性遮蔽方法，修正后重跑14项通过。组包曾拒绝硬链接输入、相对路径调用和归档的组写权限；已修正隔离构建输入及调用，没有放宽产品检查。这些失败不计入通过结果。

本机仅进行静态AST、fmt、cargo check/clippy及包内容检查；产品、单元、网络和安装测试均在授权Linux测试机执行。最终静态Linux amd64程序SHA256为 `731769562ed6d1dfd7ae257bebc84b485cf61f6b24f7682f2005cf69b0562fc2`，安装包SHA256为 `77379bd1575bcfacb9635e46dfe254225af96c5d009c2e6b4cf072f9544233f1`。

双实例实际安装使用默认60秒同步周期，90秒内分别观察两个实例的TCP和UDP声明来源上报；停止901后902已有连接、新TCP/UDP与身份保持，按ID重装902不重启。各安装测试清理完成且原安装包不变。尚未覆盖删除/重装/升级901期间902保留、同一API origin的双节点、主机/daemon重启和IPv6端到端。该双实例脚本不采集journald/Docker运行日志，不能把夹具日志检查写成安装节点运行日志脱敏证明。

下载入口的11项使用模拟GitHub CLI下载，未验证目标机真实GitHub登录或交互TTY。真实发布附件另外通过GitHub下载及摘要复核。当前仍为预发布，旧版即时大包失败等限制继续有效。

## v0.1.0 已有记录

| 范围 | 结果 |
|---|---:|
| 完整运行时稳定路径 | 33项通过 |
| 实际systemd部署与回滚 | 13项通过 |
| 实际Docker部署与回滚 | 21项通过 |
| 组包校验 | 19项通过 |
| 最终诊断解析/mock回归 | 40项通过 |

部署测试涵盖首装、权限、重复执行不重启、输入冲突和配置篡改拒绝、真实失败升级及回滚后的TCP/UDP。测试直接以私有stdin调用install.sh，未把configured-install.sh首装入口写成已运行验收。Docker还验证了只读根、capabilities、无新权限、私有tmpfs、只读配置、无Python/shell及合成旧容器迁移。

即时发送测试仍未全部通过：100次AES专项85次成功，14条外层异常和1条认证拒绝；认证拒绝样本在两种分片方式下均被固定旧参考与Rust拒绝。后续40次AES为28次成功，12条外层异常在两种分片下也均被双方混淆层拒绝。零内核抓包丢失、无对照工具异常。正常结果与拒绝结果分别保留，不能解释为正式替换验收通过。

已完成6.3 Astra与6.2 Astra极高模式的独立静态审计及交付复核；审计不能证明没有其他缺陷。测试后已核对环境恢复，未改变生产节点。

## 复测入口

```bash
cargo test --locked --manifest-path deploy/nodes/rust-runtime-daemon/Cargo.toml
python3 -m unittest discover -s deploy/nodes/rust-runtime-acceptance -p 'test_*.py'
```

完整运行时及部署测试必须先建立隔离环境，不能直接在生产机执行。参见 [运行时验收说明](deploy/nodes/rust-runtime-acceptance/README.md)、[部署验收说明](deploy/nodes/rust-deploy/tests/README.md)。

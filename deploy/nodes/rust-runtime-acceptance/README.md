# 真实 standalone 端到端验收夹具

`run.py` 使用 Python3 标准库编排真实 `jz-node` 和 Mihomo，不实现或模拟 SSR 客户端协议。HTTPS 控制API、TCP/UDP echo目标是本地测试服务；所有监听均绑定127.0.0.1。Python只属于验收工具，不进入生产镜像或节点运行依赖。

源码已做 AST 语法解析，**未在开发机运行夹具、程序或测试**。主任务负责在仅有lo的隔离Linux网络命名空间执行。结果不代表校园网、公网网络质量或真实生产站点验收。

## 输入与环境

入口参数严格为：

```text
python3 run.py --binary /绝对路径/jz-node --client /绝对路径/mihomo --output /绝对路径/新结果目录
```

- `--binary`：主任务构建的静态Linux amd64程序，包含 `run/check/health/identity/configure --config FILE` 和 `--version`。
- `--client`：已有的真实Mihomo Linux amd64程序。本轮目标版本v1.19.34，使用已核实的 `-f FILE`、`-d DIR`、`-t`、`-v` 参数。
- `--output`：必须尚不存在，父目录预先存在且属root或当前用户，不允许非sticky的组/其他用户可写祖先或符号链接祖先。夹具以0700创建输出目录，文件默认0600；拒绝覆盖旧结果。
- `--protocol`：只接受精确值 `auth_aes128_md5` 或 `auth_aes128_sha1`，默认前者。每次执行使用所选协议完成同一套普通、Host、Protocol 多用户及故障/撤销矩阵。分别使用两个全新输出目录执行两种协议；一轮通过不代表另一种协议通过。已有 `Fixture(binary, client, output)` 调用继续使用 MD5，可用可选 `protocol` 参数显式选择。
- Linux、Python3.9+和PATH中的OpenSSL，OpenSSL需要支持 `req -addext`。无pip依赖，无Docker依赖，不下载程序、镜像或证书。

必须先由外层执行者创建独立网络命名空间并启用lo。夹具自身不修改路由或网络命名空间；启动任何程序前读取 `/proc/net/dev`、`/proc/net/route`、`/proc/net/ipv6_route`，要求接口仅lo、IPv4主路由为空、IPv6只含lo上的::1本地项或reject项，没有可用的外部路由。

示例只展示已备妥二进制后的执行方式，所有路径均需替换为实际文件；输出目录必须新建：

```bash
sudo unshare --net /bin/bash -c '
  ip link set lo up
  exec python3 /root/fixture/run.py \
    --binary /root/artifacts/jz-node \
    --client /root/tools/mihomo \
    --output /root/results/standalone-001 \
    --protocol auth_aes128_sha1
'
```

省略 `--protocol` 即执行 MD5 回归，输出目录仍须另选全新路径。协议参数与Mihomo配置生成契约可在隔离测试环境运行 `python3 -m unittest discover -s deploy/nodes/rust-runtime-acceptance -p test_auth_protocol.py`；该单测不启动节点或Mihomo，不能代替实际端到端验收。

脚本会生成随机synthetic API key、各用户及carrier密码。OpenSSL仅生成fixture私有CA和服务器证书；通过子进程 `SSL_CERT_FILE` 传给Rust测试程序，不修改系统CA。运行时配置使用 `API_UPDATE_TIME=1`、`BIND_IPV4=127.0.0.1`、`BIND_IPV6=null`、`MU_SUFFIX=fixture.test`、回环DNS，控制端点放在短路径0700临时目录中。

## 覆盖与证据

| 验收 | 实际证据 |
| --- | --- |
| CLI configure/identity/check/health | 0600配置、不覆盖已有内容、严格两行ID/站点摘要；check只发GET，未启动控制端点；health命令成功 |
| 连接关闭分类与周期汇总 | 启动Mihomo前实际建立7个零输入EOF、2个单字节EOF及1个静默握手超时；严格核对3种阶段/结果/原因计数与超时耗时，未制造后续错误也能观察到5秒周期输出；连接归零且新空批次到达后，目标接收和所有用户u/d仍为0 |
| 普通 chacha20-ietf / aes-256-cfb | 两个真实Mihomo进程分别进行大块TCP与UDP逐字节echo比对 |
| Host / Protocol多用户 | 另外两个Mihomo进程分别使用carrier密码、逻辑 `id:password`、逻辑mu_host；TCP和UDP都实际往返 |
| `mu_only=2` 合成carrier | API只返回两个普通逻辑用户；`node.method` 使用精确的 `port,password,method,protocol,obfs` 五段格式生成AES Host监听。真实Mihomo完成TCP/UDP逐字节回显，核对只有该监听、上传按逻辑用户精确计费、无carrier ID计费；恢复原配置后旧监听与既有连接关闭 |
| 稳定阶段上传计费 | API收到的全部 `u` 按逻辑UID求和，严格等于echo目标实际recv到的TCP+UDP字节；carrier ID不得计费 |
| 无效认证 | 额外短时Mihomo进程使用随机错误密码，TCP/UDP都拒绝；目标收到字节及所有用户u/d都不增长 |
| GET超时 | mock实际收到users请求并延迟11.5秒；Rust日志出现请求超时；已连echo在等待中和超时后继续成功 |
| users成功 [] / null | 对应成功HTTP响应已发送，健康端点用户/监听归零，旧连接关闭；恢复完整配置后重新ready |
| rules503与carrier删除/修改 | 同一代users成功和rules503实际命中，旧carrier监听和连接关闭，未改逻辑用户原连接继续echo |
| rules503与逻辑用户删除 | 被删用户连接关闭，未改用户原连接继续echo |
| 凭据轮换 | 旧连接关闭，旧Mihomo凭据不再触达目标，新凭据TCP/UDP及Host逻辑凭据工作 |
| 无效更新/新端口占用 | 实际配置返回后出现configuration_preserved；旧连接仍echo，健康端点仍保留两用户四监听 |
| 收体后断连/ret0拒绝 | API读完非零POST后实际断开或返回拒绝，记录完整普通行；安静周期累计上传不重复 |
| 空流量周期 | 连续三个实际空流量POST，间隔符合1秒更新周期的有界调度 |
| POST慢3秒 | 记录POST开始/完成，pending窗口内仍收到GET，health读取<1秒，配置revision继续增长 |
| GET期间取消 | 收到延迟GET后向实际Rust PID发SIGTERM，8秒内退出；等待旧响应实际尝试写回，再确认端点和全部旧端口无复活 |
| 退出时诊断尾数 | 保留GET期间取消检查后停止Mihomo，独立启动同配置的 `runtime-tail`；health从0变为3证明新连接已接受，3个静默socket保持打开且停止前没有摘要。SIGTERM后取消计数合计恰好3，同阶段不重复、每行计时数量等于计数、正常停止标志仅1条，最终目标接收与u/d不增且监听全部关闭 |
| 请求契约和脱敏 | 每个API请求的路径/查询键/UA、每个上报body键和行键均验证；日志不得包含URL、令牌、代理密码或返回体随机哨兵 |

稳定阶段仅对上传明文字节做精确相等断言。下载沿用运行时编码后计费口径，不能拿目标echo明文字节与 `d` 作相等比较。丢响应和拒绝场景按实际已收体的POST求和，不将“服务端没返回成功”误当成“请求未送达”。

退出尾数检查使用新进程及独立日志排除旧连接和未输出汇总的干扰。健康端点证明连接已占用接入名额，但不能证明每个任务都已进入握手读取，所以取消阶段仅接受已定义的 `tcp_setup` 或 `handshake`，不凭调度时机强行归到握手。它不依靠固定sleep等待周期；证据由接入快照、停止前仍开放的socket、SIGTERM后的完整日志和进程退出组成。新进程和探测socket均纳入既有清理路径，原运行时日志仍保留并参加脱敏检查。

正常新建TCP连接在SOCKS请求前记录事件游标，等待相同UID的echo目标产生新 `target_accept` 事件后，再以一次 `sendall` 发送原有完整payload；不添加探针字节、不拆分payload、不重试连接。`tcp_target_barrier` 记录对应接入事件ID和原payload长度。错误密码、旧凭据负例显式使用 `wait_for_target=False`，立即发送并验证失败。该屏障只用于稳定验收，不证明即时大块发送的问题已经修复；即时发送诊断继续使用同一方法的 `wait_for_target=False` 路径。

主验收 `run.py` 的全部Mihomo启动（包括凭据轮换、carrier恢复、错误凭据和合成carrier）显式使用已有 `require_running=True`：在原10秒预算内等待进程存活、`-post-up`固定标记完整且SOCKS监听可用，再发起业务连接，并记录 `client_running_barrier`。不增加重试，不延长等待预算；`Fixture.start_client` 默认值和其他专项入口行为保持。现有标记权限、inode、完整内容和shell参数边界单测位于 `test_sequential_fallback.MihomoRunningBarrier`。

一次SHA1验收在carrier密码变更并恢复后的TCP目标接入等待中失败，之前24项检查通过。该轮只证明SOCKS监听已就绪，客户端日志仅有配置开始、完成和随后关闭，运行时保持四监听、两用户，未见该次目标接入证据。现有日志不足以确定根因；补齐Running前置条件不能将该失败归因为客户端启动窗口，也不将失败记录改为通过。

API请求精确来源为 `rust-api/src/lib.rs`、`rust-api/src/reports.rs`、`rust-node-config/src/lib.rs`。当前品牌UA严格为 `JZ-Speed-Cloud-Node/0.1.0`。流量请求只允许 `data`，行只允许 `u/d/user_id`，不接受序号、ACK或可靠上报端点。

Mihomo的参数名依照[官方SSR配置](https://wiki.metacubex.one/en/config/proxies/ssr/)。MU主机名按现有服务端逻辑：MD5(`id + password + method + obfs + protocol`)的前5个十六进制字符，加十进制id和 `.fixture.test`。

## 结果、失败和清理

控制台只输出 `PASSED standalone_acceptance` 或 `FAILED 阶段名`。不要把完整私有输出直接粘贴到公开日志。

- `result.json`：整体状态、所选 `protocol`、逐项检查名称、命中证据、软件SHA256、Python版本、子进程退出码和清理状态。
- `events.jsonl`：请求路径/查询键名/阶段代号、HTTP实际故障、普通上报行、目标接收字节和时点；不记录密钥或API返回的用户密码。
- `*.stdout.log` / `*.stderr.log`：实际程序输出，最终统一检查敏感值是否泄漏。
- `failure.private.txt`：失败时的私有Python堆栈；只供排查，不对外显示。
- `runtime.json`、`configured.json`、客户端目录和 `tls/`：含随机测试凭据或测试私钥，全部留在私有结果目录，不提交Git。

无论成功或失败，finally对本次记录的精确Popen实例逐个terminate/wait，超时才kill/wait；不使用pkill、进程名匹配或系统级清理。停止本次HTTP/echo服务、关闭套接字；仅删除dev/inode仍匹配本次创建目录的短路径runtime临时目录。输出目录保留用于复核。

每次执行只运行一套测试，不并行操作生产配置、Docker或旧流量库。建议外层给完整测试保留约5分钟，并允许fixture正常SIGTERM清理；SIGKILL不能执行finally。若夹具失败，先检查 `result.json` 的 `failed_stage` / `failure_code`，再在私有环境查看对应日志。

## 即时大块被动诊断

`diagnose.py` 是独立入口，复用同目录 `run.py` 的Fixture，不执行完整验收矩阵。必需参数为 `--binary PATH --client PATH --output DIR`；可选 `--attempt-interval-seconds SECONDS`，默认0，仅接受有限的0至5秒（含边界），拒绝NaN/Inf与越界值。可选 `--profile aes256` 只选普通AES样本；省略时仍按四种profile轮换。`--attempts COUNT` 默认40，只接受1至100的规范十进制正整数，不接受正负号、前导零、小数或科学计数。同样要求仅lo隔离环境、私有新目录和已备妥的真实程序，额外需要创建AF_PACKET套接字的CAP_NET_RAW能力，以及扩大本socket接收缓冲区的CAP_NET_ADMIN能力：

```sh
python3 diagnose.py --binary /root/artifacts/jz-node \
  --client /root/tools/mihomo --output /root/results/immediate-bulk-001 \
  --attempt-interval-seconds 1.1
```

它启动四个真实Mihomo profile，默认依次轮换共40次，每个profile恰好10次。显式样本参数只改变选择和次数，结果保存 `requested_profiles`、`requested_attempts` 与实际 `completed_attempts`。每次新建SOCKS TCP连接后，立即以一次sendall发送原稳定验收相同的大块payload，明确关闭目标接入屏障；失败只记录，不重试、不拆块、不替换客户端或生产codec。每次发送前后等待抓包线程排空现有队列，仅用于把新SYN与本次连接精确关联，不在SOCKS完成与sendall之间添加操作。

连接间隔只放在前一次 `Fixture.tcp` 返回与下一次调用之间；已有诊断处理时间计入间隔，不足指定秒数才等待。结果保存 `attempt_interval_seconds`、每次 `interval_wait_seconds` 和实际 `interval_after_previous_attempt_seconds`（首轮为null）。设为1.1秒用于跨过旧版运行时连接错误日志的全局1秒限流；省略参数保留连续即时大块诊断。间隔不会改变同一次SOCKS完成至payload发送路径，也不会补发或重试；增加间隔也不能将新版周期摘要归到单次连接。

每次保存 `runtime.stderr.log` 的 `runtime_log_window.start/end` 字节范围，程序完全退出后再统一解析日志。`runtime_errors` 与 `runtime_fixed_reasons` 只输出已读源码中精确白名单的TransportError/DaemonError及嵌套固定原因；未知原因/阶段/格式仅标为 `unrecognized_error`，不复制原文。没有观察到错误时明确 `none_observed`，不能解释成没有发生错误。日志累计上限8MiB，文件缩短/窗口重叠或越界会使诊断失败。

`runtime_log_observation.unattributed` 保留启动、连接间隔、清理期间以及跨窗口/未结束行的安全分类、字节位置和相邻attempt编号。窗口内日志也只是时间关联，没有连接ID，不能据此证明所属连接。旧版 `connection_failures` 限流日志的 `reported_failure_count` 是上次输出后累计失败数，当前reason只代表这次被输出的错误；不能将累计数量都归给该reason。既有 `connection_error_rate_limit_seconds` 和 `reported_count_scope` 字段仅描述这一旧格式，`reported_count_scope_applies_to` 明确标注适用事件。白名单未覆盖的值和延迟到达日志不会被猜测归属。

新版 `connection_summary` 按阶段、结果和固定原因每5秒汇总，并在关闭时输出剩余计数。诊断解析只接受 `ConnectionStage::code()` 的精确阶段值和已核对的固定原因。`outcome` 为 `failure`、`closed` 或 `cancelled`；空输入关闭及主动取消不能改写为连接失败。每条摘要保留 `count`、`timed_count`、`elapsed_ms_total`、`elapsed_ms_max`；验证整数范围、计时数量不超过总数及耗时总数与最大值的关系。`diagnostics / connection_diagnostics_overflow` 只表示超出分类容量的汇总，其耗时必须为0，不代表某种协议错误的次数。

所有新摘要均以 `fixed_connection_summary` 放入 `runtime_log_observation.unattributed`，并标记 `aggregate_unattributed`；即使输出行完整落在某次尝试窗口内，也不加入该次的 `runtime_errors` 或 `runtime_fixed_reasons`。未知摘要只保留 `unrecognized_summary` 和固定事件类别，不复制原文。这些字段是本地诊断结果，未改变站点API。摘要的输出时间不能证明其统计事件发生于该窗口，`none_observed` 仍不能证明没有故障。

AF_PACKET使用SOCK_DGRAM并绑定lo，由内核移除链路头。它只保留源/目的均127.0.0.1、目的为本Fixture四个SSR端口的TCP数据；同时对精确反向tuple保留FIN/RST及客户端相对ACK终止元数据，不保留服务端载荷。不保存API、SOCKS或echo目标载荷，不代理、注入或重定向任何连接。重组身份是四元组加首次SYN序号；流中偏移按模2^32计算。乱序分片排序后逐字节比较重叠区间，去除lo双帧和重传；发现冲突不选择其中一份继续推断。

证据限制明确写入结果：

- 保留的匹配帧累计最多64MiB；所有收到帧累计处理最多256MiB或250000包。单流偏移上限2MiB，最多128条流。超限停止捕获，结果标为无效。
- 启动时读取实际SO_RCVBUF，再以Linux amd64的SO_RCVBUFFORCE=0x21仅给当前socket请求32MiB；要求读回至少64MiB（Linux返回值包含加倍的管理空间）。`capture.receive_buffer`记录请求、初始实际值和最终实际值。权限不足或实际值不足即停止并报告固定错误，不降级到小缓冲区，不修改host sysctl。扩容后仍必须检查丢包。
- 最后停止本次所有程序与测试服务，再排空接收队列，读取 `PACKET_STATISTICS`。内核丢包、MSG_TRUNC、缺失或歧义SYN、序号缺口、重叠冲突、未观察到连接终止、未知IP分片处理需求，均不能得出有效完整记录证据。
- 客户端FIN/RST或精确反向连接的服务端RST可提供终止证据；服务端FIN只证明服务端停止发送，单独出现时不能认定客户端已传完。反向ACK证明但未捕获的客户端字节仍记为尾部缺口；仅在确实观察到客户端FIN时扣除它占用的一个序号。未知或歧义反向tuple明确无效。
- 不校验内核卸载前的IP/TCP校验和，不将卸载行为误报为损坏。无法按明确IP长度解析的包会使证据无效。
- 只解析从流偏移0开始的连续前缀，按服务端既有Hello/ChangeCipherSpec/Finished/Application记录边界规则检查。不会拼过缺口，也不验HMAC、不解密或查看SNI。记录格式有效不代表认证、协议内容或应用数据正确。
- 被动观察仍有调度和CPU开销；40次均未复现不能证明竞态不存在。Mihomo共享sendBuf源码只能提供排查方向，`causation`固定为`not_established`。

`result.json` 增加每次profile、成功/EOF/超时等固定结果类别、payload长度、目标实际收到字节与关联流编号。每流仅输出合法记录的type/version/length、阶段和偏移，以及首错分类、序号缺口和捕获有效性；不输出地址、端口、SYN原值、未知头数值、密文、密码、SNI或载荷。没有pcap或原始流转储。既有私有配置和CA仍是测试进程所需输入，不能公开；程序日志会检查已知测试秘密及MU主机名。

退出码0表示所请求次数的echo和可用记录边界检查均通过；1表示观察到echo/记录边界失败或夹具执行失败；2表示捕获证据无效（包括运行中触及捕获预算）。控制台只输出固定状态与诊断阶段。所有结果都是隔离loopback诊断，不是生产/校园网结论。

`test_diagnose.py` 提供不启动程序或套接字的纯解析与mock回归源码，覆盖乱序/重叠/重复/序号环绕、缺口、重叠冲突、未知头脱敏、缺少结束、端口过滤、服务端RST无客户端FIN、服务端FIN不能单独结束、反向ACK缺口、FIN序号、缓冲区实际读回/权限拒绝，以及间隔有限范围、日志固定白名单、未知内容脱敏、窗口/间隔/跨行归属和失效窗口。开发机仅做AST解析；主任务可在授权环境执行：

```sh
python3 -m unittest discover -s deploy/nodes/rust-runtime-acceptance -p test_diagnose.py
```

协议布局与捕获语义依据：[Linux packet(7)](https://man7.org/linux/man-pages/man7/packet.7.html)、[Linux socket(7)](https://man7.org/linux/man-pages/man7/socket.7.html)、[RFC 791](https://www.rfc-editor.org/rfc/rfc791)、[RFC 9293](https://www.rfc-editor.org/rfc/rfc9293)。Python AF_PACKET与recvmsg接口已对照本地Python3.14文档；Linux常量和结构体已对照本地Go模块缓存的x/sys/unix源码。

## 普通AES完整接收链功能对照

这是独立测试功能，不是生产组件，也不是对密码算法的分析。新增对照只选择普通 `aes256` profile；另外三个profile明确 `not_selected`。它使用本次Fixture新生成的合成密码，在所请求的连接全部结束、所有程序停止、捕获统计确定零丢包后，才对内存中的同一条完整上行流进行离线检查。没有额外业务连接、业务重试、生产站点请求或协议放宽。

授权Linux环境先构建新增Rust接收器，并执行解析/mock回归：

```sh
cargo build --release --target x86_64-unknown-linux-musl \
  --manifest-path deploy/nodes/rust-runtime-acceptance/receiver/Cargo.toml --locked --offline
python3 -m unittest discover -s deploy/nodes/rust-runtime-acceptance -p 'test_*.py'
```

对照依然必须在仅lo、无外部路由的隔离环境运行，接收器参数与参考路径必须成对提供：

```sh
python3 deploy/nodes/rust-runtime-acceptance/diagnose.py \
  --binary /root/artifacts/jz-node --client /root/tools/mihomo \
  --output /root/results/receive-compare-001 --attempt-interval-seconds 1.1 \
  --receiver /root/artifacts/jz-runtime-receiver-fixture \
  --reference-root /runtime-auth-reference-v1
```

针对普通AES收集100次即时发送样本，在同一命令追加 `--profile aes256 --attempts 100`。100次AES业务净载荷为18,841,600字节，抓包预算还要计入协议开销、lo重复帧及其他流量；保持匹配帧64MiB、全部接收256MiB/250000包、128流和单流2MiB硬上限，任何超限都判无效。离线最多400次worker调用仍使用原120秒总截止；超时如实失败，不自动缩减样本或重试。

`/runtime-auth-reference-v1` 是主任务已核对的隔离参考目录；其他机器需提供自己的已验证目录，脚本不会下载源码。源码根目录下必须具有 [reference-manifest.json](reference-manifest.json) 列出的8份精确文件。所有文件逐一核对SHA256后才从已验证内存字节加载；遇到遗漏、链接到根目录外或哈希不符直接失败。固定镜像digest与已有auth/obfs参考一致。除了Python标准库，参考worker需要系统OpenSSL `libcrypto`；不需要生产Python依赖。

两条接收链如下：

- `receiver/` 直接调用现有公开 `ListenerSecurity` / `SessionCodec`，执行生产使用的obfs、cipher、auth、身份映射与输入结束检查。没有复制或修改生产解析器。
- `reference_receive.py` 加载固定旧 `obfs_tls.py` / `auth.py` 及其依赖，禁用网络创建和配置访问；原认证与混淆校验保持不变。外层AES-CFB调用系统OpenSSL EVP；旧auth所需单块CBC调用同一既有库，并保留已有参考披露的兼容适配：原 `EVP_BytesToKey` 加零IV、单块与旧接口的末尾占位字节。没有将密钥放在OpenSSL命令参数中，没有调用其损坏的旧 `Encryptor` 实现，也没有自行实现密码原语。

接收器输入仅通过stdin进入短命子进程。每流最多2MiB，stdin JSON最多5MiB，最多4096片，每片最多65536字节；内存保留总量仍受原捕获64MiB上限约束。该上限明确容纳188,416字节AES业务载荷及协议开销，不再使用原131,072字节认证驱动上限。接收器、参考worker均只输出安全元数据；不输出或保存明文、密文、口令、IV、SNI或pcap。对照不新增凭据文件；实际Mihomo与runtime启动所需的原有0700/0600私有配置仍按本夹具既有机制保存，不能公开。对照结束清空保留流；启用对照时关闭测试进程core dump。

每条符合条件的AES流检查两种完全确定的输入分片，两个接收器收到同一组分片长度和同一字节流：`bounded` 每片65536字节；`fragmented` 首片4096字节，随后循环1/7/31/257/4096/8191字节。每种方式使用独立的新测试会话与自己的正常重放状态，不修改认证或重放判断。参考时钟取本次连接记录的Unix秒。旧参考对极短Hello/Finished及首认证帧分片存在已知限制，此处不宣称其支持任意握手碎片；参考拒绝或异常保持失败分类，不能据此认定Rust有错。

结果增加 `receiver_sha256`、`reference_sources_verified`、顶层及每attempt的 `receive_comparison`：

- 捕获有效、非空的普通AES流均作同字节对照，包括已有外层记录错误的流；每次对照保留 `outer_record_status` / `outer_record_first_error`，离线通过也不覆盖原错误。`control_eligible` 仅限在线echo成功且外层记录边界有效的样本；只有这些样本的双通过结果计入控制。双方拒绝仍须分别查看具体分类，不能据 `both_reject` 推断同一原因。捕获无效时标 `not_run_capture_invalid`，保留原无效证据退出码2。
- 每种分片分别输出Rust/参考的固定原因、已提交输入字节、成功调用实际返回的明文字节、连续匹配字节及验证过的业务字节。只有完整188,423字节（7字节目标头+188,416字节载荷）匹配且输入结束检查通过，才能标 `accepted`。
- `first_difference` 是已返回明文中首个与已知期望不相同的位置；`first_missing` 是未返回的期望后缀起点。两者包含7字节目标头，均不输出该处字节值。解码调用失败可能丢弃本次调用内此前已处理的内容，因此这些计数不是内部已验证帧总数，也不是认证失败帧的位置；不同分片的计数可不同。
- 每个接收器的 `failure_kind` 明确区分 `protocol_rejected`（接收器报告拒绝）、`content_mismatch`（已返回内容不符）、`input_incomplete`（协议输入未完整结束）、`content_incomplete`（协议结束但业务内容不足）和 `fixture_failed`（工具异常）。参考只有明确拒绝标志或源码中已核对的接收异常才记协议拒绝；控制回包异常、未知异常和适配失败均记工具失败，不把它们伪装成旧协议拒绝。
- `both_accept` / `both_reject` / `rust_reject_reference_accept` / `rust_accept_reference_reject` 必须结合双方 `failure_kind` 阅读；工具异常标为 `comparison_unavailable`。这些仅报告功能对照结果，`causation`仍为`not_established`。每种分片至少要有一个双通过控制，否则整个对照标为失败；不会用一个失败参考替Rust定责。
- `online_tcp_summary` 单独统计在线echo成功/失败；对照汇总 `rejected_runs`、`fixture_failed_runs` 和 `online_success_offline_rejections`。任意工具异常或未完成对照都不能得到总 `passed`。在线echo全部成功但离线接收器存在拒绝时，至少记为 `observed_failure`；缺少对应风格的双通过控制则为夹具失败。

单worker最多10秒，全部离线对照最多120秒；所有子进程由创建它们的调用负责退出/超时kill并wait。既有抓包有效性、日志脱敏与程序清理判据继续生效。源码中的解析/mock回归不是实际功能互操作已通过的证据；开发机只执行AST、fmt/check，实际结果由主任务在隔离Linux取得。

## 按目标串行地址族回退验收

独立脚本 `sequential_fallback.py` 复用现有 `Fixture` 的私有TLS账户API、精确流量上报和清理流程。TCP使用真实Mihomo，域名UDP使用 [udp_domain_client.rs](../rust-runtime-udp/examples/udp_domain_client.rs) 的普通模式认证测试工具，不修改生产模块。两轮分别明确配置 `OUTBOUND_PREFERENCE="ipv4"` 和 `"ipv6"`，每轮单独启动节点、客户端与测试服务，固定在只有lo、无外部路由的Linux隔离环境。脚本不下载文件、不访问真实站点、不更改宿主DNS、路由或sysctl。

本脚本启用 `Fixture.start_client(require_running=True)`；原调用默认行为不变。Mihomo的TCP端口开始监听并不等于配置已进入Running。本脚本在原10秒等待预算内同时要求进程存活、`-post-up` 写入的固定标记完整且监听可用，然后才发起第一条业务请求，不重放请求。标记预建于0700私有目录，权限0600，读取时核对原inode和精确内容；shell命令仅含固定文本和经 `shlex.quote` 处理的私有路径，FD及原标记在成功/失败路径均清理。[v1.19.34 main.go](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/main.go) 明确在 `hub.Parse` 返回后执行post-up，[cmd.ExecShell](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/common/cmd/cmd.go) 在Linux使用 `sh -c` 并同步等待。该屏障证明业务启动阶段完成，不证明Go的信号通知通道已注册；真实清理退出0仍单独验证。此前一次未留下精确阶段的EOF未复现，不能据此将其根因认定为启动窗口。`tcp_echo` 的固定阶段记录用于故障取证，有少量记录开销，不属于无扰动性能基准。

Mihomo v1.19.34 的SSR UDP路径先在客户端解析域名，再向上游编码IP地址；初次实际验收已命中该客户端DNS失败，节点没有收到域名查询或目标包，不能算节点回退失败，也不能通过启用客户端DNS把IP测试当作原始域名测试。该失败记录保留。本脚本结果明确标注 `tcp=mihomo`、`udp=rust_authenticated_fixture`，不宣称Mihomo域名UDP互操作。既有IP型UDP互操作由 `run.py`、`proxy_multi.py` 和 `proxy_auto.py` 单独覆盖，不能被本脚本替代。

运行依赖Python标准库、OpenSSL、strace 6.13及已准备好的节点、Mihomo和Rust UDP工具二进制；`--udp-client` 是必需参数。网络命名空间需支持IPv6回环、AF_PACKET和向本夹具进程附加ptrace。缺失能力会失败，不静默跳过双栈或故障命中证据。以下构建命令在已准备依赖缓存和musl target的Linux测试环境执行；不将测试工具放入生产安装包：

```sh
cargo build --locked --offline --release --target x86_64-unknown-linux-musl \
  --manifest-path deploy/nodes/rust-runtime-udp/Cargo.toml \
  --example udp_domain_client --target-dir /root/build/udp-client
python3 deploy/nodes/rust-runtime-acceptance/sequential_fallback.py \
  --binary /root/artifacts/jz-node --client /root/tools/mihomo \
  --udp-client /root/build/udp-client/x86_64-unknown-linux-musl/release/examples/udp_domain_client \
  --output /root/results/sequential-fallback-001
python3 -m unittest discover -s deploy/nodes/rust-runtime-acceptance -p test_sequential_fallback.py
```

已编写的黑盒断言：

- 双族同端口TCP/UDP真实目标：两向首选族、首选DNS NODATA后备用族；TCP另覆盖首选DNS不回复。只回答预先声明的测试域名，TTL为0，不向外递归。DNS记录仅保存用例标签、A/AAAA类型和是否实际发送回答。
- 首选族TCP拒绝：在同端口保持该族socket绑定而不listen，通过实际节点SYN头证明先拨首选族、再拨另一族并成功回显。IPv4黑洞复用 `BacklogBlocker`，在产品请求前后均验证黑洞仍成立；只在直接探针结束后启动 `SynCapture`，要求观察到一个产品SYN流及IPv6目标实际收到载荷。另附加实际节点的 `connect,close` 系统调用跟踪，按已取得的strace 6.13非阻塞 `EINPROGRESS` 格式，要求准确目标的IPv4 connect、该descriptor成功close、IPv6 connect依次发生；不使用延时阈值或SYN先后替代socket生命周期证据。允许descriptor复用和中间的无关API调用，首connect之前的close不能充当本次关闭证据。未知目标/close格式明确未覆盖，已识别重复或倒序失败；旧并拨的备用connect先于首socket关闭顺序会失败。
- 持久ATYP3 UDP：每个关联创建一个Rust工具进程，只绑定一个回环UDP socket；工具沿用已有 `client_wire` 正常认证格式和生产cipher库，直接保留原始域名头，不在客户端执行DNS。工具验证实际回复认证及ATYP1/4目标头，Python再逐字节比较端口和载荷。节点对本次唯一测试域名的实际DNS查询、目标收包和上报共同证明域名到达。首包成功后改变原域名DNS结果，要求后续仍到原目标、源socket不变且不再查询；两个不同原始域名解析到同一IP/端口时要求目标源socket不同。同时只抓工具到节点的UDP头，要求匿名transport flow只有一个，避免把客户端多会话误判为节点关联隔离。
- 已成功发送但目标不回包：两包均实际到达首选族同一socket，不迁移到备用族。零长度首包必须观察到目标收到 `bytes=0` 和实际空回复，随后非空包保持原socket；超时、未收到空包或未返回空回复直接失败，不再保留Mihomo空包不转发的豁免。
- IPv6无路由首包：在IPv6优先轮用文档测试地址，Rust工具的正常认证首包最终只到IPv4一次，第二包继续使用该socket。仅附加本夹具持有的节点进程，读取全部现有线程 `TracerPid` 确认实际附加后再发送；捕获参数为 `strace -f -ttt -s 0 --trace=sendto,sendmsg --attach=<owned-pid> --output=<private-file>`。依据已取得的strace 6.13 sendto实际格式，flags仅接受已观测的 `0` 或真实Rust发送链的 `MSG_NOSIGNAL`，严格要求产品自身的IPv6 `ENETUNREACH`、IPv4首包完整写入、IPv4第二包完整写入三条证据依次出现。单测链的实际样本只确认格式，不能代替本次release节点的跟踪证据。先检查所有已识别事件仍是期望三事件的有序子序列：重复、错误长度/结果或倒序直接失败，不能被另一条未知格式降级。仅在已识别部分仍兼容且存在未读取过的目标sendmsg/分裂syscall格式时标为未覆盖。
- 取消迟到DNS：门控真实UDP目标解析，账户API明确撤销并确认健康接口已应用后才释放已捕获的DNS回答；要求没有迟到目标收包、客户端回包或上/下行计费。此项覆盖账户退休阶段，不宣称包含进程退出、全部连接代次或所有取消窗口。
- 所有成功载荷上行之和同时对照目标实际接收总量、显式用例载荷总量和站点收到的流量累计，失败尝试、协议头及另一个测试用户不得混入。另检查真实API字段、品牌User-Agent、诊断日志脱敏、所有自建进程/线程/socket退出及临时运行目录清理。节点与Mihomo在受控清理开始前必须仍存活，结束退出码必须为实际验证过的0。strace证据结束前必须仍存活，发送SIGINT后必须返回实际验证过的-2、节点保持存活且全部线程TracerPid归0；中途退出、其他退出码、超时强kill或清理失败均不能通过。

只抓有界IP/TCP/UDP头，不保存抓包或载荷。每个头部捕获最多100000包、128个匿名flow、10000条头部观察，结束读取内核丢包计数；丢包、格式异常或清理失败不能形成有效证据。目标记录只保存族、长度、合成载荷SHA256和匿名source ID，不输出地址、端口或原始载荷。`tcp-product.strace` / `udp-product.strace` 是私有原始诊断材料，含本次合成地址/端口和descriptor，不属于应用脱敏日志，也不能发布；汇总只保留族、顺序是否成立、载荷长度、返回值及进程退出状态。凭据和测试CA仍仅写入新建0700目录的0600私有输入，禁止入库。

Rust UDP工具的首行只通过stdin管道传入 `server_port/method/password/protocol/user_id`；发送和接收命令也只走管道，不写凭据、原始载荷或工具stdout到日志。读写均有截止时间、每行上限16384字节、载荷上限4096字节，响应按精确字段/类型验证。每个工具必须在受控close前仍存活，close无额外输出且退出0；提前退出、响应EOF、未知错误文本、超时强kill或未关闭的关联均失败。输出保留独立 `udp_client_sha256` 和不含PID/地址/凭据的逐关联退出证据。

总结果为输出目录的 `sequential.json`，每轮另有 `result.json` 和 `events.jsonl`。`passed`表示全部请求项都有证据；`passed_with_limitations`表示所有已覆盖断言通过，但存在明确的 `not_covered` 项，两者退出码均为0，后者不得写成完整验收通过。任意已识别断言失败、故障未命中或清理失败退出1。结果仅描述受控loopback故障，不是公网网络根因结论或性能基准。

实施记录：已读取并沿用精确夹具接口，独立脚本及36项解析/私有标记回归源码已完成。TCP connect/close格式、strace受控SIGINT返回值、节点/Mihomo正常清理返回值及Rust UDP的MSG_NOSIGNAL格式已由主任务真实Linux进程取证；这些是新增断言的依据，不等同本脚本完整运行通过。开发机仅执行AST静态解析与 `git diff --check`；未导入脚本、启动程序、创建socket或运行测试。下一步由主任务在授权Linux隔离环境执行上述命令并核对实际产品trace，实际结果须另记，不能将本段当作通过证明。

## TCP 固定负载开销对照

`tcp_overhead.py` 是独立入口，不改变 `benchmark.py` 或 `resource_profile.py` 的负载和执行时间。它复用真实 `Fixture`、Mihomo、回环TCP echo目标及 `ProcessReader` / `measured`，不发送UDP测试载荷、不访问公网或生产站点。每个profile、限速档及发送块组合都重新创建Fixture、runtime和一个Mihomo进程；使用Running标记和目标接入屏障，先完成固定7字节warmup，再新建测量连接，无失败重试。

固定矩阵为 `chacha/aes256/host/protocol` 四种profile，`node_speedlimit=0/8192/64` 三档，应用 `sendall` 块大小1024/32768字节，每方向32MiB，合计24个场景。按 `baseline → updated → updated → baseline` 执行96个独立场景。真实换算由 `rust-node-config::legacy_rate` 给出：`max(node,user) * 128 * 1024` B/s；用户及carrier行的 `node_speedlimit` 保持0，8192为1GiB/s，64为8MiB/s。非零高档用于覆盖限速代码路径，低档用于观察实际有限速传输表现；这些值是配置证据，脚本不直接测量限速等待时长，不能用较慢的wall time单独证明某个内部等待分支命中。warmup留下的少量限速债务如实保留，不重置产品限速器。

可选 `--profile` 严格接受上述四个profile，`--scenario` 严格接受 `0:1024`、`0:32768`、`8192:1024`、`8192:32768`、`64:1024`、`64:32768`，含义为 `node_speedlimit:chunk_bytes`。例如先在下述命令追加 `--profile chacha --scenario 0:1024`，只执行4个ABBA场景以快速检查工具；再用新的结果目录省略两项筛选跑完整矩阵。筛选不缩小32MiB负载、不改变ABBA顺序，结果 `selection.full_matrix=false`，通过仅代表所选范围，不能写成完整矩阵通过。

载荷是固定种子的SHAKE256输出，逐段按完整预期内容比对，避免重复单字节块掩盖错序。记录 `completed_sendall_bytes`、`received_bytes`、`verified_received_bytes` 及 `sendall_calls`；失败sendall已写出的未知前缀不虚构为0实际发送量或完成量，结果明确只统计成功返回的调用。完整双向校验才生成 `completed_bidirectional_payload_bytes`。不对流量API的旧版下行整块预记账行为新增断言，成功写入计费的功能验收仍由专门回归负责。

资源记录使用runtime精确PID/starttime，含用户/系统CPU、原始tick与分辨率、RSS/PSS采样峰值、FD和线程数；CPU标准化为 `cpu_seconds_per_completed_bidirectional_gib`，失败测量保持null。wall吞吐从目标ready之后开始，进程CPU采样包含这次连接建立、载荷准备期间runtime后台工作；它不是纯粹某个函数的CPU开销。资源采样间隔为现有0.25秒，采样峰值不是真正连续峰值，RSS/PSS不等于分配次数。1KiB应用write也不保证runtime按1KiB read。结果包含客户端、echo及事件记录开销，不代表公网带宽或runtime最大吞吐。

在已授权远端的仅lo网络命名空间执行。所有二进制预先准备，父结果目录必须存在且满足既有私有权限要求；下面路径是需替换的示例：

```sh
python3 -m unittest discover -s deploy/nodes/rust-runtime-acceptance -p test_tcp_overhead.py
python3 -m unittest discover -s deploy/nodes/rust-runtime-acceptance -p test_resource_profile.py
sudo unshare --net /bin/bash -c '
  ip link set lo up
  exec python3 /root/fixture/tcp_overhead.py \
    --baseline /root/artifacts/jz-node-baseline \
    --updated /root/artifacts/jz-node-updated \
    --client /root/tools/mihomo \
    --output /root/results/tcp-overhead-001
'
```

可另选新结果目录追加 `--half-close-after-send`，每个发送线程完成后才执行 `SHUT_WR`，完整接收后还必须读到EOF；默认性能主测不半关闭。它不替代Rust层的短写、Pending取消、账户撤销、FIFO、计费、反向半关闭及限速等待回归。原短连接p50/p95与即时大包门禁继续由 `benchmark.py` 提供。

基线与更新版必须使用同一远端机器、Rust工具链、target、release参数、依赖锁定和诊断状态，外层保存构建命令及源码提交。脚本记录每个Fixture的二进制与Mihomo SHA256，并要求同一ABBA角色的二进制及全部场景Mihomo摘要不变；摘要一致不等同编译参数一致。分别认定批量写、限速缓冲复用收益时，用各单项构建分别执行ABBA；只跑合并版只能说明综合变化。至少检查两次baseline的波动，变化未超出该波动或CPU接近tick分辨率时，保持“收益未证实”，不要用单轮百分比作结论。

`comparison.json` 每完成一个场景就更新，保存全部成功和失败结果；每个场景自己的 `result.json` 在中断清理后也保存。总结果及退出码只有全部场景通过才为passed/0。只输出固定类别及异常类型，不打印地址、端口、凭据或异常原文；随机凭据、CA及私有配置仍留在0700结果目录，不得提交。清理检查原进程在停止前存活、所有本次进程正常退出0、资源线程结束及既有Fixture清理成功。开发机仅做AST静态解析和diff检查；本节不构成实际远端测试通过记录。

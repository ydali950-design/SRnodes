# 诊断控制与计数验收

`diagnostics.py` 复用同目录 `run.py` 的真实 Fixture，在只有 lo、无外部路由的 Linux 网络命名空间启动本次独立 `jz-node` 和 Mihomo。全部站点 API、目标和客户端均为本地测试服务，不连接生产站点，也不操作已有节点。脚本不会创建命名空间，必须由测试操作者预先隔离。

最初编写本测试时仅完成静态检查；后续b421080远端回归已完成13项普通诊断检查，未重复600秒自动到期。以下为复测命令，准确范围见仓库根目录VALIDATION.md，不将普通回归扩展为自动到期或高负载压力验收。

```sh
python3 deploy/nodes/rust-runtime-acceptance/diagnostics.py \
  --binary /root/artifacts/jz-node --client /root/tools/mihomo \
  --output /root/results/diagnostics-001
```

必需参数仅为 `--binary`、`--client`、`--output`。路径必须指向本地已备妥的可执行文件；结果目录必须尚不存在。沿用 `dns_check.py` 的 Linux/root 与私有目录约束：父目录及祖先由 root 持有，不允许组/其他用户可写；新目录 0700，文件默认 0600。需要 Python 3、OpenSSL 和支持现有 `-post-up` 就绪屏障的 Mihomo，目标版本为已核对的 v1.19.34。没有下载、pip 安装、业务请求重试或故障后的自动降级。

普通验收检查：

- 默认不开启 TCP 会话诊断；开启前已存在且持续 echo 的 TCP 不被追溯收录。
- 仅对本次拥有的 `Popen` 发送 SIGUSR1/SIGUSR2。发送前要求 runtime 健康就绪、未输出 `disabled`，并读取该进程 `/proc/PID/status` 的 `SigCgt`，核实两种信号均已注册；发送后必须收到精确控制回执。
- SIGUSR1 开始采样，重复 SIGUSR1 返回同 generation 的 `unchanged`；SIGUSR2 停止采样。原 TCP 在每次信号前后继续 echo。
- 新普通 TCP 在同一 `generation/session` 行内出现四个非零方向计数；目标两侧原始数据字节等于本次实际发送并收到的测试数据。
- 旧窗口关闭后继续使用旧 TCP，再开启新 generation。新连接建立前不出现会话行；关闭旧连接后，新窗口仍只包含新连接的精确目标字节。旧句柄不能向新窗口写计数。
- 真实 Mihomo 完成一次原生 UDP echo。最终汇总中，认证、目标发送、目标接收分别恰好一包且 payload 字节精确一致；监听接收和编码回送分别一包。还核对目标实际收到的 UDP 字节，避免只凭日志判通过。
- 所有已识别控制行、TCP 会话行、UDP 汇总行使用精确字段顺序、固定分类、整数范围和单位；拒绝额外键、重复键、未知分类和不完整行。最终核对会话计数单调、结束后无新行、API 合约与品牌 User-Agent 未变、所有程序日志不含测试口令/Token/API URL。每次 open/echo/UDP 实际发送的载荷文本也加入禁止泄漏列表，全部日志检查覆盖这些报文。

完整到期测试必须显式增加：

```sh
python3 deploy/nodes/rust-runtime-acceptance/diagnostics.py \
  --binary /root/artifacts/jz-node --client /root/tools/mihomo \
  --output /root/results/diagnostics-expiry-001 --check-expiry
```

该选项实际运行完整 600 秒窗口，每约 10 秒 echo 保持 TCP；约 300 秒再次发送 SIGUSR1，要求仍为同 generation 的 `unchanged`。窗口应在最初启动的 600 秒后自动 `expired`，允许最多 15 秒观察调度余量，不能从第二次信号重新计时。靠近边界的最后 10 秒停止新增测试载荷，防止把窗口外正常转发的字节计入窗口内期望值；到期后立即继续 echo 验证 TCP 存活。建议外层任务总时限至少 15 分钟，允许 SIGTERM 执行清理。

省略选项时，`result.json` 明确记录 `expiry.status=not_covered`、`reason=check_expiry_not_requested`；普通检查通过不代表自动到期已验证。采样容量和输出上限不做高负载压力测试，结果另列 `resource_limits_not_stress_tested`。

## TCP 诊断口径与限制

TCP 细节默认关闭，仅收录启用后通过认证的新普通 TCP 会话，不收录 UDP-over-TCP 为普通 TCP。SIGUSR1 开启 600 秒采样；已开启时再发送不会延期。SIGUSR2 只结束采样，不中断代理连接。

控制行字段为：

```text
event=tcp_diagnostic action=... generation=N reason=... window_seconds=600 admitted=N admission_omitted=N output_truncated_sessions=N output_bytes_before=N
```

`action` 为 `started/unchanged/stopped/expired/limit/disabled`。`admission_omitted` 是未获准采样的会话数；`output_truncated_sessions` 是输出预算耗尽时无法继续完整输出的会话数，两者不能混为一类。`output_bytes_before` 是本控制行输出前已累计使用的字节数，不包含本行；实际 16 MiB 预算会计入全部会话行、控制行和换行。

最多保留 256 个诊断会话记录，每个窗口累计采样最多 4096 个会话。达到这两项限制只拒绝新采样，已有采样继续；对应 `limit` 的 reason 为 `retained_limit/session_limit`。到期、主动停止或 16 MiB 输出预算耗尽才关闭窗口，后者为 `limit/output_limit`。`disabled/signal_registration` 表示信号控制注册失败，不能继续向进程发送这两个信号。

TCP 会话行中的 `generation/session` 仅为当前进程内诊断编号，不包含账号、用户 ID、源/目标地址、域名、节点口令、订阅或负载。`client_read_bytes/client_write_bytes` 是客户端侧编码流字节，`target_write_bytes/target_read_bytes` 是目标侧原始数据字节，四者不是同一口径，不能要求彼此相等。记录从认证后开始，不回溯认证前已读取的编码字节。

队列峰值是尚未写出的字节，包含首块部分写入后的剩余量。`*_gate_ms`、`*_rate_pending_ms` 和 `*_write_pending_ms` 分别表示门控、速率等待和写等待的累计时间。速率等待仅在对应持久 future 实际 poll 返回 Pending 时开始、Ready 时结束；已经 Pending 后因队列门控暂停轮询的时间仍在其中。这些区间可能重叠，不能相加解释为端到端耗时。细节是累计快照，不能把多条 `progress` 累加。`phase=end reason=window_stopped/window_expired/output_limit` 表示诊断记录停止，并不表示 TCP 关闭；实际会话结束使用 `completed/cancelled/timeout/io/network/codec/identity/policy/audit/limit/header/state/empty/dropped`。

## UDP 诊断口径与限制

UDP 仍为节点级固定分类汇总，独立于 TCP 可选窗口：

```text
event=udp_summary scope=node window_start_ns=N window_end_ns=N stage=... outcome=... reason=... events=N packets=N bytes=N bytes_kind=... saturated=false
```

`window_start_ns/window_end_ns` 为当前进程内单调计时边界；`events` 是该分类记录调用数，批量清理一次可以包含多包。`bytes_kind` 精确区分 `listener_datagram/encoded_datagram/encoded_stream/payload/none/mixed`。首包尝试、绑定或 DNS 失败没有独立持有的数据包，使用零包/零字节；同一包的终止丢弃另外记录，不能把阶段错误次数当成丢包数。

各阶段是不同观测边界，同一包会出现在多个阶段，不能直接相加推算丢包率。`accepted` 仅表示本机对应写操作成功，不证明远端接收；取消也不能解释为网络丢包。成功发送后再取消不会重复计为丢弃。输出分类容量上限 256，超出类别合入 `diagnostics/error/overflow` 并标 `bytes_kind=mixed`，不能归因到具体阶段。

退出队列只统计排空时实际取出的数据。Tokio 关闭 receiver 后，关闭前取得的 `Permit` 仍可能提交数据；晚于本次排空的提交不能保证被观测。实现保留原关闭流程，不为计数等待这些许可，不能宣称这里统计了全部取消丢包。原生 UDP 下行仍沿用原有编码后计费边界；新增诊断计数不改变计费。

## 输出、清理与生产启停

控制台只输出固定的 `PASSED diagnostics_acceptance` 或 `FAILED diagnostics_acceptance`。`result.json` 保存逐项结果、二进制哈希、覆盖范围与精确子进程生命周期；`diagnostic-evidence.json` 只保存经过严格 schema 验证的安全行。runtime 单个日志限 16 MiB、单行 4096 字节、安全记录最多 16384 条；最终所有日志累计不超过 64 MiB，超限即失败。

结果目录中 Fixture 的运行配置、TLS 文件和客户端目录含随机测试凭据，全部私有保留，不提交 Git、不整包公开。失败不在控制台打印原始异常、命令参数或日志。`finally` 无论成功失败都回收本次精确 `Popen`、目标服务及 socket，核对清理前存活与退出码 0；必要时 kill 的清理仍判失败。只清理 Fixture 自己创建且 dev/inode 匹配的临时 runtime 目录，保留结果目录。

生产启停不由此脚本执行。操作者必须先确认目标服务运行的是含本功能的已验证新二进制；取得所选 unit 的精确 `MainPID`，核对 `/proc/PID/exe` 与安装二进制身份、health 已就绪、没有 `disabled/signal_registration`，并确认两种信号已经注册。不能按进程名广播，也不能只因为进程存在就发送 SIGUSR1：旧程序未注册时信号可直接终止它。确认后仅向该 MainPID 发送 `kill -USR1 -- "$pid"` 开启、`kill -USR2 -- "$pid"` 停止，并在同一服务日志核对对应 generation 的控制回执。进程重启后必须重新获取和核验 PID。

本工具是受控回环功能验收，不是生产流量、公网稳定性、全部错误路径或性能基准测试。未经本次真实执行，不能把文档中的验收项写成已通过。

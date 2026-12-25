# 连接与传输对照

`benchmark.py` 在仅有 lo、没有外部路由的独立 Linux 网络命名空间内运行真实 SRnodes 与 Mihomo。使用同机 baseline、updated、updated、baseline 顺序，结果是包含客户端、Python echo 服务、调度和测试日志开销的整条合成链路表现；不代表公网带宽或 Rust 核心最大吞吐。

```sh
python3 benchmark.py --baseline /baseline-jz-node --updated /release-jz-node \
  --client /mihomo --output /results/benchmark-new
```

沿用 `run.py` 的隔离检查与随机测试账户/API，所有结果位于私有新目录。输入可执行文件须提前备妥；脚本不下载文件、不更改系统代理或外部网络。实际测试必须在远端隔离环境运行。

四种现有 profile 分别测量：

- 一次预热和16次新连接小包 echo。计时从 SOCKS 建连开始，到收到完整响应，保存原始样本及 p50/p95。
- 3次建立 SOCKS 后立即发送188416字节，保留即时大包路径，不加入目标接入等待。
- 16路同时发起连接及16KiB echo，逐项记录成功与失败。
- 目标接入后4MiB双向 echo；独立发送线程避免读写互等，完整接收并校验后再清理连接。
- UDP echo、负载后健康、API协议/品牌及退出日志脱敏回归。

追加 `--half-close-after-send` 可单独检查发送结束即半关闭写端的行为；该模式仍严格要求完整回显，失败不会改为通过。首轮真实Mihomo对照中，旧新版在提前半关闭时均出现EOF；仅将写端保持至回显完成，四种profile、ABBA四轮全部通过。该证据区分了普通持续传输与FIN触发路径，尚未确定提前结束发生在哪一端；不能据此宣称半关闭问题已修复。默认吞吐样本不包含提前半关闭。

失败样本不会从结果中消失，也不会作为成功延迟纳入百分位。所有测量继续采集；任一测量、最终协议、脱敏或清理失败均导致退出1。`comparison.json` 保存完整四轮记录。各轮二进制和客户端 SHA256 可用于复核输入；私有配置、CA/私钥和原始日志不得发布。

该脚本不制造 DNS、黑洞地址或公网故障；这些场景由独立受控故障验收及连接调度测试覆盖。Python目标服务的 accept 队列、GIL 和事件写盘均可能影响并发与传输结果，比较报告须保留这一限制。

## 可选固定负载资源测量

追加 `--resource-profile` 后，每种 profile 完成原有指标后再执行资源批次。默认不启用；原有首包、并发和持续传输计时不包含新增负载。仍使用同一轮运行中的 SRnodes，顺序及预热状态在 ABBA 四轮一致。

```sh
cd deploy/nodes/rust-runtime-acceptance
python3 -m unittest -v test_resource_profile
python3 benchmark.py --baseline /baseline-jz-node --updated /release-jz-node \
  --client /mihomo --output /results/benchmark-resources-new --resource-profile
```

两条命令均在远端隔离环境执行。单元测试只检查解析和模拟负载；实际资源与协议结果来自第二条命令运行的真实程序。

每个 profile 的 `metrics.<profile>.resource_profile.phases` 保存以下固定工作量：

| 阶段 | 工作量 | 指标 |
| --- | --- | --- |
| `connections` | 顺序建立512条新连接，每条发送固定 `resource-connect` 并完整回显，随后关闭 | 原始首包耗时、尝试/完成/未尝试数量、CPU秒/完成连接 |
| `bulk` | 一条新连接完整发送并接收32MiB，校验内容后关闭 | CPU秒/双向应用载荷MiB；32MiB上传加32MiB下载，归一化分母为64MiB |
| `held_connections` | 32条连接分别完成固定首包后保持打开1秒；内存快照前后再次逐条完整回显 | 建连前、保持32条时、关闭后的 RSS/PSS/FD/task 快照，以及保持时相对建连前的差值 |

`bulk` 始终保持写端直到回显完成；`--half-close-after-send` 仅控制原有4MiB专项，不改变资源批次。失败不重试：连接批次遇到首个失败即结束，保存错误类型、已完成和未尝试数量，其他独立资源阶段继续。负载失败或任一次采样失败使该资源 profile 及整个基准失败；失败阶段不生成归一化 CPU 数字。中断时保留已附加的阶段与样本，并进入夹具清理。

采样只使用 `Fixture.runtime` 返回的 `Popen.pid`，每次在内存读取前后核对 `/proc/<pid>/stat` 的进程身份和 `starttime`，不通过进程名查找，也不读取命令行、环境变量、fd目标或映射名称。CPU取该进程 `utime`、`stime` 的增量，按 `SC_CLK_TCK` 转为秒；不包含 Python、Mihomo 或其他子进程 CPU。计数仍包含 SRnodes 自身的后台API、日志及其他线程工作，没有做背景消耗扣减。[字段依据](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html)

`connections`、`bulk` 在首尾及约每250ms采样一次，保存原始样本、CPU ticks/秒、实际墙钟时间及内存首尾/采样最大值：

- RSS/PSS来自 `smaps_rollup` 的精确 `Rss:`、`Pss:` 字段，单位记录为KiB；不以缺失字段、权限错误或进程退出替代为0。
- FD和task来自该进程 `fd`、`task` 目录的数字项数量，不读取对象内容。
- `sampled_max` 是已采样的最大值，无法保证捕捉两个样本之间的峰值；这些字段不是原子的同一时刻快照。[内核说明](https://docs.kernel.org/filesystems/proc.html)
- `cpu_resolution_seconds` 记录CPU tick粒度；零tick增量只能表示在这一粒度下未观察到增长，不能宣称处理没有CPU开销。
- 32条保持连接的各快照同时记录健康接口的 `health_active_connections` 及读取时刻。该数包含TCP连接和UDP关联，健康状态每1秒刷新；原有UDP测试的关联可能存活60秒，因此不强求这个混合计数先变成0，也不将它当作即时TCP连接数。接口读取失败同样使资源阶段失败。
- 32条保持连接的前后差值受内存分配器复用、先前短连接收尾、UDP关联及后台API影响，不等于每条连接的独立分配大小；`after_close` 是立即快照，不代表已经回到空闲状态或通过内存泄漏检查。

采样线程在资源阶段退出时停止并等待结束，然后才可能执行 `Fixture.cleanup()`。读取 `/proc` 也会引入观测开销，固定资源负载的墙钟仍受 Python echo、Mihomo、调度和事件写盘影响。结果只能用于相同环境、相同固定工作量下的旧新对照；不得据此声称公网带宽提升或核心最大吞吐提升。若CPU增量仍接近tick粒度，应报告证据不足，不将小差异解释为提速。

## 成功地址短期排序对照

`success_address_compare.py` 复用现有真实 Mihomo、合成账户 API、DNS 服务和 SYN 采集器，在远端仅有 lo 的隔离网络执行 ABBA。旧版输入应是已经包含250ms错峰连接、尚未加入成功地址排序的二进制；新版包含本轮排序优化。两版都读取内容相同的 `DNS.toml`，不引入第二个核心或测试产品接口。

```sh
cd deploy/nodes/rust-runtime-acceptance
python3 -B -m unittest -v test_success_address_compare
python3 -B success_address_compare.py --baseline /baseline-jz-node --updated /release-jz-node \
  --client /mihomo --output /results/success-address-new
```

这两条命令均只在远端隔离环境运行。需要 Linux root、Python3、OpenSSL、预先提供的两个 SRnodes 二进制与 Mihomo，以及 AF_PACKET、回环 DNS 53端口权限。沿用 `Fixture.isolation()` 核验只有 lo、没有外部路由；输出必须是 root 私有父目录下的新目录。脚本不连接真实站点、不下载文件、不修改宿主网络或线上服务。

每轮只启动一次 runtime 和 Mihomo，使用同一合成账号、目标端口。受控 DNS 的 A 响应保持固定顺序且 TTL 为0，AAAA返回空响应。先对同一域名串行请求12次：第一个地址用已填满的 `listen(0)` 队列制造真实连接挂起，第二个地址为健康 echo；随后另一个域名反向返回健康地址、黑洞地址，完成12次健康对照。黑洞探针分别在正式采集之前和全部采集结束之后验证，避免把探针当成产品命中证据。

每次发送不同随机载荷并严格核对完整 echo。结果只保存载荷 SHA256/长度、耗时、新增黑洞 SYN flow数、旧 flow重传数、健康 accept/收包字节和 DNS 查询计数，不输出原始 IP、域名、源端口、序列号或包内容。复用的 AF_PACKET 采集器会读取最多160字节前缀，可能包含头后的数据；只保留 SYN 去重标识于内存，不保存这些前缀或载荷。采集器等到100ms无包后排空退出，并核验内核丢包统计；本轮已见 flow集合排除迟到重传。该采集仅用于隔离合成流量。

首次完整 echo 单独记录；后11次保存原始样本及最近秩 p50/p95。ABBA合并后，旧新各有2个首次样本、22个后续样本。正式通过必须同时满足：四轮每次完整 echo及清理成功；两版首次均捕获实际黑洞 SYN；旧版后续每次仍有新黑洞 SYN；新版后续全部为0；新版后续 p50低于旧版。健康对照必须全成功且无新黑洞 SYN，只报告其延迟，**不宣称健康路径提速**。每个阶段总墙钟时间严格小于30秒，避免固定成功窗口过期后混入重复样本。

任一请求、采集、DNS证据或清理失败都会使最终退出1。清理后还会按实际启动的两个进程名称核验 runtime、Mihomo 都已回收且退出码为0，聚合结果再次检查；`cleanup_completed=true`不能掩盖异常退出。单阶段遇到首个请求失败停止该阶段，保留失败及未尝试数量；其他阶段及ABBA轮次继续，取消后停止后续轮次。失败不会从结果消失或变成成功延迟。`comparison.json` 为最终结果，逐轮快照 `comparison-1.json` 等保留中途证据；各轮仍保留二进制/客户端 SHA256、合成配置及日志，私有目录不能直接公开发布。运行时日志单独核验测试域名/解析器地址脱敏，全部日志核验凭据脱敏；Mihomo自己的私有日志可能包含合成域名。

本脚本只验证一个现有 SSR profile、同账号/同域名/同端口的短期排序与健康对照。DNS换址、优选地址失效、恢复机会、账号/端口隔离、容量上限、到期与并发语义由产品 Rust 测试分别覆盖，不能把本黑盒结果写成这些场景已经实测。计时包含 Python echo、Mihomo、调度和事件写盘开销，仅证明受控黑洞重复连接场景；不代表公网提速或所有网络故障得到解决。

# Rust TCP connection worker

本库只处理已接受的一个 TCP 连接，支持当前 SSR 组合协议和 UDP-over-TCP。没有监听入口、配置同步、日志输出或独立后台任务。公共入口始终使用 `SessionCodec`，不包含自定义密码原语。

```rust
pub async fn run_connection(
    stream: tokio::net::TcpStream,
    peer: std::net::SocketAddr,
    view: std::sync::Arc<jz_runtime_transport::ListenerView>,
    services: std::sync::Arc<jz_runtime_transport::Services>,
    datagrams: std::sync::Arc<dyn jz_runtime_transport::DatagramFactory>,
) -> Result<(), jz_runtime_transport::TransportError>
```

调用方负责取得全局 TCP 会话 permit，并将整个 future 同时注册到全局及 `view.tasks`。worker 不重复取得会话 permit、不 spawn 任务；未完成拨号另受共享 `tcp_dial_slots` 限制，其容量与 `max_tcp` 相同。监听配置换代必须取消旧 view 并等待它的任务结束；账户换代使用现有 meter 撤销。所有异步阶段都处于监听取消保护下，身份确认后同时处于 `SessionContext::guard` 的账户撤销保护下。实际 connect、目标 write 和客户端 write 使用 relay 的账户门控接口。

## 顺序、计费和背压

一个状态机独占 codec。`receive` 产生的控制字节已经编码，直接进入同一下行 FIFO；目标响应经过 `encode_target` 后按生成顺序进入该 FIFO。每个队列最多 32 块、256 KiB。TCP 和 UDP-over-TCP 下行均预留 128 KiB 和一个块槽给控制回复，必要时另保留最多 128 KiB 的待 FIFO 控制尾部；该尾部排入前停止新的目标编码，客户端纯上行读取与解码不等待下行空间。两个方向分别推进读、限速、写和半关闭，避免客户端先发完请求再读响应时形成反向背压互锁。写操作使用取消安全的单次 `write` 和持久游标，短写只继续未写尾部，不重新编码或重放。

上行由 `TcpUpload` 统计实际写入目标的成功字节。普通 TCP 下行通过 `TcpDownload::poll_write_target` 统计客户端 socket 实际成功写入的编码后字节；Pending、失败、非空零写和取消不累计未写部分，短写只累计返回的成功前缀。容量裁剪、账户有效性检查、一次 socket poll 和累计位于同一账户短锁内，撤销后不能发送或记入新代账户。控制回复不计流量。UDP-over-TCP 继续使用原 `record_encoded_download` 首次尝试前整块累计路径，本轮未修改 UDP 口径。

上行限速使用客户端读到的 wire 长度；TCP 下行使用目标原始载荷长度，UDP-over-TCP 下行使用包含长度、frag、地址和端口的完整明文帧长度，均与流量记账分开。read 前未确认 UID 的块只记 listener 限速，不向后来确认的用户补债。后续多用户块同时受 listener 和用户限制。限速 future 保存在状态中，不因另一个方向就绪而重新创建；等待用户限速时不会反复增加 listener 债务。

客户端与目标读缓冲各 32 KiB。初始明文最多 128 KiB；padding 和目标头未完整时不消费原始缓冲。去 padding 后仍包含目标头的整块交给审计，随后才切出载荷。审计、DNS 和 connect 等待期间仍可发送已有控制回复。

## 生命周期

握手在可选 PROXY 头解析及会话初始化完成后计算，固定 10 秒，不因零碎输入重新计时。目标连接阶段使用按偏好顺序的A/AAAA查询，每批一族，每族最多16地址、总计32；备用查询直到上一族失败或预算耗尽才启动。hosts仍具有权威性，数字IP没有另一族替代地址。

从进入目标连接阶段开始，DNS、全局拨号许可排队和全部地址共用固定10秒期限。存在备用族时，首族最多使用前5秒，为备用族保留余量；不存在备用族时不预留这5秒。每会话只有一个实际拨号；存在后续地址或备用族时，取得许可后每次拨号最多3秒，同时受该族和目标截止约束。最后一个地址且没有后续族时可以使用剩余总时间。前一次socket future和许可完全释放后才开始下一地址，不做双栈或同族竞速。期限内不保证尝试全部32地址。

每次拨号前及取得全局许可后检查两层ACL和账户代次；取得许可后才创建真实socket future。取消或账户撤销立即终止DNS、排队和拨号。只有成功连接才接收业务载荷，不向其他目标重放。两端启用 TCP_NODELAY；Unix MSS 通过固定版本 socket2 的 `SockRef::tcp_mss()` 读取，501–1500 范围外或读取失败均沿用旧值1460。

同一 `Services` 最多记住1024个TCP成功地址提示，按真实账户端口、用户ID、账户代次、原样域名及目标端口隔离。IP头和域名字段中的IP字面量不建立历史。提示只调整当前族中已返回且通过两层ACL的地址顺序；历史属于备用族时必须等首选族完成，不跳过首选族，不等待、不补入旧IP。各族预算和目标总期限不会因历史命中而重新计时。

窗口从实际TCP成功并重新核验账户后开始，固定30秒；同窗口内重复成功或更换成功地址不续期。到期后新连接恢复原序机会，旧窗口中开始的迟到成功不能重新续期。明确连接失败、真实拨号超时或ACL拒绝只清该地址提示，保留原窗口截止；许可等待超时和父任务取消不当作地址失败。全Services唯一递增租约隔离并发迟到及淘汰后重插，旧连接不能覆盖新历史。历史不持久化，不输出目标、账户或原始错误，连接建立后的载荷、计费、限速和协议不变。

建立目标后，120 秒没有实际 socket 读写进展即超时。客户端 EOF 必须通过 codec 的三层完整性校验；上行排空后关闭目标写半边，下行响应继续。目标 EOF 后下行排空即向客户端发送 FIN，上行仍继续；如果此后客户端又要求下行协议控制回复，仅忽略无法发送的控制字节，同次解码产生的有效上行照常转发和计费。单次 I/O 错误只保留 ErrorKind，不包含地址、UID 或载荷。

## UDP-over-TCP

connecttype8 的初始地址/端口仅表示模式，不执行占位目标 DNS 或 ACL。初始 payload 和后续明文按 u16 总长度、frag、目标头、载荷循环解析；frag 非零消耗并丢弃完整帧，实际端口0拒绝。解析缓冲最多256 KiB，每次给公共解析器的切片最多128 KiB，另只保留一个待投递请求。

`DatagramFactory` 负责每帧实际目的地的 DNS/ACL、账户/会话/目标关联、成功 UDP 上传计费及响应来源核验。本 worker 使用有界 channel，不对交给 factory 的请求提前计费。factory 返回原始响应后，worker 进行 UDP-over-TCP framing → 完整明文帧限速 → SSR codec → 同一 FIFO，并只在首次写前记一次下行。factory 不得重复记录下行。

合法 UDP 响应加上 IPv6 来源头后也可能超过 u16 帧长度。framing 返回 `HeaderError::Limit` 时只丢弃这一响应，不进入限速、编码或下行记账，后续正常响应继续使用当前载体。

收到第一帧才打开 UDP channel。factory 的 60 秒自然空闲回收不结束 120 秒的 TCP 载体：必须等响应 channel EOF、旧工作者及 permit 释放后，下一帧才重新打开。已成功投递的请求不会保存或重放；关闭阶段尚未取得发送许可的本地请求仍可等新通道。channel 返回错误意味着此会话不能继续，本 worker 结束连接；单包可恢复错误应由 factory 丢弃本包并保留通道。TCP 客户端完整 EOF 后继续接收 UDP 回复，空闲期结束才关闭；残缺帧 EOF 立即拒绝。任何退出都会 Drop channel，取消其 UDP 工作者。

## 连接诊断

连接错误附带固定阶段及耗时：`tcp_setup`、`proxy_header`、`handshake`、`audit`、`target_dns`、`target_connect`、`tcp_relay`、`udp_relay`。纯DNS失败保留`target_dns`；开始拨号准入后，`target_connect`外层计时包含许可排队、串行尝试和之后的备用族解析，不能全部当作远端socket耗时。审计、DNS、connect期间并行写控制回复时，写失败先标记为`tcp_relay`。嵌套错误保留最内层阶段，原因通过`root_cause()`读取。

逐次尝试另汇总为`event=target_connect_attempt_summary`，只含地址族、固定结果类别、次数、耗时总和与最大值；daemon每5秒及退出时输出，锁外打印。此耗时包含全局许可排队；`abandoned`表示未正常结束的尝试，包括父任务取消，不能算作远端连接失败。不记录目标域名/IP、账号或原始错误文本。

TCP 建立后没有收到任何 SSR 字节就 EOF，返回 `EmptyInput`，分类为正常关闭而非混淆协议失败。合法 PROXY 头不算 SSR 输入，之后零 SSR 字节 EOF 同样处理。已经收到至少一个 SSR 字节后仍执行原完整性校验，半条混淆记录不能走零输入关闭分支。Required 拒绝缺少或非法 PROXY 头；Auto 在签名不匹配时保留输入并按普通 SSR 处理，完整签名识别后的错误头严格拒绝。Auto 的探测与握手共用原 10 秒总预算，等待首字节仍使用该预算，首字节就绪后的探测及读头另受 5 秒上限约束；分片不重新计时。

TCP 与 UDP-over-TCP 空闲超时分别标记为 `tcp_idle`、`udp_idle`；耗时从最后一次使原空闲定时器重置的有效活动开始，沿用原 120 秒期限。正常半关闭、取消、账户代次保护、计费和协议处理均保持原语义。新增测试源码覆盖零输入、部分输入、合法 PROXY 后关闭、阶段取消、握手期限、控制写错误归属及活动后的空闲期限；本机只静态编译，运行结果须由主任务在授权隔离环境取得。

## 验证边界

测试源码使用实际回环 TCP socket 验证状态机和计费，包含 TCP 与 UDP-over-TCP 客户端先上传 8 MiB 再读响应的镜像背压路径、控制空间/FIFO 上限、IPv4/IPv6 完整 UDP 帧限速、超长 IPv6 响应后继续正常响应、目标 FIN 后控制回复不丢同次上行、同一 TCP 载体 61 秒后重新开通 UDP 且不重放请求。最后一项使用遵循真实 factory 关闭顺序的测试替身及实际 TCP socket，实际 UDP 工厂集成由主任务另行验收。内部明文 codec 替身只用于这些测试，不模拟 SSR 密码算法，也不会进入公共入口。完整协议组合已由 session crate 验证，独立客户端互操作由主任务使用 Mihomo 验证。本子任务禁止运行本机测试/产品及远端操作。

```powershell
cargo fmt --manifest-path deploy/nodes/rust-runtime-tcp/Cargo.toml --check
cargo check --manifest-path deploy/nodes/rust-runtime-tcp/Cargo.toml --locked --offline --all-targets
cargo clippy --manifest-path deploy/nodes/rust-runtime-tcp/Cargo.toml --locked --offline --all-targets -- -D warnings
```

授权隔离 Linux 环境执行：

```sh
cargo test --manifest-path deploy/nodes/rust-runtime-tcp/Cargo.toml --locked --offline
```

Windows 全目标编译和 Clippy 覆盖测试源码。Linux 交叉检查被本机缺少 `x86_64-linux-gnu-gcc` 阻断，错误来自 TLS 依赖 aws-lc-sys；不能写作 Linux 编译或运行通过。多地址真实黑洞超时、Mihomo 完整握手/重放/身份组合、真实 DNS/ACL 和长期负载仍由主任务验收。

普通 TCP 成功字节计费新增测试覆盖 Pending/取消、短写后失败或撤销、计数容量裁剪、并发退役、控制/目标 FIFO、真实 socket 与诊断字节。仅完成本地格式与静态审查；运行结果由授权远端测试取得。

普通 TCP 队列只合并相邻且计费类别相同的块，每次最多32片、128KiB，不跨控制/目标边界；仅用栈上切片元数据，不复制载荷、不等待凑批、不循环排空。写入成功后按返回 n 跨块推进游标，立即回到双向调度；Pending/失败/取消保留原游标。单块或不支持 vectored 的 writer 使用 scalar，诊断包装完整透传两种入口。旧 UDP-over-TCP 队列路径不参与本次聚合。确定性调用数测试要求32个1KiB块合并为1次、32个8KiB块受128KiB上限分为2次，并验证完整字节/FIFO/短写取消；这些是测试writer调用数，不代表公网提速或真实系统调用计数。

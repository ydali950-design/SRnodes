# Rust 上传计量与目标套接字

本库实现用户已确认的上传口径：**只统计目标socket实际成功写入字节；未认证流量不归入任何用户。** 不包含完整SSR监听、协议验证、目标解析、ACL、节点配置同步或HTTP发送，不能直接部署替换旧节点。

## 账户与普通采样

`TrafficBook::new(max_accounts)` 限制同时活跃的逻辑账户数量，范围1..=65535。`open_account(port, user_id)` 中port是**用户的逻辑计费端口**，不是多用户承载物理端口；UID为正signed INT。每个活跃用户只允许一个逻辑port，同一个port只允许一个用户。重复开户拒绝，通过 `account(port, user_id)` 取得已存在的共享计量句柄。

一个 `AccountMeter` 汇总该用户所有连接、TCP/UDP、IPv4/IPv6流量。只有book可以创建它，克隆不会创建新计数。活跃UID通过BTreeSet索引去重，开户不逐人扫描。book为每次开户分配单调递增非零generation，达到u64上限后拒绝新开户，不回绕。账号、port和generation在句柄生命周期内不可改变。它们仅供业务归属使用，不应写入日志；计量/连接类型没有Debug或Serialize。

这里的generation仅表示book内计费账户的生命周期，不能替代SSR配置快照的generation。完整运行时仍需校验认证、配置代次、用户资格及连接令牌，再将通过验证的连接绑定到该账户。

`capture()` 返回现有 `jz_node_control::TrafficRequest` 并立即推进 `PlainTraffic` 基线。调用方将返回批次向普通流量API发送**一次**；无论失败、超时还是取消，均丢弃该批次，不回滚基线、不重放。没有序号、ACK、可靠队列或持久化。

`retire_many(&[meter, ...])` 先校验整个集合的当前Arc身份、port、UID、generation及重复项。然后按逻辑port固定顺序锁住全部活跃账户，采样**仍活跃账户增量和所有退役账户尾量**，调用一次capture。成功后撤销指定账户、释放锁、唤醒等待任务、forget精确旧基线并移除账户。校验、取得锁或capture失败时，整批不改变账户资格或采样基线；端口仍被原账户占用。`retire(&meter)` 包装该方法，单账户退役也采样整个book。空集合等效一次完整采样。

站点 `app/Controllers/Mod_Mu/UserController.php:202–206` 将 `count(data)` 写入本次节点在线数。**配置同步须将本轮所有移除账户交给一次retire_many，仅发送一次返回批次，不能循环逐人退役并逐人HTTP上报。该批次替代同轮普通采样，不能紧接着追加一次空采样上报。** 无新增流量的账户仍按现有PlainTraffic规则省略，不为了在线数构造零流量行。批次发送失败仍直接丢弃，不重放。旧任务持有的句柄无法退役新代，也不能用另一个book中相同数字身份的句柄操作当前book。成功写出的旧字节保留在旧账户，不转给之后的新用户。

为保持异常处理的事务边界简单，批量退役在所有账户锁内完成快照与capture；仅短暂阻止并发计数，不跨await、不执行网络或业务回调。单次写入/接收只取一个账户锁，不形成反向多锁依赖。最大账户规模下的锁持有耗时和真实负载尚未验收。

book通过 `&mut self` 串行处理开户、采样、退役；它的Drop会撤销所有外部计量句柄并唤醒等待写入/接收的任务，但**不会自动发送最后流量**。正常停止仍须用一次retire_many处理所有账户、提交完整尾批次后再丢弃book。Drop只作禁止继续写入的最终保护，不承诺进程崩溃时不丢计数。

## 显式认证边界

裸 `AccountMeter` 仅提供归属、快照和生命周期句柄，没有公开的写入计费接口。调用方完成SSR认证、主体验证、逻辑账户映射和配置资格核验后，显式调用 `AuthenticatedAccount::after_authentication(&meter)` 创建不可变绑定同一账户/代次的认证会话。创建函数**本身不验证SSR协议**，调用方不能以解密成功、用户存在或收到任意载荷代替认证。

上传绑定和下行计费只接受该认证会话。会话可以在建立目标socket前创建，但创建本身不增加流量；握手、auth/obfs sendback、控制响应仍不计入下行。TCP上传半关闭不撤销会话，下行目标响应仍可计费；整个账户退役后会话和所有绑定连接失效。未认证混淆握手不能借用别人的会话计费。

## TCP上传

`TcpUpload::unauthenticated(OwnedWriteHalf)` 只接受Tokio实际TCP目标的写半边。它不接受泛型AsyncWrite、BufWriter或加密缓冲器，避免“写入用户态缓存”被误计为成功写入目标socket。

调用方完成目标访问策略后，用已经过认证边界的会话调用一次 `bind_authenticated(&AuthenticatedAccount)`。普通端口的已认证 `AuthPrincipal::PortKey` 应映射到该普通账户；随机wire UID不参与计费。模式1混淆/协议身份一致性及模式2用户资格仍由上层落实。

未绑定时的write直接失败，不调用目标socket，也不累计或暂存数据。绑定后不允许再次绑定，包括绑定到同一账户；另一用户或另一代必须使用新的上传对象。

包装器实现 `AsyncWrite`，每次非阻塞socket poll与成功计数在账户短锁内完成。只有 `Ready(Ok(n))` 的n进入上传累计，Pending、错误均不计。非空输入返回0视为WriteZero并关闭写入状态。错误仅保留ErrorKind及固定类别，不保留原始地址、载荷或错误详情。没有跨await持锁。

调用方必须使用实际返回n推进原字节切片偏移，短写只重试剩余部分，不能重新编码。**取消write_all后不要从原始整段重新发送**：write_all可能已写出前缀且不返回前缀长度。可维护逐次write的游标，或在取消时关闭该连接；本库保留已经成功写出的计数，不撤销或重归属。

同一账户的撤销和写入通过同一短锁确定先后：已完成socket写入会先记账；撤销完成后不能再开始新的socket写入。撤销信号会唤醒所有Pending写任务，后续poll拒绝。socket flush/shutdown不增加计数；shutdown后不再接受新写入。输入半关闭及目标回包生命周期由完整relay处理。

## UDP上传

`UdpUpload::unauthenticated(UdpSocket)` 同样只允许一次 `bind_authenticated`。`send_to(payload, SocketAddr)` 接受已经移除SSR目标地址头的业务载荷。每次调用独立持有撤销等待器，在锁外通过支持多个等待者的 `writable()` 等待，再在账户短锁内执行实际socket的 `try_send_to` 和成功字节记账。没有逐包user_id参数，同一个关联不能跨用户/代次重绑，避免复用旧源IP/端口关联时串账。

成功返回n才累计；等待或错误不计。`WouldBlock` 只重新等待就绪，没有写出数据或增加计数；其他错误直接返回，不自动重放报文。**单次目标sendto错误只拒绝当前包，保留关联，下一包可继续发送。** 内部枚举区分目标I/O与本地资格/计数故障，不用原始错误字符串或ErrorKind猜测来源。报文超过非零剩余计数容量时只拒绝本包，后续较小报文可继续；容量已归零、账户撤销、锁故障、非法socket返回长度及异常短返回会终止上传对象。异常短返回先记录实际n，不把剩余部分作为第二个UDP包发送。空payload会实际发送零长度UDP报文，成功返回0、上传累计增加0；它仍属于已经成功发送。

`send_to_classified(payload, SocketAddr)` 与 `send_to` 共用同一发送、认证、撤销、计费和并发保护。新增返回错误 `UdpSendError` 的 `origin()` 精确区分实际 `try_send_to`（`SocketSend`）、就绪等待（`SocketReadiness`）、本地账户/状态门（`AccountOrState`）和系统调用成功后不合法的长度返回（`WriteResult`）。`raw_os_error()` 只保留实际操作返回的可选整数错误码；Display和转换后的 `into_io()` 仍使用原固定文案，不携带目标、载荷或原始错误详情。旧 `send_to` 的签名和错误封装不变。

`can_retry_target()` 只在同一socket尚无任何成功发送、且当前同步发送明确返回允许的本地路由错误时为true。Linux x86_64/aarch64允许的UAPI错误为 `EAFNOSUPPORT`（97）、`EADDRNOTAVAIL`（99）、`ENETUNREACH`（101），已对照锁定的libc 0.2.192 GNU/musl定义；其他平台保守返回false。任何 `Ok(n)` 都关闭该socket之后的回退资格，包括空报文 `Ok(0)`、异常短返回和非法长度。不能从最终错误种类或累计流量为0推断尚未发送。

该标志是发送锁内取得的单次结果证据，不是并发发送预留。执行目标选择的调用者必须独占新socket并串行消费首包结果；仅在标志为true时丢弃旧socket，重新检查账户、取消、目标权限及总预算后，才可在另一个新socket尝试该首包。成功后的数据、撤销、超时、就绪失败和其他错误均不能据此重放。模块本身不选择地址，也不自动重试另一个目标；普通并发 `send_to` 使用方式保持不变。

`recv_from`未绑定时直接拒绝；绑定后固定到发送端相同账户。每次调用用独立撤销等待器和 `readable()` 注册，在同一账户短锁内检查资格并执行 `try_recv_from`，撤销不会与成功接收发布越过同一门。`WouldBlock` 重新等待；账户退役后拒绝迟到回复，不向调用方返回成功载荷。同一关联允许多个接收等待者，并可同时发送；不再使用只保留最后同向Waker的 `poll_recv_from`。接收本身不增加下行计数；上层仍需核对目标来源、完成编码并在旧计费边界记录。当前接口未实现完整双向事件调度器。

实际UDP会受IP版本、套接字报文长度与路径MTU约束，这些由目标发送返回错误，不通过拆包绕过。该模块不负责目标DNS、授权目的地或UDP关联表。

## 下行与数值边界

普通 TCP 使用 `TcpDownload::poll_write_target`：按客户端真实 socket 成功返回的编码后字节数累计下行；Pending、失败及非空零写不计，短写后撤销只保留已成功前缀。计数剩余容量在同一账户短锁内先裁剪提交长度，再执行一次非阻塞 socket poll，最后累计实际成功 n；不会预扣，也不会在发送后才发现计数溢出。此入口只接受已绑定账户，握手和控制写使用原 AsyncWrite 路径且不计费。

`AuthenticatedAccount::record_encoded_download(length)` 仅供保留原边界的 UDP 与 UDP-over-TCP 目标响应：**第一次向客户端发送前计一次**。旧tcprelay.py:1316–1354的握手/auth/obfs sendback没有add_transfer_d，继续保持不计费。客户端短写、排队重试不能再次调用。此方法不自动知道调用方是否重复提交相同编码，完整relay必须将调用放在目标响应编码一次的边界。

`send_encoded_datagram` 在独立可写等待之前计入完整编码一次；共享监听socket的各次发送有自己的撤销与就绪等待者。每次 `try_send_to` 仍经过账户短锁，`WouldBlock` 不重复计费；等待中撤销或发送失败不回退旧下行计费边界。

u/d各自不超过signed BIGINT最大值。普通TCP上传及目标下行先把提交socket的切片限制到剩余计数容量，避免成功写出后才无法记录；UDP容量不足则在socket调用前拒绝整包。下行同样在累加前检查容量。失败没有截断为另一个账户，也不饱和吞掉已发送流量。

## 来源与验证

精确边界来自固定镜像 `ydali950/jz-slim@sha256:82ad4d5c3aa3499ab137f6a7c95d2842a9ab6e9467ef2dee6620c1f9eaddd531`：`shadowsocks/tcprelay.py:404–414`、`:1474–1485`，`shadowsocks/udprelay.py:714–725`、`:765–800`。普通采样使用本仓 `rust-control/src/traffic.rs`，没有改站点API字段或序号协议。

本机仅执行格式和全目标编译/Clippy检查，没有运行测试。根任务已在授权Linux独立network/mount/pid namespace、仅回环且无外部路由的环境执行29项本库测试和17项控制库回归，全部通过。随后API库的21项测试、main的1项和CLI的7项通过，包含新增2项真实socket到模拟HTTP的组合验证；本阶段合计75项，0失败、0忽略。

```sh
cargo fmt --manifest-path deploy/nodes/rust-relay/Cargo.toml --check
cargo check --manifest-path deploy/nodes/rust-relay/Cargo.toml --all-targets --locked --offline
cargo clippy --manifest-path deploy/nodes/rust-relay/Cargo.toml --all-targets --locked --offline -- -D warnings
# 下面仅在授权远端隔离环境执行：
cargo test --manifest-path deploy/nodes/rust-relay/Cargo.toml --locked --offline
```

测试包含合成4+6短写、WouldBlock/Pending/Interrupted、成功前缀后失败/取消、认证前拒绝、固定账户绑定、跨连接/传输聚合、撤销唤醒、旧代/异book退役保护、批量退役完整采样及失败不改变状态、计数边界、UDP单包错误/容量不足后继续、异常短返回、下行原口径和普通采样失败不重放。有界线程/通道测试让写入持锁与退役重叠，检查成功字节只进入一个尾批次。真实回环测试使用随机127.0.0.1与::1端口、合成载荷、5秒总期限，覆盖超长UDP失败后同关联小包成功、未认证/退役接收门、迟到回复、TCP半关闭后的目标响应及撤销后不送达。

`rust-api/src/tests.rs` 的组合测试确认HTTP 503后两次请求分别仅含成功上传10字节和新增3字节；另一项确认退役账户尾量与活跃账户增量合为一份POST，后续仅含活跃账户新流量。只验证模拟HTTP收体，不等于真实站点入账或数据库在线数验收。没有真实站点请求，完整SSR认证/监听/配置生命周期、生产负载、长稳对账及发布仍待后续。6.3 Astra极高和6.2 Astra极高静态复审均允许本阶段集成。

验收记录位于项目本地 `outputs/ssr-rust-upload-accounting/REPORT.md`；原始回执保存在私有调查目录，未提交Git。独立测试机宿主包、原服务监听/PID、resolver保持基线，无测试挂载或rootfs进程残留。

## UDP并发修复的验证范围

本轮新增7项测试源码：32路共享UDP上传、32路跨账户共享监听下行、8个等待接收者与同关联发送并行、全部接收者撤销与迟到包、取消最近接收者后保留早期等待者，以及上传/下行所有发送者独立撤销与计数。收发竞争使用真实回环Socket和线程屏障；发送取消使用真实Tokio Socket的 `try_io` 注入一次 `WouldBlock` 来确定性进入等待，不能称为真实内核发送缓冲拥塞测试。每项5秒总期限，只有合成载荷。这7项已包含在本轮授权远端 Linux 隔离环境的 relay 48项测试中，全部通过。本机未运行测试；上述受控竞争不代表真实内核拥塞、长期高负载或所有生产网络均已验收。

## UDP首包结果来源的验证范围

新增8项测试源码，覆盖精确同步errno白名单、相同ErrorKind但无系统错误码、其他系统错误码、就绪错误、未认证/撤销/计数容量、空包及普通成功后的回退关闭、短写/零写/非法返回、WouldBlock，以及真实回环socket上旧/新发送接口共享成功历史。合成系统调用返回只用于确定性验证分类与计费边界，不等同于真实路由故障。这8项已包含在本轮授权远端 Linux 隔离环境的 relay 48项测试中，全部通过。本机仅执行静态检查；此处的分类与计费验证不能替代生产路由、跨平台或长期负载验收。

## 普通 TCP 有界聚合写入

`TcpUpload`、`TcpDownload` 支持 vectored socket 写入，普通 TCP 目标下行使用显式 `poll_write_target_vectored`。上传及目标下行都在绑定账户短锁内先裁剪剩余累计容量，再调用一次实际 socket poll，只累计成功返回 n。最多32片提交给计量 socket；空片不制造流量，不支持将用户态缓存接入这个计费边界。AsyncWrite 的客户端控制/旧UDP载体入口仍不额外计费。没有新增配置或改变站点字段。

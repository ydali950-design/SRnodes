# jz-runtime-net

纯 Rust 的共享异步 DNS、审计匹配和 TCP 方向限速库。运行时不调用 Python，不创建代理监听端口，不记录计费流量。依赖 `jz-node-config` 的精确类型，未复制或猜测 API 字段。

## 公共接口

```rust,ignore
DnsResolver::new(servers: [IpAddr; 2]) -> Result<DnsResolver, RuntimeNetError>
DnsResolver::with_server_addresses(servers: [SocketAddr; 2]) -> Result<DnsResolver, RuntimeNetError>
DnsResolver::with_server_addresses_and_ipv6(servers: [SocketAddr; 2], ipv6: bool)
    -> Result<DnsResolver, RuntimeNetError>
DnsResolver::ordered_lookup(&self, target: &TargetAddress, port: u16, cancel: &CancellationToken)
    -> Result<TcpLookup, RuntimeNetError>
TcpLookup::has_pending_family(&self) -> bool
TcpLookup::next(&mut self) -> async Option<Result<Vec<SocketAddr>, RuntimeNetError>>
DnsResolver::resolve(&self, target: &TargetAddress, port: u16, cancel: &CancellationToken)
    -> async Result<Vec<SocketAddr>, RuntimeNetError>
AuditMatcher::new(rules: &AuditRules) -> Result<AuditMatcher, RuntimeNetError>
AuditMatcher::check(&self, bytes: &[u8], cancel: &CancellationToken)
    -> async Result<Option<u64>, RuntimeNetError>
TcpRateLimiter::new(bytes_per_second: f64) -> Result<TcpRateLimiter, RuntimeNetError>
TcpRateLimiter::wait_for(&self, bytes: usize, cancel: &CancellationToken)
    -> async Result<(), RuntimeNetError>
```

三种结构均可 `Clone`；克隆共享 DNS 缓存、审计预编译结果或相同方向限速债务。`TargetAddress` 来自 `jz_node_config::header`。调用方必须把审计错误视为拒绝转发，不得用 `unwrap_or(None)` 降级。更新规则时，先完成整个 `AuditMatcher::new` 再替换已发布实例。

## DNS

`DnsResolver::ordered_lookup`获得由调用者轮询的`TcpLookup`，`tcp_lookup`保留为相同语义的兼容入口。`next()`按优先族逐批取得A/AAAA结果，每批仅含一族；备用族直到调用下一次`next()`才查询。两族复用同一解析器缓存和64个查询许可，每族从首次轮询开始有5秒DNS上限（含排队），完整目标的总期限由调用方统一控制，TCP固定为10秒。每族最多16个去重地址；丢弃正在等待的`next()`会取消并消耗当前族，后续调用进入下一族，不恢复已放弃的查询，不启动脱管任务。`has_pending_family()`只报告是否还有未请求的族，不触发DNS。

数字IP仅返回原地址及端口，不查询DNS、不构造另一族地址。hosts任一家族命中时，两族hosts结果按偏好分批返回，不从网络补充。`resolve`仍保留单次返回首个成功族的接口；需要在建连或未发送首包失败后继续备用族的调用方使用`ordered_lookup`并持有同一次查询。地址查询本身不发送或重放业务载荷。

- 固定 hickory-resolver 0.26.4；`new`和`with_server_addresses`默认先A、后AAAA，不探测`::1`。`with_server_addresses_and_ipv6(..., true)`显式选择先AAAA、后A。偏好不代表该族实际可达，也不禁用另一族。`resolve`在首个地址族有结果时便返回；有序查询由调用方决定是否请求备用族。两种入口均不并发查询A和AAAA。
- 数字 IP 直接返回。其余名称按绝对 DNS 名称处理，不读取系统搜索后缀；ASCII 标签校验允许字母、数字、`-`、`_`。不隐式做 IDNA 转换。
- 读取一次系统 hosts，静态查询与 Hickory 共享同一份快照。网络查询之前先按既定地址族顺序检查 hosts；首选族没有 hosts 记录时先检查另一族，任一族命中便直接使用hosts，不发上游请求。两族都有hosts记录时，`resolve`只返回首选族，有序查询分别返回两批。使用显式传入的两个 DNS，重复服务器去重。UDP DNS查询支持TCP传输回退。没有外部备用DNS。
- 克隆共享最多 1024 条缓存；正向 TTL 上限 300 秒，负向 TTL 上限 30 秒。单次请求最多返回 16 个去重地址。
- 最多64个活动查询。`resolve`的排队和解析合计最多5秒；有序查询每族分别最多5秒，调用方必须另外限制整个目标的期限。内部单轮2秒、attempts=1。取消立即返回固定类别，缓存和hosts也不能绕过取消；等待期间不占普通线程。
- 与旧实现的差异：旧成功缓存统一保留 300 秒，新实现同时尊重服务器更短的 TTL；新实现明确设置有限负缓存。两个给定服务器可并发处理同一查询，但 A/AAAA 顺序不变。

## 审计兼容范围与预算

旧固定镜像的静态文件证据是 Python 3.7.9；摘要见 `legacy-python-evidence.json`。读取并验证了 registry 的 config descriptor 和 layer，未启动镜像。config 没有 `PYTHON_VERSION`，版本来自该层 Python `patchlevel.h` 的 `PY_VERSION`，并核对存在 Python 3.7 运行时路径。

Text 使用 CPython `PyBytes_Repr(smartquotes=1)`：包含 `b` 前缀、智能单双引号、反斜线及当前引号转义、`\t`/`\n`/`\r`，其余非可打印字节转成小写 `\xhh`。Hex 使用小写十六进制字节串，fancy-regex 的 `BytesMode::Ascii` 匹配。先依 API 顺序检查所有 Text，再依 API 顺序检查所有 Hex，返回第一个实际命中 ID；零长度匹配也是命中。

语法准入由完整递归解析器处理，表达式不重写。只接受可打印 ASCII 模式组成的以下 Python 3.7 子集：普通字符、转义标点、`.`、`^`/`$`/`\A`/`\b`、普通和非捕获分组、前瞻 `(?=...)`/`(?!...)`、分支、字符类及 ASCII 范围、`\d\D\w\W\s\S`、`\a\f\n\r\t\v`、ASCII `\x00` 到 `\x7f`、贪婪/懒惰量词、全局起始或分组范围内的 `i/m/s` 标志。因为匹配输入始终为 ASCII 表示，批准的 Unicode/字节字符分类在该输入范围保持一致。

明确拒绝反向引用、后瞻、命名分组、条件分组、原子分组、占有量词、`\B`/`\Z`、字符类外的 `\<`/`\>`、八进制或 Unicode 转义、非 ASCII 模式、`x/a/L/u` 标志、字符类集合运算及无法确认同义的其他结构。Python 3.7 将 `\<`/`\>` 作为字面值，而 fancy-regex 在字符类外赋予它们词边界语义，因此拒绝整套更新并保留调用方的旧配置；字符类内仍允许它们的字面值。一条不支持即拒绝整套规则；编译错误、匹配错误、取消、超时和资源超限都返回错误，绝不跳过规则。字符类中有歧义的写法也拒绝，要求明确转义。

预算是额外的运行时准入边界，不能表示支持全部 Python 正则：

| 项目 | 上限 |
| --- | --- |
| 规则数 / 单规则原文 | 4096 / 4096 字节，沿用 node-config |
| 全套模式原文字节 / 语法展开估值 | 64 KiB / 32 KiB |
| 单模式语法估值 / 嵌套 / 捕获组 | 16 KiB / 16 层 / 64 |
| 显式重复次数 | 128 |
| 总 VM 指令配额 | 256 Ki，按规则数分配，每条最多 16 Ki |
| 每个委托正则 NFA / DFA 大小 | 各 256 KiB；DFA cache 检查开启 |
| 每规则回溯 | 20,000 次 |
| 单次原始输入 | 128 KiB |
| 输入表示长度乘规则数的工作量估值 | 64 MiB；Text 按最坏 `4n+3`，Hex 按 `2n` |
| 共享 CPU 工作者 / 排队中调用 | 4 / 最多 64 个调用，满载返回资源错误 |
| 排队与调用等待 | 合计 5 秒 |

正则库的委托大小限制作用于每个委托子表达式，并非整个进程的总内存硬限制；语法总量、指令、输入、调用队列及工作者数同时受限。超时/取消不能强杀正在执行的一次 Rust 正则调用；CPU 闭包持有工作者 permit，直到它真实结束才释放。取消后不重放。每条规则前检查取消和期限，单条执行另受回溯与输入预算约束。排队输入复制也有界，取消后仍活跃的闭包最多 4 个。

调用位置由 runtime 保持旧行为：TCP 的首次目标阶段输入包含目标头；UDP 仅在新缓存会话分支检查。不能把每个任意拆分后的 TCP 块当成完整首包，也不能未经评审将 UDP 改成每包检查。

## TCP 限速

旧 `SpeedTester` 在读之前衰减 `sum_len`，当债务低于每秒速率时允许本次读，并随后加入已读字节。库保留此阈值和初始块突发：`wait_for(bytes)` 先检查并衰减旧债务，准入后一次加入本块。各用户同一方向的连接必须共享实例；上传/下载分别创建实例；速率使用 node-config 已计算的 bytes/second，不再乘 1024。

明确差异：此接口接收已经读到的块，在转发前等待，因此比旧代码多缓存一个块；使用单调时钟替代墙上时钟，等待粒度最低 1 ms、最长单次睡眠 1 s，等待时不持锁。极低正速率不会在浮点转 Duration 时溢出，可随时取消。0 表示不限速，负数和非有限值拒绝。限速用已读字节；实际流量计费由上层仅统计成功写入字节，二者不得共用计数。

## PROXY protocol

`proxy_protocol::read_tcp(&mut TcpStream, transport_peer, cancel)` 消费一个 TCP v1/v2 头，返回声明的来源地址；完整头以外的业务字节保留在流中。`proxy_protocol::parse_udp(packet, transport_peer)` 要求每个 UDP 包带 v2 DGRAM 头，返回来源地址和原包中业务载荷的借用切片。UDP 回包仍须由调用方发给实际传输对端。

兼容入口 `proxy_protocol::read_tcp_optional(&mut TcpStream, transport_peer, cancel)` 返回 `(来源地址, 已读业务前缀)`。逐字节匹配精确的 v1 `PROXY ` 或完整12字节 v2 签名；第一次不匹配即返回传输对端及全部已读字节，不额外读取业务数据。调用方必须先将前缀交给原业务解析器，再继续读取流。签名尚未完整时遇到 EOF，返回已有前缀；空 EOF 返回空前缀。完整签名后只执行严格解析，损坏、截断、超长或不支持的头不会降级成直连。

`proxy_protocol::parse_udp_optional(packet, transport_peer)` 在完整 v2 签名后复用严格 UDP 解析；以完整 v1 `PROXY ` 开头的包拒绝，因为 v1 不支持 UDP。其余包（包括不完整或不匹配的 v2 签名）连同传输对端原样返回，不复制、不修改载荷。完整 v2 签名后即使固定头不足16字节也拒绝，不能退回普通包。

严格接口仍要求 PROXY 头，兼容接口由调用方选择；两者都不验证上游身份。来源地址可能伪造，不能视为认证凭据。TCP 探测与解析共用 5 秒总期限，签名识别和分片进展均不会重新计时；取消优先。v1 使用 108 字节缓冲，线长最多 107 字节（含 CRLF）；v2 整头上限为 `MAX_PROXY_HEADER_BYTES = 4096`，包含 16 字节固定头。支持 IPv4/IPv6 与对应 STREAM/DGRAM；不支持 PROXY 命令的 UNSPEC/UNIX 地址族。LOCAL 跳过声明的整个头并保留传输对端，v1 UNKNOWN 也保留传输对端。

v2 扩展逐项核对 TLV 长度，忽略不使用的内容。CRC32C TLV 明确返回 `runtime_proxy_header_unsupported`，本版本不提供 CRC32C 校验；任何 TLV 均不赋予来源认证能力。失败只返回固定类别，不记录协议头或地址。实现依据 [HAProxy PROXY protocol v1/v2 规范](https://www.haproxy.org/download/2.9/doc/proxy-protocol.txt)。

解析器测试覆盖双地址族、UNKNOWN/LOCAL、TCP 各处分片和业务同包、全部256种普通首字节、签名各处失配及 EOF、逐包 UDP、长度/TLV 边界、完整签名后错误不降级、共享总期限及取消。模块不执行认证、业务转发或计费。测试存在不等于执行通过；运行记录由交付验收另行提供。

## 隐私与验证

本库不输出日志，错误枚举只含固定类别；DNS 名称、地址、审计模式和原始载荷没有 `Debug`。宿主的 tracing 配置必须保持 `hickory_resolver`/`hickory_net`/`hickory_proto` 原始调试事件关闭，避免第三方库输出请求对象。

本机仅执行以下静态检查，不运行测试或服务：

```sh
cargo fmt --manifest-path deploy/nodes/rust-runtime-net/Cargo.toml --check
cargo check --manifest-path deploy/nodes/rust-runtime-net/Cargo.toml --all-targets --locked --offline
cargo clippy --manifest-path deploy/nodes/rust-runtime-net/Cargo.toml --all-targets --locked --offline -- -D warnings
```

指定 Linux 测试环境安装 `python3` 后运行：

```sh
cargo test --manifest-path deploy/nodes/rust-runtime-net/Cargo.toml --locked
```

测试只监听回环随机端口，不改系统 DNS/hosts。`tests/python_reference.py` 仅供测试差分核验所有 256 单字节、全字节串、单双引号组合及批准语法，不是运行时依赖。脚本仅断言 Python 主版本为 3；已记录的测试环境使用 Python 3.13，其差分结果不能写成在 Python 3.7.9 上执行。固定镜像的 Python 3.7.9 版本由静态文件证明，和 Python 3.13 差分运行是两类独立证据。执行前不能将“测试源码已编译”写成测试通过。

# Rust SSR 服务端混淆

本 crate 只实现固定 SSR 源码的 `tls1.2_ticket_auth` 服务端外层字节协议，不进行真实 TLS 握手，也不包含 AES、SSR auth、转发、DNS 或流量 API。不能独立替换正式节点。

## 接入接口

```rust,no_run
use jz_ssr_obfs::{Server, METHOD};

# fn example(derived_cipher_key: &[u8], actual_start_unix: u32,
#            input_from_peer: &[u8], encrypted_reply: &[u8], now_unix: u32)
#            -> Result<(), jz_ssr_obfs::Error> {
let server = Server::new(METHOD, derived_cipher_key, actual_start_unix)?;
let mut session = server.session();
let received = session.receive(input_from_peer, now_unix)?;
// received.sendback: 已完整编码的握手字节，直接发给客户端。
// received.ciphertext: 直接交给 AES-CFB 解码器，不再过混淆层。
// received.server_name: 精确 SNI 字节，仅供路由，不写入日志。
let wire_reply = session.encode(encrypted_reply, now_unix)?;
// wire_reply 直接发给客户端。
# let _ = (received, wire_reply);
# Ok(())
# }
```

- `derived_cipher_key` 是现有 cipher 的派生 key，不是原始密码；本 crate 不派生 cipher key。长度须为 1..=1024 字节，当前 `aes-256-cfb` 使用 32 字节。
- `actual_start_unix` 必须传监听器实际启动的 Unix 秒。内部只做一次 `wrapping_sub(1800)`，调用方不能预先减去30分钟。
- 每个 TCP 连接使用独立 `Session`；同一监听器保留一个 `Server`，通过 `clone()` 或 `session()` 共享认证缓存。不能每次连接重新创建 `Server`。
- `receive` 收齐并认证 ClientHello 后只生成一次握手 `sendback`。即使同一 read 中还包含 Finished/应用记录，也会按顺序处理。
- `encode` 在 ClientHello 认证前返回 `NotReady`。ClientHello 认证后可发送应用数据，不要求先收到客户端 Finished；发送与接收状态分开。
- `receive` 的解码错误均为终止状态，调用方应关闭会话。`ReceiveClosed` 专指成功结束输入后的额外读取，不破坏仍可使用的发送方向。不要将不完整的记录、错误数据或 `sendback` 送入 cipher 解码器。
- `Server`、`Session`、`Received`、`ServerName` 没有 `Debug`/`Serialize`。错误只含固定类别，不包含地址、key、域名、IV或正文。

客户端 TCP 读到 EOF 后，先把最后读到的字节送入 `receive`，再调用 `Session::finish_receive() -> Result<(), Error>`。仅客户端 Finished 已验证且没有残留记录时返回成功；成功后该方法可重复调用，`encode` 仍能继续发送目标端响应，后续 `receive`（包括空输入）均返回 `ReceiveClosed`。这支持客户端结束上传后继续接收下行的 TCP 半关闭。

未完成的 Hello、CCS、Finished 或应用记录在 EOF 时返回固定 `TruncatedInput`（`obfs_input_truncated`），并终止收发两方向，后续操作返回 `Closed`。混淆层结束成功仅说明外层记录完整，relay 仍必须分别确认 cipher IV 和 auth 帧完整；不能据此发布未经认证的 payload。真正整条连接关闭时释放会话，不能将输入半关闭当作会话可复用。

## 已明确的边界

只接受精确方法名 `tls1.2_ticket_auth`。`tls1.2_ticket_auth_compatible`、`tls1.2_ticket_fastauth` 和其他名称直接拒绝，不自动降级成明文。

`Options::default()` 的时间窗口为86400秒；0明确禁用两项时间校验，但不禁用重放检测。保留旧代码的有符号32位时间差与启动时间下界。五分钟共享认证缓存默认最多4096项，可设置1..=65536；容量耗尽时拒绝新会话，不驱逐未过期记录。沿用旧缓存的顺序：先检查并刷新重复认证，仅新 nonce 会触发过期清理；条目恰好满300秒仍保留。系统时钟倒退不会缩短已保存的时间。

每次 `receive`/`encode` 最多输入256KiB。记录 payload 最多65535字节，接收仅保留一条不完整记录，最大65540字节；单次解码结果还可能包含上一调用已缓存记录中的数据。调用方仍需限制并发连接、发送队列和握手期限。本 crate 没有 socket，不能代替运行时的连接超时与背压。

应用记录按旧输出的随机分片形状编码；服务端握手保留可选 NewSessionTicket、32/40字节 Finished 和整段握手认证标签。随机数来自操作系统，HMAC/SHA1来自现有 RustCrypto 库；没有自行实现密码原语。

## 有意修正与未验收范围

- 缓存不足3/5/11字节的短包后再解析，支持任意 TCP 分片与多个记录合并；不会复制旧代码提前切片/解包的问题。
- ClientHello 各 vector、extension 与 SNI 长度逐项验证。SNI按字段解析并保留原始大小写；空 host表示没有可用于路由的名称。
- 上游 `obfs_tls.py:302` 的 host提取采用固定偏移48并扫描标记；此处用明确长度解析，属于已声明差异。`multi_user=1` 的 host路由必须由完整客户端互操作验收，不能仅凭单元测试宣布兼容。
- Session ID仅接受32字节，与上游客户端生成和服务端回包一致。上游接收端曾接受长度大于32但回包仍写固定长度32；本实现拒绝该不一致形式。
- 认证失败返回固定错误并终止，不复制旧版错误填充/明文降级路径。未实现 compatible/fastauth。
- 没有宣称多用户、真实客户端TCP/UDP、最终流量计数或生产长时间运行已验收。UDP不经过本混淆层。

## 构建与测试

在仓库根目录执行格式、静态编译和 Clippy：

```sh
cargo fmt --manifest-path deploy/nodes/rust-ssr-obfs/Cargo.toml --check
cargo check --manifest-path deploy/nodes/rust-ssr-obfs/Cargo.toml --all-targets --locked
cargo clippy --manifest-path deploy/nodes/rust-ssr-obfs/Cargo.toml --all-targets --locked -- -D warnings
```

仅在用户授权的独立测试机运行：

```sh
cargo test --manifest-path deploy/nodes/rust-ssr-obfs/Cargo.toml --locked
```

合成测试涵盖任意分割点、逐字节分片、Hello/Finished/应用数据合帧、发送与接收状态独立、整段服务端回包认证、输入/记录上限、固定方法拒绝、时间边界与回绕、共享缓存容量/过期/并发、SNI精确解析、固定错误脱敏，以及各阶段输入EOF截断和半关闭后继续下行。26项单测已在授权Linux独立测试机的mount/PID/network namespace通过，本机未运行测试。

### 旧版客户端互操作驱动

`examples/interop_server.rs` 只用于独立测试环境：固定使用32个 `0x42` 字节作为已经派生的合成 cipher key，读取当前系统时间，没有网络监听、真实配置和密钥参数。参考 Python 客户端的 `server_info.key` 应设置成相同合成字节。它不是正式客户端入口，不接收生产会话。

```sh
cargo build --manifest-path deploy/nodes/rust-ssr-obfs/Cargo.toml --locked --example interop_server
deploy/nodes/rust-ssr-obfs/target/debug/examples/interop_server
```

标准输入每行接受一条命令：`FEED <hex>` 输入客户端混淆记录，`ENCODE <hex>` 包装服务端合成 cipher 字节，`NEW` 新建会话但保留同一共享认证缓存，`QUIT` 退出。每条命令的响应以 `OK` 或固定 `ERR <类别>` 结束；`SEND <hex>` 是应交给参考客户端的线上字节，`DATA <hex>` 是解出的 cipher 字节，`HOST <hex>` 仅在这次取得 SNI 时出现。空结果保留空 hex 字段。驱动严格限制行长和输入长度，只输出合成测试材料；正式运行时不可照搬其字节输出行为。

`tests/upstream_interop.py` 是仅在独立 Linux 测试机运行的旧版客户端参考测试，不是产品运行依赖。下面两个路径须替换为测试机上明确的固定源码目录和已构建驱动路径：

```sh
python3 -I deploy/nodes/rust-ssr-obfs/tests/upstream_interop.py \
  --source-root /path/to/verified/ssrmu \
  --rust-binary /path/to/interop_server
```

驱动逐个核对 `tests/upstream-manifest.json` 中六个文件的 SHA256，只从核验后的内存字节导入上游模块，不把源码目录加入 Python 搜索路径。禁止读取真实 `configloader`、`apiconfig`、`userapiconfig`，测试注入的配置函数一旦被调用就失败；socket 审计事件也会失败。该 manifest 来自固定镜像的85文件提取清单，仅保留本测试所需六项。

覆盖六种 host/obfs_param 输入、0/1/2047/2048/2049/65535/262144字节、Hello和Finished每个分割点、逐字节输入、后续应用记录合帧以及 Rust 下行由旧 `client_decode` 回验。旧客户端握手解码仍接收完整服务端 flight；应用数据下行另外分片验证。总执行预算55秒，子进程命令最多5秒，结束或失败时终止专属子进程组并最多等待2秒。输出仅包含固定测试名称及 `PASS`/`FAIL`，不输出合成密钥、host、payload或线上字节。可由主任务外层再使用 `unshare --net` 隔离运行。

该参考驱动已在同一独立测试机的仅回环、无外部路由namespace执行通过，并在EOF修正后复测通过。输出包括42组host/长度组合及5组分片/合帧检查，最后为 `PASS upstream_interop_all`；分割点在组内逐项运行，不能把输出行数当作单元测试数。没有监听公网端口或调用真实站点。

来源与许可见 [NOTICE.md](NOTICE.md)。

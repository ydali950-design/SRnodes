# jz-ssr-auth

固定旧实现 `auth_aes128_md5`、`auth_aes128_sha1` 的 Rust 服务端认证/分帧模块。只处理外层 cipher 解密后的 TCP/UDP 字节；不监听端口、不连接目标、不计费、不调用站点，不包含混淆层或完整 SSR 后端。

协议来源为镜像 `ydali950/jz-slim@sha256:82ad4d5c3aa3499ab137f6a7c95d2842a9ab6e9467ef2dee6620c1f9eaddd531` 的 `shadowsocks/obfsplugin/auth.py`，文件 SHA-256 为 `4415B18495E85ED4ED53A8501221D2B7A796298979B3FD5EAF46B3065D893DB4`。工厂 `create_auth_aes128_md5`、`create_auth_aes128_sha1` 分别创建 `auth_aes128_sha1(method, hashlib.md5)`、`auth_aes128_sha1(method, hashlib.sha1)`。用户口令摘要、全部 HMAC 和 CBC salt 随协议选择；分帧、截断长度及编号规则共用。HMAC 使用 RustCrypto；单块 CBC 与旧 MD5 密钥派生调用 `jz-ssr-cipher`。没有自写密码原语。SHA1 新增路径的本轮执行结果必须单独记录，历史 MD5 验收不能替代。

## 接入接口

- `SharedAuthState::new(generation, max_principals, max_clients_per_user)`：同一监听生命周期共享的客户端/连接编号状态。两个容量必须非零。普通端口主体占一个 `max_principals` 名额。
- `AuthServer::new(generation, mode, port_key, credentials, max_users, shared, sizing)`：不可变监听配置快照。`credentials` 使用 `UserCredential::new(uid, password)` 创建，UID 必须在正 signed INT 范围。凭据数量受调用方显式提供的 `max_users` 限制；重复 UID 拒绝。
- `AuthProtocol::parse(name)` 只接受精确的 `auth_aes128_md5`、`auth_aes128_sha1`，对应 `Aes128Md5`、`Aes128Sha1`；`name()` 返回精确协议名，未知名称返回 `ssr_auth_protocol_unsupported`。
- `AuthServer::new_with_protocol(protocol, generation, mode, port_key, credentials, max_users, shared, sizing)`：显式协议入口。凭据使用 `UserCredential::for_protocol(uid, password, protocol)`；混用其它协议派生凭据返回 `ssr_auth_config_invalid`。`protocol()` 返回快照协议。原有两个 `new` 接口继续固定为 MD5。
- `PortMode::from_is_multi_user(0|1|2)`：分别对应普通端口、混淆识别多用户、协议识别多用户。其他值拒绝。
- `new_tcp_session_with_sizing(recv_iv, sizing)`：每个 TCP 连接单独状态，传入该连接实际 MSS 和有效 buffer。两个会话构造接口均返回 `Result<TcpAuthSession, AuthError>`，参数接受 `impl AsRef<[u8]>`。IV 必须来自同一个外层 cipher 实例解析的入站 IV，长度严格匹配 `key.method().iv_len()`：AES 16 字节、ChaCha20 IETF 12 字节；错误返回 `ssr_auth_iv_length_invalid`。`new_tcp_session(recv_iv)` 使用监听器构造时指定的默认 sizing；不能代替真实连接参数采集。
- `TcpAuthSession::decode(input, AuthTime)`：返回 `{generation, principal, payload, send_back}`。不完整首帧时 `principal=None`；完整认证、时间窗口和共享编号校验全部通过后才发布主体/业务字节。接收与发送的协议编号独立，初值 1，按 32 位回绕。
- `TcpAuthSession::encode(payload)`：封装下行数据，空载荷也生成协议空回应。单次输入最多 65,536 字节。仅认证后允许调用。
- `finish_input()`：验证上行 EOF 没有残帧，保留下行密钥/编号，支持 TCP 半关闭；后续不能再 `decode`。重复正常 EOF 无副作用。残帧或尚未认证即 EOF 会完整关闭。
- `close()`：取消或终止连接，清除会话密钥、缓存和主体。不会删除共享认证编号。丢弃会话同样释放会话资源。
- `decode_udp(&DecryptedDatagram)`：先核验 IV 长度，再执行认证；返回 `{generation, principal, payload}`。`encode_udp(payload)` 使用端口密钥封装响应，外层 cipher/UDP 发送由 relay 完成。

`AuthPrincipal::PortKey` 与 `AuthPrincipal::User(uid)` 仅表示本协议核验的主体。普通端口的 wire UID 不等于站点计费 UID。TCP 模式 1 可以使用端口密钥，也可以识别已配置用户；模式 2 要求已配置用户。UDP 模式 1/2 均要求已配置用户。所有模式的 UDP 下行认证都使用端口密钥，符合原 `server_udp_pre_encrypt`。

`AuthTime.unix_seconds` 用于原协议的带符号 32 位差值及 ±86,400 秒窗口；`monotonic_seconds` 必须来自所有共享调用共同的单调时间域。线程在加锁前采样可能乱序进入锁，共享逻辑时钟按 `max(上次, 本次样本)` 推进，不能将调度乱序判定为系统回退。真正的时钟域重置或异常由调用方时钟适配器识别，本库不能从乱序样本中区分这些情况。

`FrameSizing::default()` 是通用默认 MSS 1460、buffer 32768，不表示旧软件任意组合的实际参数。已核对 `tcprelay.py:159–160`：有效 buffer 为 `BUF_SIZE - obfs开销 - protocol开销`；`tls1.2_ticket_auth` + `auth_aes128_md5` 为 `32768 - 5 - 9 = 32754`。MSS 来自每连接的 `TCP_MAXSEG`，因此运行时必须逐连接传入实际 `FrameSizing::new(actual_mss, effective_buffer)`。显式 MSS 范围 501–1500，buffer 1–65536。原 `set_server_info` 将 `protocol_param.split('#')[0]` 转为整数，解析异常默认 64；本库不读取站点配置，relay 负责精确解析后传入容量。

## 生命周期、容量和未接入事项

共享状态必须由监听器持有，不能按连接新建或在连接退出时清空。相同监听生命周期的普通账户刷新应继续保留有效用户的编号窗口。每主体客户端容量遵循原 180 秒活跃窗口；同一编号重复、越界均拒绝。加锁保证并发重复准入最多一次成功。

`max_principals` 对整个共享状态生效，包含此前配置快照中已出现的主体；不能通过不断创建新 `AuthServer` 绕过总容量。达到上限后，未出现过的主体返回 `ssr_auth_principal_capacity`，已有主体的队列继续工作。没有静默逐出主体或删除 API，避免删除后旧快照重新插入并丢失重放保护。容量配置与保留状态的维护策略必须由 runtime 明确处理，不能在普通刷新时简单清空状态来绕过容量。

**当前没有用户刷新/撤销门和原子配置发布实现。** `generation` 构造校验与输出标签不能撤销已持有的旧 `Arc`；删除账户、更换凭据后旧快照仍可执行其本地认证。运行时接入前必须补原子发布、用户资格及代次门，并在实际转发、发送、计费前二次复核，防止验证后与撤销并发。不能宣称本库已经使旧连接失效。完整监听替换可以采用新代次，但普通刷新不得无条件丢弃仍有效用户的共享编号。

以下事项也交由 relay：模式 1 的混淆主体与协议主体一致性、用户到实际端口/计费账户映射、账户资格、目的地址/`connecttype` 解析、外层 cipher 的 EOF、连接取消、超时、网络 I/O 及协议错误后的连接策略。UDP 编码函数本身不授予发送权限，必须先完成请求认证和运行时资格检查。

本库只支持精确的 `auth_aes128_md5`、`auth_aes128_sha1`，不提供协议自动探测或兼容回退模式。普通站点流量上报已取消的序号/确认机制，与这里已有 SSR 协议内部编号无关。

## 输入与日志边界

单次 TCP 输入限制为 65,536 字节；初始认证帧最大 65,535 字节；数据帧最大 8,191 字节；上层输入加待处理帧有独立总界限。UDP 总长度含 cipher IV 不超过 65,535 字节，响应还预留 4 字节认证值。主体数、每主体客户端数及每客户端编号窗口均有界。

协议错误完整关闭该 TCP 会话，返回固定分类，不输出密码、密钥、IV、UID、报文或服务地址。`InputTooLarge` 对单次超长输入在消费前拒绝，调用方可以按网络预算终止连接。库不记录日志；凭据、监听配置、TCP 会话和明文输出类型没有 `Debug`/`Serialize`。调用方仍需保护自己持有的密码字符串和明文载荷。

相对旧实现的明确修正：首帧 UID 从累计完整帧读取，支持真正的 TCP 分片；认证完成前不执行用户绑定回调；严格校验帧长度与 padding 偏移；未知多用户 UDP 身份直接拒绝。旧 LRU 查询会改变顺序，随后再次 `first()` 删除可能删除另一个主体客户端，本实现只逐出刚确认不活跃的那个客户端。错误不返回明文兼容回退或 `E` 填充响应；这些策略不属于此认证模块。

## 合成测试与互操作驱动

本机仅执行静态检查。以下为本轮之前的 AES 版本记录，不能替代本轮新增方法验证：主任务已在授权Linux测试机的独立mount/PID/network namespace运行19项单测，并完成193次固定旧参考TCP/UDP双向交换，全部通过；测试仅有回环、无外部路由。单测与独立参考分开记录，未执行正式节点或真实站点上报。复现命令：

```sh
cargo test --manifest-path deploy/nodes/rust-ssr-auth/Cargo.toml --locked --offline
cargo build --manifest-path deploy/nodes/rust-ssr-auth/Cargo.toml --example interop_driver --locked --offline
```

`examples/interop_driver.rs` 从 stdin 读取一个 JSON 对象，到 EOF 后输出一个 JSON 结果。协议认证失败在 JSON `error` 返回固定错误分类；驱动输入错误返回 `fixture_request_invalid` 并退出 2。不接受真实密码/密钥或环境配置；不得当作生产服务。

固定合成参数：外层方法默认 `aes-256-cfb`，端口密码 `fixture-port-password`；模式 1/2 配置用户 901（密码 `fixture-user-password`）、902（密码 `fixture-second-user-password`）；接收 IV 为对应方法长度的字节 `07`（AES 16，ChaCha20 IETF 12）；Unix 秒 1700000000，单调秒 0；generation 7，MSS 1460，buffer 32754。以上均为测试值。

TCP 原有输入结构（以下字段必填，另支持可选 `protocol`、`method` 和 `wire`）：

```json
{"operation":"tcp","mode":2,"chunks_hex":[],"responses_hex":[],"finish_input":false}
```

`chunks_hex` 是已解 cipher 的认证/数据帧分片，按顺序送入同一会话；`responses_hex` 是期望 Rust 封装的下行业务明文。`finish_input=true` 在上行分片处理后、下行编码前检查 EOF，便于验证半关闭。输出 `received` 数组含 `generation`、`principal`、`payload_hex`、`send_back`；`principal` 为 null、`{"kind":"port_key"}` 或 `{"kind":"user","user_id":901}`。`encoded_hex` 数组对应下行帧，`error` 正常时为 null。随机 padding 不固定，参考端应解码比较明文和序号，而非要求整帧相等。

UDP 输入精确结构：

```json
{"operation":"udp","mode":2,"packet_hex":"","response_hex":""}
```

`packet_hex` 是 cipher 解密后的入站认证包；`response_hex` 为下行业务明文。成功输出 `generation`、`principal`、`payload_hex`、`encoded_hex`、`error:null`。空入站包会按协议报错。

驱动 JSON 上限 1 MiB；TCP 分片最多 4096 个、解码后合计 131072 字节；响应最多 16 个、解码后合计 65536 字节。生产库自身的单次输入限制仍独立生效。未知 JSON 字段拒绝。

## 旧参考最小依赖与注意点

`tests/upstream_interop.py` 配合 `tests/upstream-manifest.json` 校验固定镜像中 10 个文件的 SHA-256，只从已验证内存字节加载认证/依赖模块。禁止源码目录外链接、未列出的 shadowsocks 导入和网络 socket。`configloader` 仅安装阻断桩，任何配置访问均报固定错误，不读取实际配置。`encrypt.py` 只 AST 提取原 `EVP_BytesToKey`；启用 `--with-cipher` 时，`sodium.py` 只 AST 提取原 `SodiumCrypto` 类，并绑定系统 libsodium 的 `crypto_stream_chacha20_ietf_xor_ic`；不导入其配置、AEAD 或其它算法包装；`tcprelay.py` 与 `obfs_tls.py` 只 AST 校验 buffer/overhead 常量，不导入运行。Python 新版本的 `collections.MutableMapping` 映射到 `collections.abc.MutableMapping`。

认证类依赖 `auth_base`、`client_queue`、`obfs_auth_mu_data`、`auth_aes128_sha1`，以及原 `plain.plain`、`lru_cache.LRUCache`；标准库使用 `os/hashlib/hmac/struct/base64/time/random/math/binascii/logging` 等原导入。脚本需要 POSIX Python3、OpenSSL CLI 和已构建的 Rust example。子进程单次 5 秒、整套 55 秒限时，读写大小有界，只清理自己启动的进程组；输出只包含合成用例名称、PASS/FAIL 和固定失败类别，不打印密钥、报文、源码路径或原异常。

原 `server_info` 所需字段：`data`（`init_data()` 返回的共享对象）、`protocol_param`、`users`（`{uid:{'passwd':str}}`）、`is_multi_user`、`recv_iv`、`iv`、`key`、`tcp_mss`、`buffer_size`、`update_user_func`，以及原错误日志可能访问的 `client`/`client_port`。只允许填合成值；参考日志也不要引入真实站点配置。固定时间由参考测试注入。

原 Python 客户端 `pack_auth_data` 把零 IV 放在 `Encryptor` 的第三个位置；实际签名为 `(password, method, crypto_path=None, iv=None)`。更进一步，原 `encrypt.py` 显式 IV 分支使用了未定义的 `key`，所以只把参数挪到第四个位置仍不可用。参考适配必须在报告中披露：只替换 CBC 包装为已核对的旧 `EVP_BytesToKey` 加 OpenSSL 零 IV 单块调用，保留原认证类的封装/解析行为；或者以旧服务端解析及旧 `client_post_decrypt` 验证 Rust 输出。不能把未经修正的错误客户端输出当标准。

原 Python3 `client_udp_pre_encrypt` 对 bytes 使用 `.split(':')`，失败后走回退路径。脚本用合成预置 `user_key`/`user_id` 调用其已有已初始化分支，并用原 `server_udp_post_decrypt` 核验同一封装。旧服务端首帧分片读取 UID 的缺陷使其不能作为任意分片的预期结果：脚本先让原服务端按完整字节流回验，再把同一有效流分片输入 Rust；Rust 下行交原 `client_post_decrypt` 分片核验。

参考脚本包括 193 次 TCP/UDP 双向交换：普通端口、TCP 模式 1 的端口主体、模式 1/2 两个不同口令用户；首部 0–35 分割点、逐字节和混合分片；8100 分段及 32753/32754/32767 有效 buffer 边界；65536 字节 TCP、65511 字节 UDP 业务载荷；空下行回应和上行 EOF 后下行。单测另覆盖同监听不同 MSS、错用其他用户口令、共享容量/并发与序号回绕。远端最终输出为 `PASS upstream_auth_interop_all`，进程退出0；该互操作不能代替真实客户端经完整relay的端到端验证。

```sh
python3 deploy/nodes/rust-ssr-auth/tests/upstream_interop.py \
  --source-root /path/to/verified/ssrmu \
  --rust-binary /path/to/rust-ssr-auth/target/debug/examples/interop_driver
```

静态检查命令：

```sh
cargo fmt --manifest-path deploy/nodes/rust-ssr-auth/Cargo.toml --check
cargo check --manifest-path deploy/nodes/rust-ssr-auth/Cargo.toml --all-targets --locked --offline
cargo clippy --manifest-path deploy/nodes/rust-ssr-auth/Cargo.toml --all-targets --locked --offline -- -D warnings
```


## 本轮 12 字节 nonce 与跨层验证

认证层使用完整原始 IV 作为首部 HMAC 输入的一部分，不补零。构造阶段的精确长度检查防止外层方法与认证层错配。UDP 报文上限按当前方法 IV 长度计算。新单测逐个改变全部 12 个 nonce 字节，验证不能产生已认证主体或转发明文，并覆盖 cipher/auth 分片连接及 UDP 边界。

互操作驱动新增可选字段：`method` 为严格方法名（默认 `aes-256-cfb`），`wire` 为布尔值（默认 false）。`wire=false` 保留原认证明文接口；`wire=true` 时 `chunks_hex`/`packet_hex` 为带外层 IV 的完整 cipher 数据，`encoded_hex` 也是带 cipher 的响应。TCP 同方向共享一个密码状态；UDP 每包独立状态。固定合成口令不变，不能传入真实凭据。

新增独立参考调用（本子任务未运行，交由隔离测试机）：

```sh
# 旧 AES 认证参考回归（193 次交换）
python3 deploy/nodes/rust-ssr-auth/tests/upstream_interop.py \
  --source-root /path/to/verified/ssrmu \
  --rust-binary /path/to/rust-ssr-auth/target/debug/examples/interop_driver
# ChaCha20 IETF + auth 全程双向，需 libsodium 动态库（229 次交换）
python3 deploy/nodes/rust-ssr-auth/tests/upstream_interop.py \
  --source-root /path/to/verified/ssrmu \
  --rust-binary /path/to/rust-ssr-auth/target/debug/examples/interop_driver \
  --method chacha20-ietf --with-cipher
```

第二次运行额外覆盖 12 字节 cipher IV 与 35 字节认证首部的所有双段边界，最大 UDP 业务载荷为 65515 字节。脚本先用 RFC 标准向量验证 libsodium 参考适配，再复用固定旧 auth 客户端/服务端验证双向内容与身份。仍保留已披露的 CBC 参数适配和旧 Python3 UDP 已初始化分支；这些不代表原错误调用无需修复。结果必须单独记录，不能将编译成功或历史通过视为本轮互操作通过。

## SHA1 接口与待执行验收

驱动的 TCP、UDP 请求均新增可选字符串字段 `protocol`，默认 `auth_aes128_md5`；传入 `auth_aes128_sha1` 切换用户摘要、HMAC 和首部 salt。未知协议作为驱动输入错误拒绝。外层 `method` 与密钥派生规则不变，SHA1 多用户凭据派生为 20 字节。

`tests/upstream_interop.py --protocol auth_aes128_sha1` 调用已校验源文件中的原 SHA1 工厂。每次运行保留原有全部成功用例，并增加 TCP/UDP 的错误协议、错误用户密码、未知用户三类拒绝，共 6 个失败输入；拒绝时不得输出已认证主体或业务载荷。默认仍执行 MD5。每个协议的 AES 认证参考包含 193 次成功交换和 6 次拒绝检查，ChaCha20 完整 cipher 参考包含 229 次成功交换和 6 次拒绝检查。

本次新增单测覆盖 SHA1 的三种 AES 外层密钥与 ChaCha20、模式 0/1/2、全部双段分片位置、半关闭、空回应、双向编号回绕、UDP 边界、完整 nonce 绑定和凭据协议一致性。独立参考与单测均须在隔离测试环境实际执行；此提交没有写入新的通过结论。复现四组参考检查：

```sh
for protocol in auth_aes128_md5 auth_aes128_sha1; do
  python3 deploy/nodes/rust-ssr-auth/tests/upstream_interop.py \
    --source-root /path/to/verified/ssrmu \
    --rust-binary /path/to/rust-ssr-auth/target/debug/examples/interop_driver \
    --protocol "$protocol"
  python3 deploy/nodes/rust-ssr-auth/tests/upstream_interop.py \
    --source-root /path/to/verified/ssrmu \
    --rust-binary /path/to/rust-ssr-auth/target/debug/examples/interop_driver \
    --protocol "$protocol" --method chacha20-ietf --with-cipher
done
```

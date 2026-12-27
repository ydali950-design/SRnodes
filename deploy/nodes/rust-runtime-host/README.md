# Rust 运行时配置与健康检查

本库供节点运行时使用，负责读取受限 JSON 配置和提供本机 Unix 健康套接字。没有 CLI 密钥参数、代理监听、转发、部署或网络控制接口。所有错误均为固定类别，配置对象没有 `Debug` 或序列化实现。

## 配置

`RuntimeConfig::load(path)` 读取指定 JSON，并优先使用同目录精确名称 `DNS.toml` 中的 DNS 设置，不读取环境变量。JSON 文件最大 65536 字节，必须是当前有效 UID 所有的普通文件，group/other 不得具有读写权限；推荐 0600 或 0400。文件及路径中的符号链接均拒绝，逐级通过目录描述符打开，文件使用非阻塞打开避免 FIFO 等特殊文件等待。Windows 返回 `HostError::Unsupported`。

`DNS.toml` 最大 4096 字节，只接受必填的顶层 `DNS1`、`DNS2` IP 字符串，使用固定版本 `toml 1.1.2` 的真实 TOML 解析器，允许 TOML 注释和单双引号；拒绝未知、重复、缺失字段、域名、URL、端口，以及未指定、组播或广播地址（含对应 IPv4 映射地址）。文件必须是当前 UID 所有、单硬链接的普通文件，group/other 无任何权限；创建时固定 0600，已有 0400 文件也可读取。只有文件确实不存在时才回退到 JSON 的 DNS1/DNS2；损坏、权限错误、悬空链接和超限不能回退。更改后重启该实例生效，不改变其他实例。

默认配置保持 `DNS1 = "1.1.1.1"`（Cloudflare）与 `DNS2 = "8.8.8.8"`（Google），字段顺序不代表主备。run/check 检查最终生效的 IP 是否为单播地址。`RuntimeConfig::load_base(path)` 仅安全读取原 JSON，专供 identity/health，确保编辑错误的 DNS.toml 不妨碍身份核对和查看正在运行进程的健康状态；不能用于启动或检查代理流量。

`OUTBOUND_PREFERENCE` 控制目标地址族顺序，不改变 DNS 服务器地址。只有 IPv6 出站时，须将 `DNS1`、`DNS2` 配置为本机可达的 IPv6 DNS；默认的两个 IPv4 DNS 不能在无 IPv4 路由的网络中使用。切换到备用地址族同样要求相应路由可用，不包含地址族转换。

DNS 读取、超限、内容错误分别返回固定脱敏码 `runtime_dns_config_io_failed`、`runtime_dns_config_too_large`、`runtime_dns_config_invalid`，文件/路径/权限错误沿用 host 原分类，不输出 DNS 内容、地址或底层解析错误。

配置顶层必须是 JSON 对象，拒绝按字段位置排列的数组。字段区分大小写。未知、重复、缺失必填字段以及错误类型全部拒绝；数字字段不接受数字字符串。原有核心配置交由已验证的 `jz-node-control::NodeConfig` 校验，错误沿用其固定分类。

| 精确字段 | 类型 | 缺省值或范围 |
| --- | --- | --- |
| WEBAPI_URL | String | 必填，沿用 NodeConfig 的 HTTPS origin 校验 |
| WEBAPI_TOKEN | String | 必填，不写日志 |
| NODE_ID | u32 | 必填，再交 NodeConfig 校验为正数且不超过 i32::MAX |
| MU_REGEX | String | `%5m%id.%suffix`，原样交上层模板解析器 |
| MU_SUFFIX | String | `microsoft.com`，原样交上层模板解析器 |
| DNS1 | 数字 IP 字符串 | `1.1.1.1`，IPv4/IPv6 均可，不解析域名 |
| DNS2 | 数字 IP 字符串 | `8.8.8.8` |
| BIND_IPV4 | IPv4 字符串 | `0.0.0.0` |
| BIND_IPV6 | IPv6 字符串或 null | `::`；显式 null 禁用 |
| RUNTIME_DIR | 绝对路径字符串 | `/run/jznode-rust`，不能为根目录、含控制字符或 `..` |
| MAX_TCP_CONNECTIONS | usize | 4096，范围 1–65535 |
| MAX_UDP_ASSOCIATIONS | usize | 4096，范围 1–65535 |
| API_UPDATE_TIME | u64 秒 | 60，范围 1–3600 |
| PROXY_PROTOCOL | bool 或精确字符串 `"auto"` | 省略时为 Auto，兼容有头和无头连接；`false` 为 Off，不解析头；`true` 为 Required，TCP 要求 v1/v2 头、原生 UDP 每包要求 v2 DGRAM 头；无上游白名单，来源 IP 可被伪造 |
| OUTBOUND_PREFERENCE | 精确字符串 `"ipv4"` 或 `"ipv6"` | 省略时为 `"ipv4"`；表示出站首选族，另一族仍作为顺序备用 |

`ProxyProtocolMode` 公开为 `Off`、`Auto`、`Required` 三种状态，`proxy_protocol_mode()` 返回当前状态。字段省略与显式 null 严格区分：null、数字、数组、对象以及 `"AUTO"`、`"off"`、`"required"` 等字符串均拒绝；重复字段仍拒绝。序列化仅模式枚举时保持 Off/Required 的旧 JSON 布尔值，Auto 序列化为 `"auto"`，不会给含密钥的 `RuntimeConfig` 增加序列化或 Debug。

`OutboundPreference` 公开为 `Ipv4`、`Ipv6`，`outbound_preference()` 返回当前出站首选族。仅接受上述两个小写字符串；null、数字、bool、数组、对象、重复字段、额外空格与大小写别名均拒绝。新旧配置缺少此字段时统一采用IPv4优先，不根据宿主IPv6能力或 `BIND_IPV4` / `BIND_IPV6` 推断。监听配置仅控制接入绑定；出站首选项同时传给站点API和目标DNS/连接策略，表示先尝试指定族、失败后按各传输的安全规则顺序使用另一族，不表示禁用另一族，也不扩大自动重放权限。

`control_socket()` 返回 `RUNTIME_DIR/NODE_ID/control.sock`，Unix 下配置读取时同时核验平台套接字路径长度。复制 `node-config.json.example` 到仓库外文件，填入实际值并设置正确属主及 0600；示例中的地址和口令均不是实际配置。模板内容的语义仍由上层已有模板构造器验证。

`from_json(bytes)` 提供相同的纯内容验证，供 `configure` 写入前检查；不访问文件，也不检查属主/权限。正式启动仍须使用 `load`。调用方负责输入字节中密钥的生命周期。

公开接口：

```rust
RuntimeConfig::load(path: impl AsRef<Path>) -> Result<RuntimeConfig, HostError>
RuntimeConfig::load_base(path: impl AsRef<Path>) -> Result<RuntimeConfig, HostError>
RuntimeConfig::from_json(bytes: &[u8]) -> Result<RuntimeConfig, HostError>
RuntimeConfig::core(&self) -> &NodeConfig
RuntimeConfig::mu_regex(&self) -> &str
RuntimeConfig::mu_suffix(&self) -> &str
RuntimeConfig::dns_servers(&self) -> [IpAddr; 2]
RuntimeConfig::bind_ipv4(&self) -> Ipv4Addr
RuntimeConfig::bind_ipv6(&self) -> Option<Ipv6Addr>
RuntimeConfig::runtime_dir(&self) -> &Path
RuntimeConfig::max_tcp_connections(&self) -> usize
RuntimeConfig::max_udp_associations(&self) -> usize
RuntimeConfig::api_update_interval(&self) -> Duration
RuntimeConfig::proxy_protocol_mode(&self) -> ProxyProtocolMode
RuntimeConfig::outbound_preference(&self) -> OutboundPreference
RuntimeConfig::control_socket(&self) -> PathBuf
```

## 本机健康通道

```rust
HealthState::new(snapshot: HealthSnapshot) -> HealthState
HealthState::update(&self, snapshot: HealthSnapshot) -> Result<(), HostError>
HealthState::snapshot(&self) -> Result<HealthSnapshot, HostError>
async fn serve_health(path: impl AsRef<Path>, state: HealthState,
                      cancel: CancellationToken) -> Result<(), HostError>
async fn health_check(path: impl AsRef<Path>) -> Result<HealthSnapshot, HostError>
```

`HealthState` 可克隆，共享短时 `Mutex`，只在锁内复制七个数值字段，不跨 `await` 持锁。`HealthSnapshot` 的全部字段为 `ready: bool`、`listeners: usize`、`users: usize`、`config_revision: u64`、`last_sync_age_seconds: u64`、`active_connections: usize`、`shutting_down: bool`。不包含身份、地址、配置或日志。反序列化只接受 JSON 对象，拒绝数组、未知和重复字段；保留字段访问器，不经由会丢失重复键的中间对象。

服务器创建缺失目录时使用 0700，最终节点目录必须属于当前 UID 且权限为 0700；已有不合格目录直接拒绝，不修改其权限。路径中的目录必须属于 root 或当前 UID，不能由 group/other 写入；可信属主的 sticky 目录（例如 `/tmp`）允许作为上级目录。该边界不保护同 UID/root 的主动篡改。

服务器持有 `control.lock` 的独占非阻塞 `flock`，覆盖探测、绑定、服务和清理全过程。锁文件为当前 UID 所有的普通文件、0600、单一硬链接；不删除锁文件，避免另一个进程创建第二把独立锁。套接字权限为 0600。已存在路径必须是当前 UID 的 0600 套接字；连接成功或一秒探测超时均视为已有服务，拒绝替换。仅在连接明确被拒绝、仍持独占锁且设备号/inode 未变化时清理残留。退出只清理自己记录的套接字 inode，路径被替换则返回固定冲突错误并保留替换物。

正式套接字先在同一私有目录以随机短文件名暂存。持锁期间记录暂存文件名、设备号与 inode 到 `control.lock`，设为 0600 并再次核验属主、类型和身份后，通过 `renameat_with(NOREPLACE)` 原子发布为正式路径，绝不覆盖已存在的目标。正式路径不会暴露尚未校验的初始权限。

下次启动仅在锁内记录完整有效、暂存路径仍为当前 UID 的同一 socket inode 且连接明确被拒绝时清理暂存残留。写入归属记录前崩溃或记录不完整的残留不会按名称删除，也不修改其权限；新实例改用新的随机暂存名，不因这些残留停住。已存在且权限不正确的正式路径继续拒绝，不通过自动 chmod 掩盖异常文件。锁文件记录最大 512 字节，不含配置、身份凭据或 Token。

每个连接只发送一份 JSON 并关闭，最久一秒；同时最多 32 个健康客户端，不读取或执行命令。取消会停止接收、终止并回收健康客户端任务，然后关闭监听和清理自身套接字。提前取消不创建目录。

客户端连接与读取合计限时两秒，最多读取 4096 字节；读取满此上限即拒绝，正常七字段响应远小于此值。客户端不把连接成功当作健康：上层 CLI 必须判断 `snapshot.ready && !snapshot.shutting_down`。Windows 的两个 Unix 健康函数返回固定 `Unsupported`，没有网络回退。

## 验证边界

本子任务只执行格式、Windows/Linux 交叉编译及 Clippy，不运行本机测试或程序，也不连接远端。测试源码覆盖 JSON 对象限制/类型/未知/重复字段、默认值、核心配置、权限和符号链接、并发启动冲突、已有活服务、残留套接字、inode 替换保护、取消、只发送一个响应、响应大小与超时，以及 chmod 前崩溃的暂存恢复、不覆盖发布、未证实归属残留保留。健康测试临时目录显式使用 0700，恶意权限反例仍保留。实际运行结果由主任务在隔离 Linux 测试环境记录。

```powershell
cargo fmt --manifest-path deploy/nodes/rust-runtime-host/Cargo.toml --check
cargo check --manifest-path deploy/nodes/rust-runtime-host/Cargo.toml --locked --offline --all-targets
cargo clippy --manifest-path deploy/nodes/rust-runtime-host/Cargo.toml --locked --offline --all-targets -- -D warnings
cargo check --manifest-path deploy/nodes/rust-runtime-host/Cargo.toml --locked --offline --target x86_64-unknown-linux-gnu --all-targets
cargo clippy --manifest-path deploy/nodes/rust-runtime-host/Cargo.toml --locked --offline --target x86_64-unknown-linux-gnu --all-targets -- -D warnings
```

主任务隔离 Linux 执行：

```sh
cargo test --manifest-path deploy/nodes/rust-runtime-host/Cargo.toml --locked --offline
```

依赖 API 以固定版本本地源码核对：`rustix 1.1.4` 的 `openat`、`fstat`、`statat`、`flock` 、`unlinkat` 和 `renameat_with(NOREPLACE)`；异步版本与现有 relay 一致，`tokio 1.55.0`、`tokio-util 0.7.20`。锁为操作系统咨询锁，所有本程序实例均遵守同一锁协议。

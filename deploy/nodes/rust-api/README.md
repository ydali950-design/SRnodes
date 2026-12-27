# Rust 节点 API 通道

这是 SSR 全 Rust 迁移的第一阶段代码，依赖相邻 `rust-control` 库。当前提供有界、可取消的账户/节点 HTTP 通道及 `check-api` 诊断命令，不包含 SSR 监听、协议、混淆、TCP/UDP 转发或常驻同步循环，不能替换正式节点。

## 现有协议

| 方法 | 路径 | 查询参数 | 成功数据 |
|---|---|---|---|
| GET | `/mod_mu/func/ping` | `key` | `ret=1,data="pong"` |
| GET | `/mod_mu/nodes/{id}/info` | `key` | `ret=1,data` 为对象 |
| GET | `/mod_mu/users` | `node_id,key` | `ret=1,data` 为数组；节点额度耗尽时为 `null` |
| GET | `/mod_mu/func/detect_rules` | `key` | `ret=1,data` 为对象数组 |
| GET | `/mod_mu/func/relay_rules` | `node_id,key` | `ret=1,data` 为对象数组 |
| POST | `/mod_mu/users/traffic` | `node_id,key` | `ret=1,data="ok"` |
| POST | `/mod_mu/users/aliveip` | `node_id,key` | `ret=1,data="ok"` |
| POST | `/mod_mu/users/detectlog` | `node_id,key` | `ret=1,data="ok"` |
| POST | `/mod_mu/nodes/{id}/info` | `node_id,key` | `ret=1,data="ok"` |

来源：站点 `config/routes.php`、`app/Controllers/Mod_Mu/{FuncController,NodeController,UserController}.php` 与固定镜像 `webapi_utils.py/web_transfer.py`。GET users 会更新节点心跳，诊断命令仅调用 ping。节点和用户数据目前只核对外层类型，不会应用到监听端口；后续运行时必须完成字段级解析和事务性配置更新。

普通流量请求只有 `data` 数组以及 `u,d,user_id`，没有序号或确认队列。调用方先用 `PlainTraffic::capture` 推进基线，再调用 `NodeApi::traffic` 一次；发生超时、取消、断连时丢弃该批次，不能自动补发。失败响应不代表站点没有入账。

控制接口对应 `NodeApi::detect_rules`、`relay_rules`、`alive_ip`、`detect_log`、`node_status`。在线地址正文为 `{"data":[{"ip":"192.0.2.7","user_id":901}]}`；审计正文为 `{"data":[{"list_id":42,"user_id":901}]}`；状态正文为 `{"uptime":"123.45","load":"0.12 0.34 0.56\n"}`。状态 POST 保留旧实现的 `node_id` 查询参数，GET 节点信息不带该参数。所有 POST 的 HTTP 正文均最多发送一次，禁止收体后因超时、断连或失败响应自动补发；仅明确发生在 HTTP 发送前的连接失败允许顺序尝试下一个地址。

`AliveIp` 使用 `IpAddr`，`DetectLog` 使用精确的 `list_id/user_id`；用户 ID 限于正数 signed INT，规则 ID 限于正数 signed BIGINT。`NodeStatus::new(uptime, load)` 验证非负有限数值，uptime 不超过 FLOAT 范围且字符串不超过64字节；load 为三个数值且不超过数据库 VARCHAR(32) 长度，保留输入格式。单批控制上报和规则列表最多65,535项。请求及响应正文均最多8MiB。账户、节点及规则响应在构建 JSON 值前递归拒绝所有重复对象键，保留键的原始大小写；规则不接受 `null`。这些带身份和地址的数据类型不实现 `Debug`，上报类型不对外提供 `Serialize`，避免意外记录原始数据。

## 网络与生命周期

- 生产构造函数只接受 HTTPS，保留证书和域名验证；不跟随重定向、不使用环境代理、不自动重放 HTTP 请求。
- `NodeApi::new` 默认 IPv4 优先；`new_with_ipv6_preference(config, true)` 改为 IPv6 优先。系统 DNS 一次取得地址，两族 TCP 不竞速，按优先族顺序建连；数字 IP 只连接该地址。每族最多16个去重地址，保留系统解析顺序。
- 每次请求总期限10秒，覆盖系统 DNS、全部建连尝试和响应读取。双栈解析完成后为备用族保留剩余预算的一半；单地址 TCP/TLS 建连最多3秒，族预算边界进一步缩短。连接成功后等待 HTTP 响应仍受同一个总截止约束，不因族预算到期再次发送。
- 每个 `NodeApi` 独立缓存最多16个单地址 reqwest 客户端及其 TLS 配置；临近族预算边界的短超时客户端不写入缓存。API 通道固定 HTTP/1.1，并关闭 reqwest 内部连接池，每次请求独立建立 TCP/TLS 连接。代价是每个 API 请求增加建连开销；数据代理 TCP/UDP 不受影响。请求重新解析域名，只从本次解析结果选择地址，不把缓存的旧地址额外插入解析结果。
- 锁定的 hyper-util 0.1.22 在共享池归还连接时可能把另一个请求正在进行的建连转为后台任务；即使等到响应体 EOF，后台 `on_idle` 仍有调度窗口。`pool_max_idle_per_host(0)` 使整个池禁用，跳过 checkout 与 connect 的竞速；`http1_only()` 限定 TLS ALPN，避免 HTTP/2 共享连接。取消与总期限只管理本请求的建连，不留因抢到池连接而分离出去的 dial。
- `.resolve(host, 单个SocketAddr)` 只覆盖建连地址，原 HTTPS URL、Host、SNI和证书域名验证保持。仅原始 reqwest `is_connect()` 允许继续下一个地址：锁定的 reqwest 0.13.4 / hyper-util 0.1.22 在 HTTP 请求交给连接之前生成该错误类别，包括尚未发送 HTTP 正文的 TLS 失败。普通请求超时、发送/收体失败、状态错误均不换路重发。
- 响应体上限8MiB，同时检查声明长度和实际累计字节。
- `CancellationToken` 支持请求前及过程中取消。创建新 `NodeApi` 不会自动取消旧实例；调用方必须取消并等待旧会话结束后才能换配置。
- 错误仅含固定原因类别或 HTTP 状态码，不包含站点地址、密钥、底层错误详情、用户配置或响应正文。
- User-Agent 为 `JZ-Speed-Cloud-Node/0.1.0`。
- 诊断进程处理 Ctrl+C，Unix 下同时处理 SIGTERM；Unix 两个信号处理器均在请求发出前同步注册，避免启动竞态。注册失败输出固定错误类别并退出。

业务源码全部为 Rust，不启动 Python/C SSR 核心。用户已确认允许 TLS 标准库内部的 C/汇编：当前使用 reqwest/rustls 的标准 `aws-lc-rs` 提供者及其 `aws-lc-sys` 依赖。因此业务实现为 Rust，第三方底层依赖不宣称100%纯 Rust。没有切换到[上游明确不建议用于生产的实验 TLS 提供者](https://github.com/RustCrypto/rustls-rustcrypto)。

## 编译与隔离测试

在项目根目录执行：

```sh
cargo fmt --manifest-path deploy/nodes/rust-api/Cargo.toml --check
cargo clippy --manifest-path deploy/nodes/rust-api/Cargo.toml --all-targets --locked --offline -- -D warnings
cargo check --manifest-path deploy/nodes/rust-api/Cargo.toml --all-targets --locked --offline
```

以下运行测试命令只在用户授权的独立 Linux 测试机执行。首次构建需从 crates.io 获取 Cargo.lock 锁定的依赖，环境还需 Rust、C/C++ 编译工具及 CMake，用于 TLS 第三方依赖编译：

```sh
cargo test --manifest-path deploy/nodes/rust-control/Cargo.toml --locked
cargo test --manifest-path deploy/nodes/rust-api/Cargo.toml --locked
cargo test --manifest-path deploy/nodes/rust-api/Cargo.toml --locked --lib tls_tests
cargo test --manifest-path deploy/nodes/rust-api/Cargo.toml --locked --test cli_signals
```

既有 API 契约测试只监听 `127.0.0.1` 随机端口，使用合成数据，不需要站点配置或密钥，不向真实站点发送流量。已编写测试覆盖普通请求字段、503不重试、完整POST收体后断连/超时/取消不重放、重定向拒绝、请求前及在途取消、声明和分块响应体超限、慢响应体超时、HTML及无效JSON、users null。跨会话迟到响应竞争需要后续运行时测试；当前取消测试未等待延迟响应实际到达。测试专用 HTTP 入口不对库使用方公开。

顺序地址族回归另使用 `127.0.0.1`、`127.0.0.2` 与 `::1` 的同端口真实 TLS 监听，必须在支持 IPv6 回环的授权 Linux 隔离环境执行，不自动跳过 IPv6。新增测试验证双向族优先、拒绝连接后回退、TLS 静默时旧连接先关闭再连接另一族、原域名 SNI/Host、多个首选地址静默后仍保留备用族预算、POST 收体后断开/超时/部分响应/503/取消均不换路，以及客户端缓存容量、HTTP 连接不共享及并发收体/握手竞争。命令为 `cargo test --manifest-path deploy/nodes/rust-api/Cargo.toml --locked --lib outbound::tests`。这些新增测试尚未执行；下文历史通过记录不包含本轮修改。

本轮按 `karpathy-guidelines`、`planning-with-files` 和已确认的方案边界推进，计划与进度记录于本节：已核对锁定依赖的错误类别、DNS 覆盖和 TLS 域名来源；已实现顺序建连及单次 HTTP 发送保护；已编写上述14项回归。本机仅执行静态 rustfmt 格式化及 `git diff --check`，均通过；编译、单测、真实故障注入与部署验收交由主任务在授权远端执行。不得把源码审查或历史测试记成本轮通过。

交叉审查补充计划与进度：已确认共享池以及 body EOF 后 `on_idle` 的后台建连窗口；已采用关闭 HTTP 连接池、继续缓存客户端配置的最小修正。顺序回归共17项，新增门控并发 TLS 取消、串行回退及总期限检查；缓存回归改为要求服务器允许 keep-alive 时仍关闭连接，并在服务器提供 h2/http/1.1 时实际协商 HTTP/1.1。本地依赖读取遇到版本路径不匹配后已核对 Cargo.lock（hyper 1.13.1、rustls 0.23.49）；依赖与锁文件未改动。本机只做静态检查，下一步由主任务远端编译运行本轮测试；尚未把它们记为通过。

运行时控制接口新增8项测试，覆盖五条精确路径、查询参数和正文、对象数组形状、每条 POST 的503/完整收体后断连/取消不重放、成功信封、ID和长度限制、请求前取消、固定错误脱敏、嵌套重复键及 JSON 深度限制。本轮仅在本机完成编译与静态检查，新增测试尚待主任务在授权 Linux 隔离环境执行；下文历史通过记录不包含这8项。

新增4项真实 TLS 测试，每次用 rcgen 生成随机 CA 和叶证书，通过 tokio-rustls 回环服务验证：可信 CA 成功；未知 CA、域名不匹配、过期叶证书在 HTTP 请求前被拒绝。测试复用生产 ClientBuilder，私有测试构造仅注入专用根和回环解析；未增加生产信任绕过配置，也不关闭证书或域名验证。

7项 Unix CLI 进程测试：实际启动 `jz-node-api check-api`，观察 TLS ClientHello 后分别发送 SIGTERM/SIGINT；Linux 另在可信 TLS 握手并收到 HTTP 请求、返回部分响应体后分别发送两种信号。断言进程在2秒内正常返回失败码及 `api_request_cancelled`，日志不含地址或口令；另核验配置、普通参数和非UTF8参数错误退出。Linux 测试只为子进程设置标准 `SSL_CERT_FILE`/`SSL_CERT_DIR` 指向临时 CA，不改系统 CA，结束清理临时目录。信号只发送到本测试持有的子进程 PID，超时或失败通过 `kill_on_drop` 终止子进程。Windows 不编译 Unix 信号测试；macOS 尚未覆盖可信响应体进程测试。

主任务已在授权 Linux 测试机的独立 mount/PID/network namespace 中运行：控制库17项、API库19项、CLI运行时1项、Unix CLI进程7项，共44项全部通过。测试网络仅有回环接口、没有外部路由；未向真实站点发请求，未修改宿主软件包、系统CA或既有服务。本机仅执行静态检查。完整数据面、跨会话运行时竞争和长时间运行仍未验收。

系统解析器的阻塞任务可能比请求取消活得更久。诊断命令显式建立 Tokio runtime，并在命令完成后最多等待250ms回收；该策略仅用于即将退出的诊断进程，不能直接照搬成常驻服务的资源回收方案。[真实DNS回归驱动](tests/DNS-ISOLATION.md) 已在独立网络中捕获每项实际DNS查询：旧版取消后2秒仍不退出；修正后SIGTERM/SIGINT均约252ms退出；自然请求超时约10.289秒退出。没有修改宿主resolver；独立rootfs的临时resolver挂载在namespace结束后恢复。该结果只覆盖受控Linux系统DNS不回复，不代表所有生产网络或其他操作系统已验收。

## 手动诊断

由运行环境安全注入现有 `WEBAPI_URL`、`WEBAPI_TOKEN`、`NODE_ID` 后运行 `jz-node-api check-api`。不要把密钥写进命令行、Git、镜像层或诊断日志。该命令仅验证 API ping，成功也不表示 SSR 节点已启动。

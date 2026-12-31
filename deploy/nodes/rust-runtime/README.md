# JZ Speed Cloud Rust Node

Linux节点主程序。账户同步、SSR认证/混淆/转发、计费、健康和配置命令均使用Rust；标准TLS提供者内部含已获允许的C/汇编依赖。生产程序和scratch镜像不需要Python。安装编排使用Bash。

```sh
cargo build --manifest-path deploy/nodes/rust-runtime/Cargo.toml --release --locked
```

静态Linux amd64构建：安装`x86_64-unknown-linux-musl` Rust target及`musl-gcc`后执行：

```sh
CC_x86_64_unknown_linux_musl=musl-gcc \
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
cargo build --manifest-path deploy/nodes/rust-runtime/Cargo.toml \
  --release --target x86_64-unknown-linux-musl --locked
```

配置/CLI及双部署入口见[部署说明](../rust-deploy/README.md)。`configure`只接收三行stdin并创建私有文件；`identity`只输出节点ID与站点摘要；`health`输出聚合JSON、健康时退出0；`run`注册SIGINT/SIGTERM后启动唯一运行时。API地址、认证口令、节点口令及返回内容不进入错误日志。

支持`aes-128-cfb`、`aes-192-cfb`、`aes-256-cfb`、`chacha20-ietf`，组合`auth_aes128_md5`或`auth_aes128_sha1`及`tls1.2_ticket_auth`，普通端口和Host/Protocol多用户模式，TCP、原生UDP及UDP-over-TCP。`auth_aes128_sha1`从v0.1.8开始提供，验证范围见仓库`VALIDATION.md`，旧发布包不会自动获得此能力。非空协议/混淆参数、其他算法、旧SS分支和中转节点尚不支持，明确拒绝加载；不能宣称替代旧后端的所有功能。

上传仅统计成功写往目标的字节；未认证数据不归属任何用户。下行按完整编码块首次尝试发送前计一次，部分写重试不重复计。普通流量上报不含序号、确认协议或持久队列，丢失HTTP响应不自动重放。

应用测试只在授权的独立Linux测试机执行；本机仅格式和编译检查。模块测试、独立客户端互操作、受控API故障、安装与回滚证据由交付报告分别记录，未执行项目不得写成通过。

## PROXY protocol 与实例

v0.1.6 运行配置 `PROXY_PROTOCOL` 省略或设为精确字符串 `"auto"` 时默认 Auto，同一监听兼容普通流量、TCP v1/v2 和原生 UDP v2 DGRAM。显式 JSON false 保持 Off，不解析头；true 保持 Required，TCP 必须先接收完整 v1/v2 头，原生 UDP 每个请求必须含 v2 DGRAM 头。CLI配置选项为 `--proxy-protocol off|auto|required`；不提供选项仍生成原三字段 JSON，升级不改写已有配置字节。

出站配置 `OUTBOUND_PREFERENCE` 仅接受 `"ipv4"` / `"ipv6"`，默认及旧版无字段配置统一IPv4优先；另一族保留为顺序备用。首次配置可使用 `--outbound-preference ipv6`，未传时保持旧JSON输出字节。该设置作用于站点API及目标连接，独立于接入监听绑定，不表示禁用另一族或允许重放已经发送的流量。

回退需要备用地址族在服务器上具有可用路由；本程序不提供地址族转换。只有 IPv6 出站的服务器还需将 `DNS.toml` 的 `DNS1`、`DNS2` 配置为本机可达的 IPv6 DNS，站点 API 使用的系统解析器也必须可达。出站首选项不会改写已有 DNS 或系统网络配置。字面 IP 只尝试该 IP 的地址族；UDP 首包成功写出（包括零长度包）后固定目标，不因没有回包自动换族。

Auto在签名尚未完整且字节失配时保留全部业务输入；完整 PROXY 签名识别后的格式错误、截断或不支持头部直接拒绝，不降级为普通流量。UDP不支持v1。TCP先沿用原10秒握手预算等待首字节，首字节就绪后的探测与读头共用5秒上限，整体仍受同一个10秒截止约束，分片不重新计时，v2头最大4096字节；LOCAL/UNKNOWN保留传输对端。当前不支持CRC32C TLV，携带该项的PROXY请求被拒绝。UDP回复不加PROXY头，仍发回实际传输对端；关联键同时包含传输端点与声明来源，防止多客户端复用一个转发socket时串流。

来源地址是未经认证的转发元数据，可被任意可连接该端口的上游伪造；只在 SSR 认证成功后用于已有在线 IP 上报及源地址策略，不替代 SSR 认证。PROXY 头不计用户流量；日志不输出该头内容。

多实例使用不同 NODE_ID。监听端口仍来自站点配置，支持不同本机绑定 IP 使用同端口；相同绑定 IP 与端口冲突拒绝新实例，不启用 UDP socket 共享。脚本参数见部署说明。

UDP 上游需要维护客户端与回包的关联，通常每个客户端使用独立的上游 UDP 会话/端口。本实现没有回向 PROXY 封装，不能让普通四层代理仅凭相同上游四元组区分多个客户端的返回包。

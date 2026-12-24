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

支持已核验的`aes-128-cfb`、`aes-192-cfb`、`aes-256-cfb`、`chacha20-ietf`，组合`auth_aes128_md5`及`tls1.2_ticket_auth`，普通端口和Host/Protocol多用户模式，TCP、原生UDP及UDP-over-TCP。非空协议/混淆参数、其他算法、旧SS分支和中转节点尚不支持，明确拒绝加载；不能宣称替代旧后端的所有功能。

上传仅统计成功写往目标的字节；未认证数据不归属任何用户。下行按完整编码块首次尝试发送前计一次，部分写重试不重复计。普通流量上报不含序号、确认协议或持久队列，丢失HTTP响应不自动重放。

应用测试只在授权的独立Linux测试机执行；本机仅格式和编译检查。模块测试、独立客户端互操作、受控API故障、安装与回滚证据由交付报告分别记录，未执行项目不得写成通过。

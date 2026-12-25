# SRnodes

SSR 节点的 Rust 运行时，支持 Linux amd64 独立程序/systemd 与 Docker 部署。账户同步、协议处理、转发、计费和健康接口均由 Rust 实现；TLS 标准依赖内部可含 C/汇编，安装编排使用 Bash，Python 仅属于测试工具。

**当前为受控部署版本，正式替换旧节点尚未通过验收。** 即时大包测试仍观察到失败；已取得旧参考与 Rust 对同一异常流均拒绝的证据，但异常形成原因尚未确定。见 [已知限制](KNOWN_LIMITATIONS.md) 和 [验证记录](VALIDATION.md)。

## 拉取源码

本仓库公开，可直接通过 HTTPS 拉取，无需 GitHub 账号、Token 或 SSH 密钥：

```bash
git clone https://github.com/ydali950-design/SRnodes.git
cd SRnodes
```

部署入口也使用匿名 HTTPS 下载公开 Release，无需安装 GitHub CLI 或执行登录。

## 脚本部署

目标系统需要 Linux amd64、root、Bash 4.3+、curl 7.61+、系统 CA 证书、GNU tar/awk/coreutils、GNU diffutils（提供 cmp）和 util-linux（提供 flock）。拉取源码需要 Git。程序模式需要 systemd 235+；Docker 模式需要已安装且可用的本机 Docker Engine。脚本不安装这些依赖。

在 root 会话中一键执行，无参数默认独立程序/systemd 部署：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/ydali950-design/SRnodes/main/deploy.sh)
```

Docker 部署在命令末尾加 `docker`。也可以克隆源码后执行：

```bash
umask 077
git clone https://github.com/ydali950-design/SRnodes.git /root/SRnodes
cd /root/SRnodes
bash ./deploy.sh
# 或：
bash ./deploy.sh docker
```

脚本默认匿名下载固定版本 `v0.1.1`，校验摘要和归档成员后安装。下载忽略 `.curlrc`，不使用 GitHub Token，仅允许 HTTPS 及 HTTPS 重定向，并限制超时和文件大小。终端会询问站点 HTTPS 根地址、API key（隐藏输入）和节点 ID；也兼容三行私有 stdin。凭据不进入命令参数或环境，下载包保存在 `/root/srnodes-releases/` 下0700私有目录。包内包含静态程序、CA、Dockerfile 和安装脚本，无需编译或拉取基础镜像。

升级已有实例只传节点 ID，沿用受保护的已有配置：

```bash
bash ./deploy.sh program --node-id 17
bash ./deploy.sh docker --node-id 18
```

如需预先填写站点和 key，下载后的私有包内仍保留 `configured-install.sh`。仅填写顶部 `SITE_URL`、`WEBAPI_TOKEN`、`NODE_ID`，文件保持 root:root/0600，然后执行 `bash ./configured-install.sh program` 或 `docker`；不要填写仓库中的模板。

## 多实例与来源 IP

不同节点 ID隔离配置、服务/容器、版本目录和控制端点。站点下发的用户端口保持不变；Docker 使用 host 网络，所以多实例需使用不同端口或不同本机绑定 IP。以下同机转发示例需分别输入不同节点 ID：

```bash
bash ./deploy.sh program --bind-ipv4 127.0.0.2 --bind-ipv6 off --proxy-protocol required
bash ./deploy.sh docker --bind-ipv4 127.0.0.3 --bind-ipv6 off --proxy-protocol required
```

PROXY protocol 默认关闭。`required` 模式要求 TCP带v1/v2头，原生UDP每包带v2 DGRAM头，缺失或错误直接拒绝。按维护者确认不设上游白名单，声明 IP可能伪造；SSR账户认证仍独立执行，未认证流量不归属其他用户，PROXY头不计入上传流量。

UDP响应返回实际传输对端，不带反向PROXY头。上游必须维护返回流量映射，通常每客户端使用独立上游UDP socket；不能直接复用一个上游socket并依赖响应中的PROXY头分流。

首次预检失败会保留私有配置；相同输入可重试，不能直接覆盖已有受管配置。首次监听/PROXY参数不能与 `--node-id` 混用。完整配置、离线包、升级、回滚与旧容器迁移规则见 [部署说明](deploy/nodes/rust-deploy/README.md)。

## 从源码构建

```bash
cargo build --release --locked --manifest-path deploy/nodes/rust-runtime/Cargo.toml
```

静态 Linux amd64 构建需要 `x86_64-unknown-linux-musl` target 与 musl-gcc：

```bash
CC_x86_64_unknown_linux_musl=musl-gcc \
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
cargo build --release --locked --target x86_64-unknown-linux-musl \
  --manifest-path deploy/nodes/rust-runtime/Cargo.toml
```

重建可部署包见 [组包说明](deploy/nodes/rust-deploy/BUILD.md)。源码中的测试会创建合成 API、用户和凭据；只在独立测试环境执行，不要对生产配置运行。

## 协议、计量与许可

支持范围见 [运行时说明](deploy/nodes/rust-runtime/README.md)。上传只计成功写向目标的字节，未认证流量不归属其他用户；普通流量上报无序号、确认机制或持久重试队列，失败不自动重放。

本仓库保留适配模块的 LICENSE/NOTICE 与 Cargo.lock，见 [许可证说明](LICENSES.md)。不包含站点、客户端源码、原项目历史、真实配置或诊断日志。

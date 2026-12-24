# SRnodes

SSR 节点的 Rust 运行时，支持 Linux amd64 独立程序/systemd 与 Docker 部署。账户同步、协议处理、转发、计费和健康接口均由 Rust 实现；TLS 标准依赖内部可含 C/汇编，安装编排使用 Bash，Python 仅属于测试工具。

**当前为受控部署版本，正式替换旧节点尚未通过验收。** 即时大包测试仍观察到失败；已取得旧参考与 Rust 对同一异常流均拒绝的证据，但异常形成原因尚未确定。见 [已知限制](KNOWN_LIMITATIONS.md) 和 [验证记录](VALIDATION.md)。

## 拉取源码

本仓库为私有仓库，需要当前账号或获授权的账号。使用已登录的 GitHub CLI：

```bash
gh repo clone ydali950-design/SRnodes
cd SRnodes
```

也可使用 Git 已配置的凭据管理器或 SSH 密钥。不要把访问 Token 写进 URL、脚本、命令历史或仓库。

## 下载并部署已构建程序

目标系统需要 Linux amd64、root、Bash 4.3+、GNU coreutils、GNU diffutils（提供 cmp）、util-linux（提供 flock）。程序模式需要 systemd 235+；Docker 模式需要已安装且可用的本机 Docker Engine。安装器不安装这些依赖。

在 root 会话中使用已授权的 GitHub CLI下载发布产物。以下目录必须尚不存在；任一步失败后停止，不执行后续安装：

```bash
(
  set -eu
  umask 077
  mkdir -m 700 /root/srnodes-0.1.0
  cd /root/srnodes-0.1.0
  gh release download v0.1.0 --repo ydali950-design/SRnodes \
    --pattern jz-node-linux-amd64.tar.gz \
    --pattern jz-node-linux-amd64.tar.gz.sha256
  sha256sum -c jz-node-linux-amd64.tar.gz.sha256
  tar -xzf jz-node-linux-amd64.tar.gz
)
```

下载命令的账号认证通过 GitHub CLI 管理，不把凭据放进站点配置。安装包已包含静态程序、受维护来源的 CA、Dockerfile 和安装脚本，无需编译 Rust 或拉取基础镜像。摘要用于完整性检查，不代替发布签名。

用编辑器打开 `/root/srnodes-0.1.0/jznode-rust-bundle/configured-install.sh`，仅填写顶部 `SITE_URL`、`WEBAPI_TOKEN`、`NODE_ID`。文件保持 root:root/0600。填写的文件位于独立安装目录，不在 Git 工作区。然后二选一：

```bash
# 程序服务
cd /root/srnodes-0.1.0/jznode-rust-bundle && bash ./configured-install.sh program

# Docker 容器
cd /root/srnodes-0.1.0/jznode-rust-bundle && bash ./configured-install.sh docker
```

首次 API 预检失败会保留私有配置。网络故障使用相同输入重试；首次凭据填错不能直接覆盖，需先核验无管理记录和运行实例，再私有备份首次遗留配置并重新初始化。已有受管节点不适用该处理。完整配置、升级、回滚与旧容器迁移规则见 [部署说明](deploy/nodes/rust-deploy/README.md)。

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

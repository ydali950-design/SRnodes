# Rust 节点部署源码

面向 Linux amd64 的自包含程序包部署入口，支持 systemd 程序和本机构建的 scratch Docker 镜像。业务运行、配置验证、HTTPS API、健康端点均由 Rust 程序实现；安装编排使用 Bash，生产镜像没有 Python 或 shell。

仓库中的 `deploy/nodes/rust-deploy/` 是部署源码目录；二进制安装包由组包流程另行生成。本说明和 [组包说明](BUILD.md) 同时随包提供，实际版本、产物路径、摘要和验收结果以该次交付的外层报告为准。

组包脚本位于源码仓库 `deploy/nodes/rust-deploy/build-bundle.sh`；验收矩阵、自动化验收脚本及其说明分别位于源码仓库 `deploy/nodes/rust-deploy/tests/acceptance.md`、`deploy/nodes/rust-deploy/tests/run.py`、`deploy/nodes/rust-deploy/tests/README.md`。这些脚本和 `tests/` 目录不进入二进制安装包，验收矩阵列出的项目也不等于已经全部通过。

## 包结构与依赖

包根目录必须包含：

```text
jz-node                 静态链接 Linux amd64 程序，包含 identity 命令
ca-certificates.crt      受维护来源的 PEM CA bundle
SHA256SUMS              下列五个不可变文件的校验值
install.sh
configured-install.sh   顶部三个空值供使用者填写
Dockerfile
.dockerignore
```

构建方在完整包根生成清单，顺序不限，严格使用 sha256sum 默认的双空格文本格式：

```bash
sha256sum jz-node ca-certificates.crt install.sh Dockerfile .dockerignore > SHA256SUMS
```

`configured-install.sh` 需要填写，因此不纳入安装时强制校验。清单用于检测文件不一致，不能代替可信来源或发布签名。构建方必须验证程序确实为 Linux amd64 静态 ELF；此安装器检查主机架构和文件摘要，不替代构建验证。

目标机需要 root、Bash 4.3+、GNU coreutils、GNU diffutils 的 `cmp`、util-linux 的 `flock`。程序模式需要 systemd 235+；容器模式需要已经安装且可用的 Docker Engine/本地构建功能，固定连接 root 属主的 `/var/run/docker.sock`，不使用远程 Docker context。安装器不联网下载程序、不安装系统依赖、不拉取基础镜像。Docker 客户端存在却无法访问本地服务时，安装器拒绝继续，以免遗漏模式冲突。

将可信包解压到 `/root/jznode-rust-bundle` 等 root 私有目录，目录0700；程序有执行权限；填写后的配置入口0600。包及所有祖先必须为root属主，禁止组/其他用户写；包内必需文件不能为符号链接或多硬链接文件。不要从 `/tmp` 或普通用户可写目录运行。

## 首次安装

推荐用 root 编辑器打开 `configured-install.sh`，仅填写顶部的 `SITE_URL`、`WEBAPI_TOKEN`、`NODE_ID`，保留其余代码。脚本默认全部为空，不包含真实凭据。站点只接受运行时真实配置验证支持的 HTTPS 站点根地址；节点ID为1到2147483647的十进制整数。

```bash
cd /root/jznode-rust-bundle
chmod 600 configured-install.sh
# 使用编辑器填写三个值，然后二选一：
bash ./configured-install.sh program
bash ./configured-install.sh docker
```

配置入口先关闭 xtrace，并取消三个变量的 export 属性，用 **Bash builtin printf** 将三行送到安装器stdin；密钥不进入子进程参数或环境，不记录到安装日志。填好后的脚本本身包含密钥，必须保持私有，不提交、不发到聊天、不打包进镜像。

自动化也可将已有私有输入流送给安装器。协议为严格三行 `WEBAPI_URL`、`WEBAPI_TOKEN`、`NODE_ID`，由 Rust `configure` 直接读取并限制输入长度；不要把值作为命令参数或环境变量。安装器只消费一次stdin。不要在交互式 shell 历史中输入含真实密钥的命令。

```bash
# private-input.txt 已由安全来源创建为root:root/0600，内容为三行。
bash ./install.sh program < /root/private-input.txt
# 或：
bash ./install.sh docker < /root/private-input.txt
```

首次配置在0700事务目录内生成，经 `identity` 得到节点ID/站点摘要，再通过不覆盖目标的硬链接发布为 `/etc/jznode-rust/ID/config.json`，权限0600。已有配置只进行字节比较，不打印或解析密钥；不一致立即失败。配置首次发布后，即使预检/启动失败也会保留，便于使用同一输入重试，不会用错误输入覆盖它。

安装先执行实际 HTTPS `check`，成功后才停止原实例。它只发配置GET、不启动代理或上报流量；沿用站点协议，读取users会更新节点心跳。启动后的 `health` 判断 `ready && !shutting_down`，等待窗口约35秒，单次调用有超时。预检最多20秒加终止宽限；停止旧实例45秒的退出宽限另计，35秒不是整个安装命令的总时限。

## 无密钥升级与版本回退

将新包解压到新的 root 私有目录。已有受管节点升级时只传节点ID，不读取stdin，也不用再次填写站点或密钥：

```bash
cd /root/jznode-rust-bundle
bash ./install.sh program --node-id 17 < /dev/null
# Docker节点使用：
bash ./install.sh docker --node-id 17 < /dev/null
```

安装器校验 `/etc/jznode-rust/ID/managed` 中的节点、站点SHA、部署模式和完整配置摘要。配置摘要只写入0600私有管理文件，不放到容器标签或日志。相同程序版本、配置未变且健康时保留现有进程/容器；不同站点、不同配置、不同部署模式均拒绝。Docker同版快速返回还要求running、非自动删除及unless-stopped策略；策略不符会走正常替换流程。手工修改服务定义或增加 systemd drop-in 后也会拒绝升级，避免覆盖本地规则。已有配置没有成功安装产生的管理文件时，必须重新使用首次三行入口核对。

程序按节点保存为 `/opt/jznode-rust/nodes/ID/releases/<程序SHA>/jz-node`，CA和程序一起固定，`current` 原子切换到对应相对目录。各节点没有共享可覆盖的程序文件。相同程序SHA对应的CA变动会被拒绝，证书更新需发布新的程序版本及完整包。服务名是 `jznode-rust-ID.service`，SIGTERM/停止宽限45秒；运行目录 `/run/jznode-rust` 私有并跨单节点停止保留，主机重启后由systemd重建。

新版本健康失败时，安装器恢复原 `current` 和服务运行/启用状态。Docker升级保留原容器ID，恢复原容器名、重启策略和原运行状态；只移除本次安装标签匹配的新容器。成功后的旧程序版本和停止的备份容器都保留。

需要主动回退 Rust 版本时，从**原先保存的完整旧包**执行相同 `--node-id` 命令，沿用相同预检和健康检查流程。安装器不提供未验证的远程版本下载，也不自动删除旧版本或备份。

## Docker 隔离与旧版迁移

镜像通过当前包在本机构建，只向构建上下文复制程序、CA和Dockerfile；即使当前目录有填写后的配置入口也不会上传它。镜像使用 `FROM scratch`，固定 CA 路径 `/etc/ssl/certs/ca-certificates.crt`，唯一显式环境配置是无密钥的 `SSL_CERT_FILE`。`ENTRYPOINT` 是 `/usr/local/bin/jz-node`，默认执行 `run --config /etc/jznode-rust/config.json`，镜像健康检查使用同一程序的 `health` 命令。

容器名为 `jznode-ID`，使用 host 网络、根文件系统只读、drop ALL/add NET_BIND_SERVICE、no-new-privileges、0700私有tmpfs `/run/jznode-rust`、只读单文件配置挂载、json-file日志最大10m/1个文件、unless-stopped策略和45秒停止宽限。站点/令牌不写到镜像、容器环境、argv或日志。

旧版迁移只能显式指定：

```bash
bash ./configured-install.sh docker --replace-legacy
```

必须先输入同一站点/节点的配置并通过新的 Rust HTTPS 只读预检。安装器仅识别原名 `jznode-ID` 且匹配以下标签的旧容器：`io.jznode.site-sha256`、`io.jznode.node-id`、`io.jznode.traffic-mode=plain-v1`，且无 Rust runtime 标签。站点摘要严格沿用旧脚本：只移除末尾一个 `/`，对剩余原始UTF-8字节做无换行SHA-256；不改变大小写、端口或其他格式。标签不匹配、未识别状态或自动删除容器均拒绝处理。

迁移先把旧容器 restart 设置为no，再停止并改名为 `jznode-ID-backup-随机后缀`；新Rust容器健康后保留旧容器为停止状态。原容器ID、名称、restart策略、原running状态记录在 `/etc/jznode-rust/ID/backups/备份名`，目录0700/记录0600，不包含凭据。备份必须保持 restart=no，避免 Docker 重启后新旧实例同时运行。新容器继承站点/节点标签，并使用 `io.jznode.runtime=rust-v1`。

失败会恢复旧名、原策略和原running状态；不删除旧挂载目录、流量状态或SQLite，不重放旧流量。成功迁移后若要恢复旧实现，先核对私有备份记录、原容器ID和当前Rust容器ID。先把当前Rust容器的restart设为no，停止并按精确ID改为未占用的备份名称，释放原名jznode-ID；再按记录恢复旧容器的名称、restart策略和原running状态。不要直接启动保留的旧容器，也不要仅停止Rust容器后就尝试恢复旧名，因为停止的容器仍占用名称。该跨实现恢复由管理员操作，不能用Rust包升级命令代替，且尚未完成真实旧节点验收。

程序与Docker模式之间不自动转换。同节点已有另一模式时明确拒绝；不会为了安装而误停它。旧名称 `jznode`、`JZ<ID>` 一律拒绝自动处理；同站点/节点身份的其他名称容器如果仍可运行或会自动重启，也会拒绝安装。停止且restart=no的备份允许保留。

## 直接运行程序与命令契约

直接运行不会创建systemd服务，也不能与同节点受管实例同时启动。安装器检查默认 `/run/jznode-rust/ID/control.lock`，拒绝与占用该锁的未受管程序并行。自定RUNTIME_DIR或管理员在检查后并发启动的直接实例无法由该默认锁发现，部署前必须由管理员排除。首次配置的父目录必须由调用方预先建为0700，配置只能通过stdin创建且不覆盖。

```bash
install -d -m 700 /root/jznode-direct
./jz-node configure --config /root/jznode-direct/config.json < /root/private-input.txt
SSL_CERT_FILE=/root/jznode-rust-bundle/ca-certificates.crt ./jz-node check --config /root/jznode-direct/config.json
SSL_CERT_FILE=/root/jznode-rust-bundle/ca-certificates.crt ./jz-node run --config /root/jznode-direct/config.json
# 在另一终端只读检查：
./jz-node health --config /root/jznode-direct/config.json
./jz-node identity --config /root/jznode-direct/config.json
```

公开CLI：`run|check|health|configure|identity --config FILE`、`--version`、`--help`。`identity` 成功严格输出两行：十进制NODE_ID、站点SHA256小写hex；不输出URL/令牌/路径。`check` 不监听节点端口；`health` 只读Unix控制端点。默认 `API_UPDATE_TIME=60`、`BIND_IPV4=0.0.0.0`、`BIND_IPV6=::`（配置可设null）、`RUNTIME_DIR=/run/jznode-rust`。

## 故障边界

安装器串行持有全局私有安装锁，检查root属主、目录权限、非符号链接和对象身份；错误信息固定，不包含输入值、站点、密钥或配置内容。普通错误、SIGINT、SIGTERM触发回滚；如果回滚命令失败，保留事务目录和原实例并明确报告，不继续猜测状态。

SIGKILL、掉电和Docker/systemd不可用不能保证自动回滚。此时保留 `/etc/jznode-rust/.install.*`、旧容器及版本目录供人工核验；不要盲目清理或同时启动备份。管理操作需要root/Docker管理权，root自身的并发破坏不属于权限隔离边界。首次发布的私有配置和已经发布的不可变程序版本不会因安装失败被删除。

## 验收边界

组包、程序部署和 Docker 部署分别验收；静态检查或其中一项通过不能代替其他项。交付报告应记录实际执行命令、逐项结果、故障命中证据、回滚后的健康与 TCP/UDP 验证，以及清理结果。

当前验收未覆盖主机重启、Docker daemon 重启、真实旧 Python 后端的业务迁移、旧 SQLite/流量状态迁移、legacy 专用失败回滚、断电/SIGKILL、生产网络和双节点并行。合成 legacy 容器只验证标签识别与迁移控制流程，不能作为真实旧后端迁移通过的证据。
